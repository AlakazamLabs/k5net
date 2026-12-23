//! The reference's clocked vectors, packet by packet (`spec/k5p-v1.md` §10, "The clock
//! is an input too"): V9, V12 in both orders, V16, V17, and the simultaneous first
//! contact of N45 and N46.
//!
//! Two endpoints are run by the vector's rule: packets take no time unless the vector
//! gives a latency; each machine is asked what is due at each of its own deadlines and
//! at no other instant; at one instant a machine first takes the packets delivered to
//! it, then is asked what is due, then is given what the vector has it do by hand;
//! V1's initiator goes first. Every datagram either endpoint sends is compared, in
//! order, with the reference's record: its instant, its direction and its bytes. Which
//! packets are lost, and which are held back and for how long, is taken from the record,
//! as an input.

mod common;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use common::{Json, hex, same, unhex, vector};
use k5p::endpoint::*;
use k5p::exchange::StoredKey;
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::initiator::NO_TARGET;
use k5p::join::{invite_id, join_psk, normalize_code};
use k5p::keys::Secret;
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::session::{Kind, RESTRICTED_AFTER_MS, Slot};
use k5p::wire::{Class, Suite, Suites};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

/// Where a machine's datagrams come from (§10, draft 52): V1's initiator, A, sends from
/// 192.0.2.1 port 51820, and V1's responder, B, from 198.18.0.2 port 40000. A cookie is
/// made for the address its request came from, so the two must differ as the records'.
fn source_of(from_a: bool) -> Source {
    if from_a {
        return source();
    }
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, 0, 2]);
    Source { addr, port: 40000 }
}

/// Where N34 (d)'s impostor sends from: 198.18.0.66, port 40000.
fn outside_source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, 0, 66]);
    Source { addr, port: 40000 }
}

/// What the two machines' entropy shares: §10 numbers handshakes and exchanges in the
/// order they are started, across both machines.
#[derive(Default)]
struct Numbering {
    handshakes: u32,
    exchanges: u32,
    /// The handshake number of each initiator index handed out.
    by_index: HashMap<[u8; 4], u32>,
}

/// One side's inputs to a handshake: two repeated bytes and the index's four.
type Side = (u8, u8, [u8; 4]);

/// §10's inputs for handshake `k`: the initiator's, then the responder's.
fn handshake_inputs(k: u32) -> (Side, Side) {
    match k {
        1 => (
            (0x03, 0x05, [0x0A, 0x0B, 0x0C, 0x0D]),
            (0x04, 0x08, [0x0E, 0x0F, 0x10, 0x11]),
        ),
        2 => (
            (0x1D, 0x1F, [0x21, 0x22, 0x23, 0x24]),
            (0x1E, 0x20, [0x25, 0x26, 0x27, 0x28]),
        ),
        // §10 states the rule for 3 to 18; the reference's longer records (N50) go on
        // with the same rule, which holds while 0xA0 + k fits a byte.
        3..=95 => {
            let k = k as u8;
            (
                (0x50 + k, 0x70 + k, [0x90 + k; 4]),
                (0x60 + k, 0x80 + k, [0xA0 + k; 4]),
            )
        }
        // Beyond that: for runs that are compared with no record. Each handshake still
        // has inputs and indexes of its own.
        96..=60_000 => {
            let byte = |salt: u32| ((k * 7 + salt) % 251) as u8;
            (
                (byte(1), byte(2), (0xC000_0000 + k).to_be_bytes()),
                (byte(3), byte(4), (0xD000_0000 + k).to_be_bytes()),
            )
        }
        other => panic!("§10 gives no inputs for handshake {other}"),
    }
}

/// §10's inputs for exchange `n`: the xid, R's randomness, O's randomness.
fn exchange_inputs(n: u32) -> (u8, u8, u8) {
    match n {
        1 => (0x19, 0x0B, 0x0C),
        2..=15 => (0xB0 + n as u8, 0xC0 + n as u8, 0xD0 + n as u8),
        other => panic!("§10 gives no inputs for exchange {other}"),
    }
}

/// One machine's entropy: §10's fixed inputs, by number.
struct Numbered {
    shared: Rc<RefCell<Numbering>>,
    /// Whether this machine is the pair's refresher (it draws an exchange's xid).
    refresher: bool,
    /// The handshake whose INIT this machine is about to answer.
    answering: u32,
    /// This machine's process has restarted (N58): a new process draws `bk` 5C… and
    /// `rk` 5B…, where the first draws §10's 12… and 13….
    restarted: bool,
    /// Indexes given by hand (N67): for this machine's INITs, and for its RESPs. One is
    /// handed out before §10's own value, as the first draw of a message or as a
    /// further one; when they run out, §10's value for that handshake comes.
    given_init: VecDeque<[u8; 4]>,
    given_resp: VecDeque<[u8; 4]>,
    /// The message whose first index was given by hand: whether it is a RESP, and the
    /// number of its handshake.
    by_hand: Option<(bool, u32)>,
    /// Every index this machine drew, in order; and each value after which it was
    /// asked for one more (it was in use).
    drew: Vec<[u8; 4]>,
    again_after: Vec<[u8; 4]>,
}

impl Entropy for Numbered {
    fn init(&mut self) -> InitRandom {
        let mut shared = self.shared.borrow_mut();
        shared.handshakes += 1;
        let k = shared.handshakes;
        let ((e_i, seed, index), _) = handshake_inputs(k);
        shared.by_index.insert(index, k);
        InitRandom {
            sender_index: u32::from_le_bytes(index),
            e_i: Zeroizing::new([e_i; 32]),
            kem_seed: Zeroizing::new([seed; 64]),
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let (_, (e_r, m, index)) = handshake_inputs(self.answering.max(1));
        ResponderRandom {
            resp: RespRandom {
                sender_index: u32::from_le_bytes(index),
                e_r: Zeroizing::new([e_r; 32]),
                kem_randomness: Zeroizing::new([m; 32]),
            },
            cookie_nonce: [0x14; 24],
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let mut shared = self.shared.borrow_mut();
        if self.refresher {
            shared.exchanges += 1;
        }
        let (xid, r, o) = exchange_inputs(shared.exchanges);
        let m = if self.refresher { r } else { o };
        ExchangeRandom {
            xid: [xid; 8],
            kem_randomness: Zeroizing::new([m; 32]),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        if self.restarted {
            (Zeroizing::new([0x5C; 32]), Zeroizing::new([0x5B; 32]))
        } else {
            (Zeroizing::new([0x12; 32]), Zeroizing::new([0x13; 32]))
        }
    }

    fn jitter(&mut self) -> u8 {
        0
    }

    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        let Some(given) = self.given_init.pop_front() else {
            self.by_hand = None;
            let InitRandom {
                sender_index,
                e_i,
                kem_seed,
            } = self.init();
            self.drew.push(sender_index.to_le_bytes());
            return (sender_index, Some(InitSecrets { e_i, kem_seed }));
        };
        // By hand (N67): the handshake still takes §10's next number, and its other
        // values are asked for once an unused index has come.
        let mut shared = self.shared.borrow_mut();
        shared.handshakes += 1;
        let k = shared.handshakes;
        let ((_, _, index), _) = handshake_inputs(k);
        shared.by_index.insert(index, k);
        self.by_hand = Some((false, k));
        self.drew.push(given);
        (u32::from_le_bytes(given), None)
    }

    fn init_secrets(&mut self) -> InitSecrets {
        let (_, k) = self.by_hand.expect("asked for only after an index by hand");
        let ((e_i, seed, _), _) = handshake_inputs(k);
        InitSecrets {
            e_i: Zeroizing::new([e_i; 32]),
            kem_seed: Zeroizing::new([seed; 64]),
        }
    }

    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        let Some(given) = self.given_resp.pop_front() else {
            self.by_hand = None;
            let RespRandom {
                sender_index,
                e_r,
                kem_randomness,
            } = self.resp();
            self.drew.push(sender_index.to_le_bytes());
            return (
                sender_index,
                Some(RespSecrets {
                    e_r,
                    kem_randomness,
                }),
            );
        };
        self.by_hand = Some((true, self.answering.max(1)));
        self.drew.push(given);
        (u32::from_le_bytes(given), None)
    }

    fn resp_secrets(&mut self) -> RespSecrets {
        let (_, k) = self.by_hand.expect("asked for only after an index by hand");
        let (_, (e_r, m, _)) = handshake_inputs(k);
        RespSecrets {
            e_r: Zeroizing::new([e_r; 32]),
            kem_randomness: Zeroizing::new([m; 32]),
        }
    }

    fn index(&mut self) -> u32 {
        if let Some(last) = self.drew.last().copied() {
            self.again_after.push(last);
        }
        let Some((resp, k)) = self.by_hand else {
            // As the trait gives it: the index of another INIT draw.
            let index = self.init().sender_index;
            self.drew.push(index.to_le_bytes());
            return index;
        };
        let given = if resp {
            self.given_resp.pop_front()
        } else {
            self.given_init.pop_front()
        };
        let index = given.unwrap_or_else(|| {
            let (initiator, responder) = handshake_inputs(k);
            if resp { responder.2 } else { initiator.2 }
        });
        self.drew.push(index);
        u32::from_le_bytes(index)
    }
}

/// What a vector has a machine do by hand.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Do {
    /// Start a handshake (refused quietly if one of its own is under way).
    Connect,
    /// The layer above has something for the peer and no session to send it on
    /// ([`Endpoint::connect`]): a handshake starts if the back-off allows, and the
    /// want stands, so that one given up is tried again (§9.1).
    Want,
    /// A joiner is given its hub's record, which lists these suites (§4.9;
    /// [`Endpoint::join_hub_suites`]).
    HubRecord(Suites),
    /// An entry changes the lists as this machine holds them: its own, and the one in
    /// its record of the peer (§4.1, "Which suite").
    Lists(Suites, Suites),
    /// Ask for a pair-key refresh.
    Refresh,
    /// Send §10's IP packet on the current session.
    SendIp,
    /// The same, as a data plane does it: with no session to send on the packet is
    /// dropped and the endpoint starts a handshake if its back-off allows.
    TrySendIp,
    /// The path layer marks the path to the peer small (§4.8): not known to carry a
    /// whole INIT, so a handshake begins with a cookie request and goes as fragments.
    SmallPath,
    /// Restart without its pair keys (a reimage): a new endpoint of the same identity
    /// with an empty key store. The numbering of §10's inputs goes on.
    Reimage,
    /// This machine's own device key is replaced (`k5p-control-v1.md` §3.4): its process
    /// starts again as this `peer_id`, with the same static keys, no session and no pair
    /// key, and it holds its peer as it did (N103 (a) to (c)).
    RunsAs([u8; 16]),
    /// This machine applies an entry that replaces its peer's device key: the peer's old
    /// `peer_id` leaves its roster, with every session and the pair key it had with it,
    /// and this `peer_id` is admitted with the same static keys and no pair key
    /// (`k5p-control-v1.md` §2.4, §3.4; N103 (a) to (c)).
    PeerIs([u8; 16]),
    /// Erase the session with this local index, as its `REJECT_AFTER` would (N46).
    #[cfg(feature = "test-hooks")]
    Erase([u8; 4]),
    /// Rotate this machine's static keys (§2, draft 42): the rotation to the static
    /// secret 39... and the ML-KEM seed 3A... is submitted and applied at once (N55).
    Rotate,
    /// Take the roster entry of the PEER's rotation to those keys (N55).
    TakeRotation,
    /// Rotate this machine's static keys to V13's (the static secret 29... and the
    /// ML-KEM seed 2A...): submitted and applied at once, at roster epoch 8 (N98).
    RotateV13,
    /// The rotation to V13's keys is submitted and not applied (N100).
    SubmitV13,
    /// The rotation to N55's keys (39..., 3A...) is submitted and not applied (N100 (e)).
    SubmitN55,
    /// The rotation this machine submitted is applied, at roster epoch 8 (N100).
    ApplyRotation,
    /// The rotation this machine submitted is withdrawn (control §3.4): from now an INIT
    /// addressed to the withdrawn key is dropped.
    WithdrawRotation,
    /// Take the roster entry of the PEER's rotation to V13's keys (N98).
    TakeRotationV13,
    /// This machine's payloads show this roster epoch from now (N98: a machine that
    /// applies the entry shows epoch 8). The head is the fixture's, unchanged.
    Roster(u64),
    /// Learn that the peer is suspended, not removed (N57).
    Suspend,
    /// Learn that the peer's suspension has ended (N70, at the hub).
    EndSuspension,
    /// Learn that the suspension against this machine itself is in force, or has ended
    /// (N70, at the member).
    Suspended(bool),
    /// Learn that the peer's lease is out (`true`) or back (N69, N76).
    Lease(bool),
    /// Send a control frame of this type to the peer.
    SendControl(u8),
    /// The same, where the record has the machine refuse some: a refusal is noted
    /// (`Sim::refused_out`) and the run goes on (N77).
    TrySendControl(u8),
    /// Send a control frame of this type on EACH session this machine held at the end
    /// of the last instant before the one given and still holds, whichever session §5
    /// picks (N78: the reference's hub sends a `HEAD` by hand on a session the member
    /// has erased). No rule of K5P sends a frame this way.
    #[cfg(feature = "test-hooks")]
    SendControlOnHeldBefore(u64, u8),
    /// A holder of this machine's PEER's X25519 key alone (not its ML-KEM key, not the
    /// pair key) completes a handshake at this machine, from its own address (N76 (c)).
    Impostor,
    /// A holder of this machine's PEER's X25519 key alone sends this machine one INIT
    /// whose payload 1 shows this roster epoch, from its own address. The machine answers
    /// it and nothing more comes of that handshake (N103 (h)).
    OutsideInit(u64),
    /// The process starts again (N58): a new process (`bk` 5C…, `rk` 5B…, nothing in
    /// memory), the same identity, and the pair keys it had on disk.
    #[cfg(feature = "test-hooks")]
    Restart,
    /// Hold N58's cookie for the peer until this instant, and mark the path small.
    #[cfg(feature = "test-hooks")]
    HoldCookie(u64),
}

/// When a by-hand action happens.
#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    /// At this instant, in milliseconds.
    At(u64),
    /// When this many datagrams have been sent in the whole run so far.
    AfterPackets(usize),
    /// At this instant, in milliseconds, AFTER the machine has been asked what is due
    /// at it (§10, draft 99): a hand action that a vector ties to an event of that same
    /// instant, as N98's "again, in the instant its handshake gives up". Used only
    /// where a record says so; every other hand action is first in its turn.
    AtAfterDue(u64),
}

struct Hand {
    when: When,
    a: bool,
    what: Do,
    done: bool,
}

struct Machine {
    endpoint: Endpoint<OpenGate>,
    entropy: Numbered,
    peer: [u8; 16],
}

/// A datagram on its way.
struct InFlight {
    arrives: u64,
    to_a: bool,
    bytes: Vec<u8>,
}

/// What becomes of one datagram in a run with no record: by who sent it, when, and its
/// number in the run.
type Fate = fn(bool, u64, usize) -> Option<u64>;

/// Whether a datagram is lost, by who sent it, when, and its bytes.
type Lose = fn(bool, u64, &[u8]) -> bool;

/// Everything sent in a run: the instant, whether A sent it, the bytes.
type Sent = Vec<(u64, bool, Vec<u8>)>;

/// The sessions one machine holds: each one's index and kind.
type Held = Vec<(u32, Kind)>;

struct Sim {
    a: Machine,
    b: Machine,
    shared: Rc<RefCell<Numbering>>,
    latency: u64,
    flying: VecDeque<InFlight>,
    hands: Vec<Hand>,
    /// The reference's trace: what must be sent, in order.
    trace: Vec<Json>,
    sent: usize,
    name: String,
    /// A run with no record to compare with: what becomes of each datagram, by who
    /// sent it, when, and its number in the run. `None` is lost; otherwise the time it
    /// is held back beyond the latency.
    free: Option<Fate>,
    /// Each change of "this side has a normal current session": (when, A?, has it).
    watch: Vec<(u64, bool, bool)>,
    /// If set: the instant and the first byte of every datagram sent.
    kinds: Option<Vec<(u64, u8)>>,
    /// If set: which of the record's packets a machine of this harness cannot be made to
    /// send, by the record's `what` (N56: data on a previous session, and a packet
    /// sealed under a session the sender has erased). They are taken from the record
    /// as they are and given to the machine they are for, from the peer's address.
    inject: Option<fn(&str) -> bool>,
    /// Every instant at which a machine had something due and was asked for it.
    ticks: Vec<(u64, bool)>,
    /// The instant of each machine's last turn (B, then A): a turn at a new instant is
    /// its first at that instant (§10, draft 54).
    turned: [Option<u64>; 2],
    /// What sessions each machine (A, then B) held at the end of each instant.
    held: Vec<(u64, [Held; 2])>,
    /// The same, by slot.
    placed: Vec<(u64, [Placed; 2])>,
    /// Every datagram sent: the instant, whether A sent it, its first byte, its length.
    all: Vec<(u64, bool, u8, usize)>,
    /// Every datagram sent: the instant, whether A sent it, its first four bytes. (An
    /// INIT's and a RESP's third byte is the suite, a CONF's second, §4.)
    heads: Vec<(u64, bool, [u8; 4])>,
    /// Every IP packet delivered to the layer above: the instant, whether at A.
    ip_in: Vec<(u64, bool)>,
    /// Every control frame delivered to the layer above: the instant, whether at A, its
    /// type.
    control_in: Vec<(u64, bool, u8)>,
    /// Every delivery that a machine dropped and counted as for no session (`dropped`)
    /// or as not allowed on its session (`limited`), and every control frame it dropped
    /// by its type (`refused`, one for each frame): the instant, whether at A, which.
    counted: Vec<(u64, bool, &'static str)>,
    /// Every datagram sent: the instant, whether A sent it, its first byte, and its
    /// bytes 4 to 7 as an index: of a transport packet, the RECEIVER's index for the
    /// session it is sealed under.
    wire: Vec<(u64, bool, u8, u32)>,
    /// Every control frame delivered to the layer above: the instant, whether at A, its
    /// type, and the session it came on (that machine's index).
    control_on: Vec<(u64, bool, u8, u32)>,
    /// Every packet a machine was given by hand and refused to send
    /// ([`Do::TrySendControl`], [`Do::TrySendIp`]): the instant, whether at A, the
    /// control frame's type (`None` for an IP packet), and the refusal.
    refused_out: Vec<(u64, bool, Option<u8>, Refused)>,
    /// Every datagram delivered to a machine from its peer: the instant, whether at A,
    /// the datagram's first 12 bytes, whether the machine dropped and counted it, and
    /// how many datagrams it sent in answer.
    delivered: Vec<Given>,
    /// If set: this machine (A?) learns that its peer is suspended from a control frame
    /// of this type, the moment the frame is delivered to it and before the next
    /// datagram is (N85: a hub that acts on the notice a member passes on, control §7,
    /// before it answers the handshake sent behind it).
    acts_on: Option<(bool, u8)>,
    /// The bodies a record states for frames given by hand ([`Body`]). A frame given by
    /// hand at an instant by a machine for which none is stated has the body "by hand".
    bodies: Vec<Body>,
    /// Every INIT sent whole: the instant, whether A sent it, its bytes.
    inits: Vec<Body>,
    /// The sessions each machine (A, then B) held at the end of some instant as ones
    /// made with a previous static key (§2), by index.
    made_old: [Vec<u32>; 2],
    /// Every §8.6 alarm a machine raised on a delivery: the instant, whether at A.
    alarms: Vec<(u64, bool)>,
    /// What each §8.6 alarm named (draft 104), those above and those a packet from
    /// outside raised, in the order they came: the address the wrong tag was counted
    /// against and the end of its mute, if it muted it.
    alarm_named: Vec<([u8; 16], Option<u64>)>,
    /// Every change of a machine's stored pair keys on a delivery: the instant, whether
    /// at A.
    keys_changed: Vec<(u64, bool)>,
    /// The pair-key frames each machine (A, then B) had dropped, counted, in a process
    /// that has since been replaced ([`Do::RunsAs`]): its counters went with it.
    ignored_gone: [u64; 2],
}

/// The body of a control frame given by hand: the instant, whether A sends it, the bytes.
type Body = (u64, bool, Vec<u8>);

/// One datagram delivered to a machine: see [`Sim::delivered`].
type Given = (u64, bool, Vec<u8>, bool, usize);

/// The sessions one machine holds: each one's slot and index.
type Placed = Vec<(Slot, u32)>;

/// The other machine, as this one's roster has it.
fn the_peer(m: &Machine, a: bool) -> Member {
    let (secret, seed) = if a {
        ([0x02; 32], [0x07; 64])
    } else {
        ([0x01; 32], [0x06; 64])
    };
    Member::new(
        m.peer,
        P.dh_public(&secret),
        Box::new(P.kem_keygen(&seed).ek),
    )
}

fn machine(a: bool, shared: &Rc<RefCell<Numbering>>) -> Machine {
    machine_of(a, shared, false)
}

/// The same two machines; with `b_is_hub`, B is a hub and A knows it (N57).
fn machine_of(a: bool, shared: &Rc<RefCell<Numbering>>, b_is_hub: bool) -> Machine {
    machine_with(a, shared, b_is_hub, false, KeyStore::default())
}

/// The machine, as a first process or as one that has restarted with these pair keys on
/// its disk.
fn machine_with(
    a: bool,
    shared: &Rc<RefCell<Numbering>>,
    b_is_hub: bool,
    restarted: bool,
    keys: KeyStore,
) -> Machine {
    machine_ids(a, shared, b_is_hub, restarted, keys, (None, None))
}

/// The same, with another `peer_id` for the machine itself or for its peer where one is
/// given: an identity whose device key was replaced keeps its static keys (N103).
fn machine_ids(
    a: bool,
    shared: &Rc<RefCell<Numbering>>,
    b_is_hub: bool,
    restarted: bool,
    keys: KeyStore,
    replaced: (Option<[u8; 16]>, Option<[u8; 16]>),
) -> Machine {
    let ids = vector("v01-restricted");
    let id = |name: &str| -> [u8; 16] { ids.get("identities").get(name).get("peer_id").array() };
    let (mine, theirs) = if a {
        ("initiator", "responder")
    } else {
        ("responder", "initiator")
    };
    let (mine, theirs) = (
        replaced.0.unwrap_or_else(|| id(mine)),
        replaced.1.unwrap_or_else(|| id(theirs)),
    );
    let (secret, seed, their_secret, their_seed) = if a {
        ([0x01; 32], [0x06; 64], [0x02; 32], [0x07; 64])
    } else {
        ([0x02; 32], [0x07; 64], [0x01; 32], [0x06; 64])
    };
    let me = Identity {
        peer_id: mine,
        network_id: NETWORK,
        static_secret: Zeroizing::new(secret),
        kem: P.kem_keygen(&seed),
        hub: b_is_hub && !a,
    };
    let refresher = mine < theirs;
    let mut entropy = Numbered {
        shared: Rc::clone(shared),
        refresher,
        answering: 0,
        restarted,
        given_init: VecDeque::new(),
        given_resp: VecDeque::new(),
        by_hand: None,
        drew: Vec::new(),
        again_after: Vec::new(),
    };
    let mut endpoint = Endpoint::new(&P, me, Config::default(), OpenGate, &mut entropy, 0);
    endpoint.set_roster(7, [0x1A; 8]);
    let other = Member::new(
        theirs,
        P.dh_public(&their_secret),
        Box::new(P.kem_keygen(&their_seed).ek),
    );
    endpoint.set_member(other.hub(b_is_hub && a), keys);
    Machine {
        endpoint,
        entropy,
        peer: theirs,
    }
}

/// This machine learns that its peer is suspended, not removed ([`Do::Suspend`]).
fn suspend_the_peer(m: &mut Machine, a: bool) {
    let mut peer = the_peer(m, a);
    peer.suspended = true;
    m.endpoint.set_member(peer, KeyStore::default());
}

fn ms(seconds: &Json) -> u64 {
    let s: f64 = seconds.text().parse().expect("a time in seconds");
    (s * 1000.0).round() as u64
}

impl Sim {
    fn new(name: &str, trace: &Json, latency: u64, hands: Vec<(When, bool, Do)>) -> Self {
        let shared = Rc::new(RefCell::new(Numbering::default()));
        Sim {
            a: machine(true, &shared),
            b: machine(false, &shared),
            shared,
            latency,
            flying: VecDeque::new(),
            hands: hands
                .into_iter()
                .map(|(when, a, what)| Hand {
                    when,
                    a,
                    what,
                    done: false,
                })
                .collect(),
            trace: trace.list().to_vec(),
            sent: 0,
            name: name.to_string(),
            free: None,
            watch: Vec::new(),
            kinds: None,
            inject: None,
            ticks: Vec::new(),
            turned: [None; 2],
            held: Vec::new(),
            placed: Vec::new(),
            all: Vec::new(),
            ip_in: Vec::new(),
            control_in: Vec::new(),
            counted: Vec::new(),
            wire: Vec::new(),
            heads: Vec::new(),
            control_on: Vec::new(),
            refused_out: Vec::new(),
            delivered: Vec::new(),
            acts_on: None,
            bodies: Vec::new(),
            inits: Vec::new(),
            made_old: [Vec::new(), Vec::new()],
            alarms: Vec::new(),
            alarm_named: Vec::new(),
            keys_changed: Vec::new(),
            ignored_gone: [0; 2],
        }
    }

    /// Records what a machine sent: each datagram must be the reference's next one.
    fn sent_by(&mut self, from_a: bool, now: u64, datagrams: Vec<Datagram>) {
        self.inits.extend(
            datagrams
                .iter()
                .filter(|d| d.bytes.first() == Some(&0x01))
                .map(|d| (now, from_a, d.bytes.clone())),
        );
        self.all.extend(
            datagrams
                .iter()
                .map(|d| (now, from_a, d.bytes[0], d.bytes.len())),
        );
        self.heads
            .extend(datagrams.iter().filter(|d| d.bytes.len() >= 4).map(|d| {
                let head: [u8; 4] = d.bytes[..4].try_into().expect("4 bytes");
                (now, from_a, head)
            }));
        self.wire
            .extend(datagrams.iter().filter(|d| d.bytes.len() >= 8).map(|d| {
                let index = u32::from_le_bytes(d.bytes[4..8].try_into().expect("4 bytes"));
                (now, from_a, d.bytes[0], index)
            }));
        if let Some(kinds) = &mut self.kinds {
            kinds.extend(datagrams.iter().map(|d| (now, d.bytes[0])));
        }
        if let Some(fate) = self.free {
            for d in datagrams {
                let held = fate(from_a, now, self.sent);
                self.sent += 1;
                if let Some(held) = held {
                    self.flying.push_back(InFlight {
                        arrives: now + self.latency + held,
                        to_a: !from_a,
                        bytes: d.bytes,
                    });
                }
            }
            return;
        }
        for d in datagrams {
            let at = self.sent;
            let label = format!(
                "{}: packet {at} at {now} ms from {}",
                self.name,
                if from_a { "A" } else { "B" }
            );
            let entry = self.trace.get(at).unwrap_or_else(|| {
                panic!(
                    "{label}: the reference's trace has ended; this was sent beyond it: {}",
                    hex(&d.bytes[..16.min(d.bytes.len())])
                )
            });
            let what = entry.get("what").text().to_string();
            assert_eq!(
                entry.get("from").text() == "A",
                from_a,
                "{label}: the reference has {what} here"
            );
            assert_eq!(
                ms(entry.get("t")),
                now,
                "{label}: the reference has {what} at another instant"
            );
            assert_eq!(
                hex(&d.bytes),
                entry.get("packet").text(),
                "{label}: {what} differs"
            );
            self.sent += 1;
            // What is sent to a third party reaches neither machine.
            let to_peer = matches!(entry.get("to").text(), "A" | "B");
            // (A record with no lost packet may leave `lost` out, as N55's does.)
            if to_peer && !matches!(entry.opt("lost"), Some(Json::Bool(true))) {
                self.flying.push_back(InFlight {
                    arrives: now + self.latency + entry.opt("delayed").map_or(0, ms),
                    to_a: !from_a,
                    bytes: d.bytes,
                });
            }
        }
    }

    /// One machine's turn at one instant. Returns whether it did anything.
    fn turn(&mut self, a: bool, now: u64) -> bool {
        let mut acted = false;
        let first_turn = self.turned[usize::from(a)] != Some(now);
        self.turned[usize::from(a)] = Some(now);
        // 1. The packets delivered to it at this instant, in the order they were sent.
        while let Some(at) = self
            .flying
            .iter()
            .position(|f| f.to_a == a && f.arrives <= now)
        {
            let f = self.flying.remove(at).expect("it is there");
            let m = if a { &mut self.a } else { &mut self.b };
            // An INIT, whole or as fragments (a fragment's `frag_id` is the initiator's
            // `sender_index`, §4.8): which handshake this machine is about to answer.
            if f.bytes[0] == 0x01 || (f.bytes[0] == 0x05 && f.bytes[2] == 0x01) {
                let index: [u8; 4] = f.bytes[4..8].try_into().expect("4 bytes");
                m.entropy.answering = *self
                    .shared
                    .borrow()
                    .by_index
                    .get(&index)
                    .expect("a known handshake");
            }
            let before = m.endpoint.counters();
            let out = m
                .endpoint
                .datagram_in(&P, &f.bytes, source_of(!a), now, &mut m.entropy);
            let after = m.endpoint.counters();
            self.delivered.push((
                now,
                a,
                f.bytes[..12.min(f.bytes.len())].to_vec(),
                after.dropped > before.dropped,
                out.send.len(),
            ));
            if after.dropped > before.dropped {
                self.counted.push((now, a, "dropped"));
            }
            if after.limited > before.limited {
                self.counted.push((now, a, "limited"));
            }
            for _ in before.ctype_refused..after.ctype_refused {
                self.counted.push((now, a, "refused"));
            }
            for event in &out.events {
                match event {
                    Event::Alarm {
                        address,
                        muted_until_ms,
                        ..
                    } => {
                        self.alarms.push((now, a));
                        self.alarm_named.push((*address, *muted_until_ms));
                    }
                    Event::KeysChanged { .. } => self.keys_changed.push((now, a)),
                    _ => {}
                }
            }
            self.ip_in.extend(out.ip.iter().map(|_| (now, a)));
            self.control_in
                .extend(out.control.iter().map(|c| (now, a, c.ctype)));
            self.control_on
                .extend(out.control.iter().map(|c| (now, a, c.ctype, c.session)));
            let learned = self.acts_on.is_some_and(|(who, ctype)| {
                who == a && out.control.iter().any(|c| c.ctype == ctype)
            });
            self.sent_by(a, now, out.send);
            if learned {
                suspend_the_peer(if a { &mut self.a } else { &mut self.b }, a);
            }
            acted = true;
        }
        // 2. What the record has a third party send to this machine now (an attacker):
        // in the machine's first turn at this instant, after the packets delivered to
        // it in this turn and before its timers; each answer goes back at once (§10,
        // draft 54: an attacker acts where a hand action does). Its packets are taken
        // from the record as they are, and it takes the next handshake and exchange
        // numbers of §10 as the record says.
        while first_turn && self.free.is_none() {
            let Some(entry) = self.trace.get(self.sent) else {
                break;
            };
            let third_party = !matches!(entry.get("from").text(), "A" | "B");
            let from_outside = third_party
                || self
                    .inject
                    .is_some_and(|taken| taken(entry.get("what").text()));
            let to_me = entry.get("to").text() == if a { "A" } else { "B" };
            if !from_outside || !to_me || ms(entry.get("t")) > now {
                break;
            }
            let bytes = unhex(entry.get("packet").text());
            let what = entry.get("what").text().to_string();
            self.sent += 1;
            let number = |tag: &str| -> Option<u32> {
                what.split(tag)
                    .nth(1)?
                    .trim_end_matches(')')
                    .trim()
                    .parse()
                    .ok()
            };
            let m = if a { &mut self.a } else { &mut self.b };
            {
                let mut shared = self.shared.borrow_mut();
                if let Some(k) = number("(handshake ") {
                    shared.handshakes = k;
                    m.entropy.answering = k;
                }
                if let Some(n) = number("(exchange ") {
                    shared.exchanges = n;
                }
            }
            let out = m.endpoint.datagram_in(
                &P,
                &bytes,
                if third_party {
                    outside_source()
                } else {
                    source_of(!a)
                },
                now,
                &mut m.entropy,
            );
            // What an alarm raised by a packet from outside names (§8.6, draft 104).
            // `alarms` stays what it was: the alarms of the pair's own deliveries.
            for event in &out.events {
                if let Event::Alarm {
                    address,
                    muted_until_ms,
                    ..
                } = event
                {
                    self.alarm_named.push((*address, *muted_until_ms));
                }
            }
            self.sent_by(a, now, out.send);
            acted = true;
        }
        // 2 (the same place). What the vector has it do by hand.
        acted |= self.by_hand(a, now, false);
        // 3. What is due: after what the vector has it do by hand at this instant (§10).
        loop {
            let m = if a { &mut self.a } else { &mut self.b };
            if !m.endpoint.next_deadline().is_some_and(|d| d <= now) {
                break;
            }
            let out = m.endpoint.tick(&P, now, &mut m.entropy);
            if self.ticks.last() != Some(&(now, a)) {
                self.ticks.push((now, a));
            }
            let quiet = out.send.is_empty();
            self.sent_by(a, now, out.send);
            acted = true;
            let m = if a { &self.a } else { &self.b };
            if quiet && m.endpoint.next_deadline().is_some_and(|d| d <= now) {
                // The same deadline again with nothing sent: asked once more it must move.
                let m = if a { &mut self.a } else { &mut self.b };
                let again = m.endpoint.tick(&P, now, &mut m.entropy);
                assert!(
                    !m.endpoint.next_deadline().is_some_and(|d| d <= now),
                    "{}: a deadline at {now} ms never passes",
                    self.name
                );
                self.sent_by(a, now, again.send);
                break;
            }
        }
        // 4. What the vector has it do by hand after an event of this instant (§10,
        // draft 99).
        acted |= self.by_hand(a, now, true);
        acted
    }

    /// What the vector has a machine do by hand at this instant: the actions that come
    /// first in its turn, or (`after_due`) those a record ties to an event of the
    /// instant, which come after it has been asked what is due. Returns whether it did
    /// anything.
    fn by_hand(&mut self, a: bool, now: u64, after_due: bool) -> bool {
        let mut acted = false;
        for i in 0..self.hands.len() {
            let h = &self.hands[i];
            let due = match h.when {
                When::At(t) | When::AtAfterDue(t) => t <= now,
                When::AfterPackets(n) => self.sent >= n,
            };
            if h.done || h.a != a || !due || matches!(h.when, When::AtAfterDue(_)) != after_due {
                continue;
            }
            let what = h.what;
            self.hands[i].done = true;
            // The body of a control frame given now: the record's, where it states one.
            let body: Vec<u8> = self
                .bodies
                .iter()
                .find(|b| b.0 == now && b.1 == a)
                .map_or_else(|| b"by hand".to_vec(), |b| b.2.clone());
            let m = if a { &mut self.a } else { &mut self.b };
            let mut out = Output::default();
            match what {
                Do::Connect => {
                    // By hand: not held by the back-off (§9.1, draft 40).
                    let _ = m
                        .endpoint
                        .connect_by_hand(&P, &m.peer, now, &mut m.entropy, &mut out);
                }
                Do::Want => {
                    let _ = m
                        .endpoint
                        .connect(&P, &m.peer, now, &mut m.entropy, &mut out);
                }
                Do::HubRecord(suites) => {
                    assert!(m.endpoint.join_hub_suites(&m.peer, suites));
                }
                Do::Lists(own, theirs) => {
                    m.endpoint.clock(now);
                    m.endpoint.set_suites(own);
                    let peer = the_peer(m, a).suites(theirs);
                    m.endpoint.set_member(peer, KeyStore::default());
                }
                Do::Refresh => {
                    m.endpoint
                        .refresh_pair_key(&P, &m.peer, now, &mut m.entropy, &mut out)
                }
                Do::Reimage => {
                    // §10 (draft 52): a machine that starts again is a new process,
                    // a reimage as a restart: `bk` 5C…, `rk` 5B…, and no pair key.
                    *m = machine_with(a, &self.shared, false, true, KeyStore::default());
                }
                Do::RunsAs(id) => {
                    // What the old process counted goes with it: kept for the run's end.
                    self.ignored_gone[usize::from(!a)] += m.endpoint.counters().pair_key_ignored;
                    let peer = m.peer;
                    *m = machine_ids(
                        a,
                        &self.shared,
                        false,
                        now > 0,
                        KeyStore::default(),
                        (Some(id), Some(peer)),
                    );
                }
                Do::PeerIs(id) => {
                    m.endpoint.clock(now);
                    m.endpoint.remove_member(&m.peer);
                    m.peer = id;
                    let peer = the_peer(m, a);
                    m.endpoint.set_member(peer, KeyStore::default());
                }
                #[cfg(feature = "test-hooks")]
                Do::Restart => {
                    let kept = m.endpoint.stored_keys(&m.peer);
                    let keys = kept.map_or_else(KeyStore::default, |k| {
                        KeyStore::new(
                            k.current.map(|key| StoredKey::loaded(&P, key)),
                            k.previous.map(|key| StoredKey::loaded(&P, key)),
                        )
                    });
                    *m = machine_with(a, &self.shared, false, true, keys);
                }
                #[cfg(feature = "test-hooks")]
                Do::HoldCookie(until) => {
                    assert!(m.endpoint.give_cookie(&m.peer, N58_COOKIE, until));
                    assert!(m.endpoint.set_small_path(&m.peer, &NO_TARGET, true, now));
                }
                Do::Rotate => {
                    m.endpoint.submit_rotation(
                        &P,
                        Zeroizing::new([0x39; 32]),
                        P.kem_keygen(&[0x3A; 64]),
                    );
                    assert!(m.endpoint.apply_rotation(8));
                }
                Do::Suspend => suspend_the_peer(m, a),
                Do::EndSuspension => {
                    let peer = the_peer(m, a);
                    m.endpoint.clock(now);
                    m.endpoint.set_member(peer, KeyStore::default());
                }
                Do::Suspended(suspended) => {
                    m.endpoint.clock(now);
                    m.endpoint.set_suspended(suspended);
                }
                Do::Lease(lease_out) => {
                    let mut peer = the_peer(m, a);
                    peer.lease_out = lease_out;
                    m.endpoint.clock(now);
                    m.endpoint.set_member(peer, KeyStore::default());
                }
                Do::SendControl(ctype) => {
                    let frame = ControlOut { ctype, body: &body };
                    m.endpoint
                        .send_control(&P, &m.peer, &frame, now, &mut m.entropy, &mut out)
                        .unwrap_or_else(|e| {
                            panic!(
                                "{}: the frame {ctype:#04x} at {now} ms was refused: {e:?}",
                                self.name
                            )
                        });
                }
                Do::TrySendControl(ctype) => {
                    let frame = ControlOut { ctype, body: &body };
                    if let Err(e) =
                        m.endpoint
                            .send_control(&P, &m.peer, &frame, now, &mut m.entropy, &mut out)
                    {
                        self.refused_out.push((now, a, Some(ctype), e));
                    }
                }
                #[cfg(feature = "test-hooks")]
                Do::SendControlOnHeldBefore(before, ctype) => {
                    let then = &self
                        .held
                        .iter()
                        .rev()
                        .find(|(when, _)| *when < before)
                        .expect("an instant before it")
                        .1[usize::from(!a)];
                    let frame = ControlOut { ctype, body: &body };
                    for (index, _) in then {
                        let still = Slot::ALL
                            .into_iter()
                            .filter_map(|slot| m.endpoint.session(&m.peer, slot))
                            .any(|(held, _)| held == *index);
                        if still {
                            assert!(
                                m.endpoint
                                    .send_control_on(&P, &m.peer, *index, &frame, now, &mut out),
                                "{}: a frame by hand on the session {index:08x} at {now} ms",
                                self.name
                            );
                        }
                    }
                }
                Do::Impostor | Do::OutsideInit(_) => {
                    // The peer's `peer_id` and X25519 secret, an ML-KEM key of its own,
                    // no pair key. It takes §10's next handshake number.
                    let shows = match what {
                        Do::OutsideInit(epoch) => epoch,
                        _ => 7,
                    };
                    let (secret, my_secret, my_seed) = if a {
                        ([0x02; 32], [0x01; 32], [0x06; 64])
                    } else {
                        ([0x01; 32], [0x02; 32], [0x07; 64])
                    };
                    let me = Identity {
                        peer_id: m.peer,
                        network_id: NETWORK,
                        static_secret: Zeroizing::new(secret),
                        kem: P.kem_keygen(&[0x5A; 64]),
                        hub: false,
                    };
                    let mut entropy = Numbered {
                        shared: Rc::clone(&self.shared),
                        refresher: false,
                        answering: 0,
                        restarted: true,
                        given_init: VecDeque::new(),
                        given_resp: VecDeque::new(),
                        by_hand: None,
                        drew: Vec::new(),
                        again_after: Vec::new(),
                    };
                    let mut impostor =
                        Endpoint::new(&P, me, Config::default(), OpenGate, &mut entropy, now);
                    impostor.set_roster(shows, [0x1A; 8]);
                    let ids = vector("v01-restricted");
                    let victim: [u8; 16] = ids
                        .get("identities")
                        .get(if a { "initiator" } else { "responder" })
                        .get("peer_id")
                        .array();
                    impostor.set_member(
                        Member::new(
                            victim,
                            P.dh_public(&my_secret),
                            Box::new(P.kem_keygen(&my_seed).ek),
                        ),
                        KeyStore::default(),
                    );
                    let mut first = Output::default();
                    impostor
                        .connect(&P, &victim, now, &mut entropy, &mut first)
                        .expect("the impostor starts a handshake");
                    let init = first.send.remove(0).bytes;
                    m.entropy.answering = self.shared.borrow().handshakes;
                    let resp =
                        m.endpoint
                            .datagram_in(&P, &init, outside_source(), now, &mut m.entropy);
                    if matches!(what, Do::OutsideInit(_)) {
                        // The INIT alone: it is answered, and no CONF comes for it.
                        assert!(
                            !resp.send.is_empty(),
                            "{}: the outsider's INIT is answered at {now} ms",
                            self.name
                        );
                    } else {
                        let conf = impostor.datagram_in(
                            &P,
                            &resp.send[0].bytes,
                            source_of(a),
                            now,
                            &mut entropy,
                        );
                        let ack = m.endpoint.datagram_in(
                            &P,
                            &conf.send[0].bytes,
                            outside_source(),
                            now,
                            &mut m.entropy,
                        );
                        assert!(
                            !ack.send.is_empty(),
                            "{}: the impostor's handshake completes at {now} ms",
                            self.name
                        );
                    }
                }
                Do::TakeRotation => {
                    let rotated = Member::new(
                        m.peer,
                        P.dh_public(&[0x39; 32]),
                        Box::new(P.kem_keygen(&[0x3A; 64]).ek),
                    );
                    m.endpoint.set_member(rotated, KeyStore::default());
                }
                Do::RotateV13 => {
                    m.endpoint.clock(now);
                    m.endpoint.submit_rotation(
                        &P,
                        Zeroizing::new([0x29; 32]),
                        P.kem_keygen(&[0x2A; 64]),
                    );
                    assert!(m.endpoint.apply_rotation(8));
                }
                Do::SubmitV13 => {
                    m.endpoint.clock(now);
                    m.endpoint.submit_rotation(
                        &P,
                        Zeroizing::new([0x29; 32]),
                        P.kem_keygen(&[0x2A; 64]),
                    );
                }
                Do::SubmitN55 => {
                    m.endpoint.clock(now);
                    m.endpoint.submit_rotation(
                        &P,
                        Zeroizing::new([0x39; 32]),
                        P.kem_keygen(&[0x3A; 64]),
                    );
                }
                Do::ApplyRotation => {
                    m.endpoint.clock(now);
                    assert!(m.endpoint.apply_rotation(8));
                }
                Do::WithdrawRotation => {
                    m.endpoint.clock(now);
                    assert!(m.endpoint.withdraw_rotation());
                }
                Do::TakeRotationV13 => {
                    let rotated = Member::new(
                        m.peer,
                        P.dh_public(&[0x29; 32]),
                        Box::new(P.kem_keygen(&[0x2A; 64]).ek),
                    );
                    m.endpoint.clock(now);
                    m.endpoint.set_member(rotated, KeyStore::default());
                }
                Do::Roster(epoch) => {
                    m.endpoint.set_roster(epoch, [0x1A; 8]);
                }
                #[cfg(feature = "test-hooks")]
                Do::Erase(index) => {
                    let erased =
                        m.endpoint
                            .erase_session(&m.peer, u32::from_le_bytes(index), &mut out);
                    assert!(
                        erased,
                        "{}: no session {} to erase at {now} ms",
                        self.name,
                        hex(&index)
                    );
                }
                Do::SmallPath => {
                    assert!(m.endpoint.set_small_path(&m.peer, &NO_TARGET, true, now));
                }
                Do::TrySendIp => {
                    let mut packet = [0u8; 32];
                    packet[..10].copy_from_slice(&[0x45, 0, 0, 0x14, 0, 0, 0x40, 0, 0x40, 0x06]);
                    packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
                    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
                    let ip = IpOut {
                        class: Class::Ip,
                        lane: 0,
                        packet: &packet,
                    };
                    if let Err(e) =
                        m.endpoint
                            .send_ip(&P, &m.peer, &ip, now, &mut m.entropy, &mut out)
                    {
                        self.refused_out.push((now, a, None, e));
                    }
                }
                Do::SendIp => {
                    // §10's IP packet: a 20-byte IPv4 header, padded to 32 bytes.
                    let mut packet = [0u8; 32];
                    packet[..10].copy_from_slice(&[0x45, 0, 0, 0x14, 0, 0, 0x40, 0, 0x40, 0x06]);
                    packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
                    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
                    let ip = IpOut {
                        class: Class::Ip,
                        lane: 0,
                        packet: &packet,
                    };
                    m.endpoint
                        .send_ip(&P, &m.peer, &ip, now, &mut m.entropy, &mut out)
                        .unwrap_or_else(|e| {
                            panic!(
                                "{}: the IP packet at {now} ms was refused: {e:?}",
                                self.name
                            )
                        });
                }
            }
            self.sent_by(a, now, out.send);
            acted = true;
        }
        acted
    }

    /// The next instant at which anything happens.
    fn next_instant(&self) -> Option<u64> {
        let hands = self
            .hands
            .iter()
            .filter(|h| !h.done)
            .filter_map(|h| match h.when {
                When::At(t) | When::AtAfterDue(t) => Some(t),
                When::AfterPackets(_) => None,
            });
        let outside = self
            .trace
            .get(self.sent)
            .filter(|e| {
                self.free.is_none()
                    && (!matches!(e.get("from").text(), "A" | "B")
                        || self.inject.is_some_and(|taken| taken(e.get("what").text())))
            })
            .map(|e| ms(e.get("t")));
        self.flying
            .iter()
            .map(|f| f.arrives)
            .chain(outside)
            .chain(self.a.endpoint.next_deadline())
            .chain(self.b.endpoint.next_deadline())
            .chain(hands)
            .min()
    }

    /// Runs the vector to its end, and checks that everything the reference recorded
    /// was sent.
    fn run(&mut self, end: u64) {
        let mut now = 0;
        let mut instants = 0;
        loop {
            // At one instant the machines take turns, V1's initiator first, until
            // neither has anything left to do at it.
            let mut rounds = 0;
            loop {
                let a = self.turn(true, now);
                let b = self.turn(false, now);
                if !a && !b {
                    break;
                }
                rounds += 1;
                assert!(
                    rounds < 1_000,
                    "{}: the instant {now} ms never ends",
                    self.name
                );
            }
            let sessions = |m: &Machine| -> Vec<(u32, Kind)> {
                Slot::ALL
                    .into_iter()
                    .filter_map(|slot| m.endpoint.session(&m.peer, slot))
                    .collect()
            };
            self.held
                .push((now, [sessions(&self.a), sessions(&self.b)]));
            let placed = |m: &Machine| -> Placed {
                Slot::ALL
                    .into_iter()
                    .filter_map(|slot| Some((slot, m.endpoint.session(&m.peer, slot)?.0)))
                    .collect()
            };
            self.placed.push((now, [placed(&self.a), placed(&self.b)]));
            for (at, m) in [(0, &self.a), (1, &self.b)] {
                for slot in Slot::ALL {
                    if let Some((x, _)) = m.endpoint.session(&m.peer, slot)
                        && m.endpoint.session_old_key(&m.peer, slot) == Some(true)
                        && !self.made_old[at].contains(&x)
                    {
                        self.made_old[at].push(x);
                    }
                }
            }
            for a in [true, false] {
                let m = if a { &self.a } else { &self.b };
                let has = matches!(
                    m.endpoint.session(&m.peer, Slot::Current),
                    Some((_, Kind::Normal))
                );
                let before = self
                    .watch
                    .iter()
                    .rev()
                    .find(|w| w.1 == a)
                    .is_some_and(|w| w.2);
                if has != before {
                    self.watch.push((now, a, has));
                }
            }
            match self.next_instant() {
                Some(next) if next <= end => {
                    assert!(
                        next > now,
                        "{}: time does not move on from {now} ms",
                        self.name
                    );
                    now = next;
                }
                _ => break,
            }
            instants += 1;
            assert!(instants < 100_000, "{}: too many instants", self.name);
        }
        if self.free.is_some() {
            return;
        }
        assert_eq!(
            self.sent,
            self.trace.len(),
            "{}: the reference's next packet was never sent: {} at {} s",
            self.name,
            self.trace
                .get(self.sent)
                .map_or("?", |e| e.get("what").text()),
            self.trace.get(self.sent).map_or("?", |e| e.get("t").text()),
        );
    }

    /// The reference's own account of the run, beside its packets: for each machine the
    /// timers that fired (`timer firings, A` and `B`) and what happened (`A events`,
    /// `B events`). The packets are compared one by one as they are sent; this compares
    /// what no packet shows:
    /// - **each timer firing:** this machine had something due at that instant and was
    ///   asked for it. (Three kinds of firing have no deadline here and are passed
    ///   over, each for a reason given where it is done.)
    /// - **each session the record says was created or Established:** this machine
    ///   holds a session with that index and of that kind at the end of that instant,
    ///   unless the record erases it at the same instant.
    /// - **each session the record says was erased** (by `KEEP_PREVIOUS`,
    ///   `REJECT_AFTER`, a normal session's arrival, or a wrong pair-key tag, §8.6): this machine held it before
    ///   that instant, unless it was made then, and does not hold it after.
    ///
    /// What is NOT compared: the wording of a line, and the lines that only repeat a
    /// packet ("sent PK1 on...", "got RESP...").
    fn check_account(&self, record: &Json) {
        let mut differ: Vec<String> = Vec::new();
        // The index a line names after "session ", if it names one (eight hex digits).
        let index_of = |word: &str| -> Option<u32> {
            let hex8: String = word.chars().take_while(char::is_ascii_hexdigit).collect();
            // Only eight hex digits are an index: "session erased;" names none (N58).
            if hex8.len() != 8 {
                return None;
            }
            let bytes: [u8; 4] = unhex(&hex8).try_into().ok()?;
            Some(u32::from_le_bytes(bytes))
        };
        let after = |text: &str, mark: &str| -> Option<String> {
            let at = text.find(mark)? + mark.len();
            text[at..].split(' ').next().map(str::to_string)
        };
        let kind_of = |word: &str| match word {
            "restricted" => Kind::Restricted,
            "normal" => Kind::Normal,
            "control-only" => Kind::ControlOnly,
            other => panic!("{}: a session kind {other:?}", self.name),
        };
        for (which, a) in [("A", true), ("B", false)] {
            let at = usize::from(!a);
            let held_at = |t: u64| -> &Vec<(u32, Kind)> {
                &self
                    .held
                    .iter()
                    .rev()
                    .find(|(when, _)| *when <= t)
                    .unwrap_or_else(|| panic!("{}: nothing happened by {t} ms", self.name))
                    .1[at]
            };
            let held_before = |t: u64| -> Vec<(u32, Kind)> {
                self.held
                    .iter()
                    .rev()
                    .find(|(when, _)| *when < t)
                    .map(|(_, both)| both[at].clone())
                    .unwrap_or_default()
            };
            if let Some(firings) = record.opt(&format!("timer firings, {which}")) {
                for firing in firings.list() {
                    let pair = firing.list();
                    let (t, what) = (pair[0].text(), pair[1].text());
                    // Three of the record's "timers" have no deadline of their own here:
                    // - "§8.5: committed...": this machine starts that handshake at once
                    //   at the commit;
                    // - "back-off over; no retry (...)": the record's timer that finds
                    //   nothing to do. This machine sets no deadline for nothing;
                    // - "REKEY_AFTER on ...": §5 has the initiator start the handshake
                    //   "when it next has something to send", so here it starts at that
                    //   send. Its INIT is in the trace, compared there.
                    if what.starts_with("§8.5:")
                        || what.starts_with("back-off over; no retry")
                        || what.starts_with("REKEY_AFTER on ")
                    {
                        continue;
                    }
                    let t = ms(&Json::Number(t.trim_start_matches("t=").to_string()));
                    if !self.ticks.contains(&(t, a)) {
                        differ.push(format!("{}: the record's timer of {which} at {t} ms ({what}): this machine had nothing due then", self.name));
                    }
                }
            }
            let Some(events) = record.opt(&format!("{which} events")) else {
                continue;
            };
            let lines: Vec<(u64, &str)> = events
                .list()
                .iter()
                .map(|e| {
                    let (t, rest) = e.text().split_once(' ').expect("t=... and a line");
                    (
                        ms(&Json::Number(t.trim_start_matches("t=").to_string())),
                        rest,
                    )
                })
                .collect();
            // A line "erased own handshake N (AwaitResp): the normal session X is
            // Established and its INIT names …" (K5P draft 91) erases a HANDSHAKE: the
            // session it names is the one that became Established, and is not erased.
            let erases_session =
                |line: &str| line.contains("erased") && !line.contains("erased own handshake ");
            // A restart erases every session the process held, and its line names none:
            // "restarted: a new process (…); every session erased; …". A session the
            // record has the machine make and lose in one instant (N101 (a): its ACK
            // goes out, and it restarts) is erased by that line.
            let erased_at = |t: u64, index: u32| {
                lines.iter().any(|(when, line)| {
                    *when == t
                        && erases_session(line)
                        && (after(line, "session ").is_some_and(|w| index_of(&w) == Some(index))
                            || (line.starts_with("restarted:")
                                && line.contains("every session erased")))
                })
            };
            let made_at = |t: u64, index: u32| {
                lines.iter().any(|(when, line)| {
                    *when == t
                        && (line.contains("created a ") || line.contains(" Established"))
                        && after(line, "session ").is_some_and(|w| index_of(&w) == Some(index))
                })
            };
            for (t, line) in &lines {
                let Some(index) = after(line, "session ").and_then(|w| index_of(&w)) else {
                    continue;
                };
                if line.contains("erased own handshake ") {
                    // The session this line names is Established at that instant, and
                    // the machine holds it. (That the handshake is gone is what the
                    // trace shows: the record has no resend of its INIT.)
                    if !held_at(*t).iter().any(|(i, _)| *i == index) {
                        differ.push(format!(
                            "{}: {which} at {t} ms: the record says {line:?}, and this machine does not hold that session",
                            self.name
                        ));
                    }
                } else if line.contains("erased") {
                    if held_at(*t).iter().any(|(i, _)| *i == index) {
                        differ.push(format!(
                            "{}: {which} at {t} ms: the record says {line:?}, and this machine still holds it",
                            self.name
                        ));
                    }
                    if !(made_at(*t, index) || held_before(*t).iter().any(|(i, _)| *i == index)) {
                        differ.push(format!(
                            "{}: {which} at {t} ms: the record says {line:?}, and this machine did not hold it before",
                            self.name
                        ));
                    }
                } else if let Some(kind) = after(line, "created a ")
                    .or_else(|| after(line, "own ").filter(|_| line.contains(" Established")))
                {
                    let kind = kind_of(&kind);
                    if !(erased_at(*t, index) || held_at(*t).contains(&(index, kind))) {
                        differ.push(format!(
                            "{}: {which} at {t} ms: the record says {line:?}; this machine holds {:x?}",
                            self.name,
                            held_at(*t)
                        ));
                    }
                }
            }
        }
        assert!(
            differ.is_empty(),
            "{} differences from the record's own account:\n{}",
            differ.len(),
            differ.join("\n")
        );
    }

    /// Compares what both sides hold at the end with the reference's record.
    fn check_end(&self, record: &Json) {
        self.check_account(record);
        let id = |j: &Json| match j {
            Json::Null => None,
            other => Some(other.array::<8>()),
        };
        let index = |j: &Json| match j {
            Json::Null => None,
            other => Some(u32::from_le_bytes(other.array::<4>())),
        };
        for (m, keys, sessions) in [(&self.a, "A (O)", "A"), (&self.b, "B (R)", "B")] {
            let want = record.get("keys at the end").get(keys);
            let have = m.endpoint.pair_keys(&m.peer).expect("known");
            assert_eq!(
                have.current,
                id(want.get("current")),
                "{}: {keys} current",
                self.name
            );
            assert_eq!(
                have.previous,
                id(want.get("previous")),
                "{}: {keys} previous",
                self.name
            );
            assert_eq!(
                have.pending,
                id(want.get("pending")),
                "{}: {keys} pending",
                self.name
            );
            assert_eq!(
                if have.done { "Done" } else { "Idle" },
                want.get("state").text(),
                "{}: {keys}",
                self.name
            );
            let want = record.get("sessions at the end").get(sessions);
            let slot = |s: Slot| m.endpoint.session(&m.peer, s).map(|(i, _)| i);
            assert_eq!(
                slot(Slot::Current),
                index(want.get("current")),
                "{}: {sessions} current",
                self.name
            );
            // Two restricted slots, by who initiated (K5P d34); the records name both.
            assert_eq!(
                slot(Slot::RestrictedMine),
                index(want.get("restricted slot, initiated here")),
                "{}: {sessions} restricted, initiated here",
                self.name
            );
            assert_eq!(
                slot(Slot::RestrictedTheirs),
                index(want.get("restricted slot, initiated by the peer")),
                "{}: {sessions} restricted, initiated by the peer",
                self.name
            );
            assert_eq!(
                slot(Slot::ControlOnly),
                index(want.get("control-only slot")),
                "{}: {sessions}",
                self.name
            );
            let mut previous: Vec<u32> = want
                .get("previous")
                .list()
                .iter()
                .map(|j| index(j).expect("an index"))
                .collect();
            // Every previous session it still holds (at most four, §5): the same ones
            // as the record's, whatever their order.
            let mut held: Vec<u32> = [
                Slot::Previous,
                Slot::Earlier(1),
                Slot::Earlier(2),
                Slot::Earlier(3),
            ]
            .into_iter()
            .filter_map(slot)
            .collect();
            held.sort_unstable();
            previous.sort_unstable();
            assert_eq!(held, previous, "{}: {sessions} previous", self.name);
        }
    }
}

const A: bool = true;
const B: bool = false;

#[test]
fn v9_pk3_lost_and_the_conf_commits_the_pending_key() {
    let file = vector("v09-pk3-lost");
    // V1 and V8 at 0 with PK3 lost; R starts the second handshake by hand at 0.3 s.
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(300), B, Do::Connect),
    ];
    let mut sim = Sim::new("V9", file.get("trace"), 0, hands);
    sim.run(11_000);
    sim.check_end(&file);
}

#[test]
fn v12_simultaneous_initiation_crossing() {
    let file = vector("v12-simultaneous");
    let v = file.get("crossing");
    // 10 ms a packet; B starts handshake 3 by hand at the instant A starts its own.
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(60), B, Do::Connect),
    ];
    for t in [1_500u64, 2_000, 5_000, 9_000] {
        hands.push((When::At(t), A, Do::SendIp));
        hands.push((When::At(t), B, Do::SendIp));
    }
    let mut sim = Sim::new("V12 crossing", v.get("trace"), 10, hands);
    sim.run(10_000);
    sim.check_end(v);
}

#[test]
fn v12_simultaneous_initiation_a_first() {
    let file = vector("v12-simultaneous");
    let v = file.get("A first");
    // No latency; B starts handshake 3 by hand when A's handshake completes: after the
    // twelfth packet of the run, the ACK of handshake 2.
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::AfterPackets(12), B, Do::Connect),
    ];
    for t in [1_500u64, 2_000, 5_000, 9_000] {
        hands.push((When::At(t), A, Do::SendIp));
        hands.push((When::At(t), B, Do::SendIp));
    }
    let mut sim = Sim::new("V12 A first", v.get("trace"), 0, hands);
    sim.run(10_000);
    sim.check_end(v);
}

#[test]
fn v16_a_stale_pk3_after_an_outage() {
    let file = vector("v16-stale-pk3");
    // After V1, V8 and V2 at 0: a refresh by hand at 10 s; PK3 lost and the path down
    // until 700 s (the record marks every packet lost in between); then R is made to
    // start a handshake.
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(10_000), B, Do::Refresh),
        (When::At(700_000), B, Do::Connect),
    ];
    let mut sim = Sim::new("V16", file.get("trace"), 0, hands);
    sim.run(715_000);
    sim.check_end(&file);
}

#[test]
fn v17_ten_handshakes_by_r_each_naming_the_new_key() {
    let file = vector("v17-pk-ack");
    // After V1, V8 and V2 at 0: a complete second exchange at 1 s; then R starts a
    // handshake by hand at 5 s and every 10 s after, ten in all.
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), B, Do::Refresh),
    ];
    for n in 0..10u64 {
        hands.push((When::At(5_000 + 10_000 * n), B, Do::Connect));
    }
    let mut sim = Sim::new("V17", file.get("trace"), 0, hands);
    sim.run(106_000);
    sim.check_end(&file);
}

/// N45 and N46 share their start: both machines send a restricted INIT at 0 and every
/// packet takes 10 ms, so the two handshakes cross.
fn first_contact(name: &str, case: &str, more: Vec<(When, bool, Do)>) {
    let file = vector("n45-n46-first-contact");
    let v = file.get(case);
    let mut hands = vec![(When::At(0), A, Do::Connect), (When::At(0), B, Do::Connect)];
    hands.extend(more);
    let mut sim = Sim::new(name, v.get("trace"), 10, hands);
    sim.run(1_000);
    sim.check_end(v);
    assert_eq!(
        u64::from(sim.shared.borrow().exchanges),
        v.get("exchanges begun").number(),
        "{name}: exchanges begun"
    );
}

/// N45: each end holds both restricted sessions, one in each slot; R starts ONE exchange,
/// on the session Established first; the pair ends on a normal session. (The record's
/// state at 0.04 s, both restricted sessions held, is not compared here: the packets
/// that follow from it are.)
#[test]
fn n45_a_simultaneous_first_contact_begins_one_exchange() {
    first_contact("N45", "N45", Vec::new());
}

/// N46 (committed): A's ACK of handshake 2 is held 20 ms more (the record's `delayed`),
/// so R has committed before its own restricted session is Established: the exchange is
/// under way, and no second one starts.
#[test]
fn n46_a_second_restricted_session_after_the_commit_begins_nothing() {
    first_contact("N46 committed", "N46 committed", Vec::new());
}

/// N46 (erased): the same, and the session R committed on is erased by hand at 0.05 s,
/// once R has sent PK3 (the eleventh packet of the run): nothing is under way when R's
/// own restricted session is Established, and a second exchange starts in it. At 60, 80
/// and 100 ms both machines send, and the record has A's packets first (§10: "where both
/// machines act at the same instant, V1's initiator goes first").
#[cfg(feature = "test-hooks")]
#[test]
fn n46_the_committed_session_erased_and_a_second_exchange_begins() {
    let erase = (
        When::AfterPackets(11),
        B,
        Do::Erase([0x0E, 0x0F, 0x10, 0x11]),
    );
    first_contact("N46 erased", "N46 erased", vec![erase]);
}

/// §8.4's row "that session is erased", for the case the reference was corrected on: R
/// is in AwaitPK2 on a restricted session when a normal session is Established and
/// erases it. R abandons the exchange with the trigger pending, and starts again on the
/// normal session.
///
/// N46 (erased)'s inputs with one change: what A sends at 70 ms, its PK2 of the second
/// exchange, is lost. So R (B) is still in AwaitPK2 on its own restricted session when
/// A's CONF of handshake 3 creates the normal session at 90 ms. (R's first PK1 resend is
/// at 500 ms after it was sent, long after.) Nothing is compared with a record: no
/// vector has this run.
#[cfg(feature = "test-hooks")]
#[test]
fn r_in_await_pk2_on_a_restricted_session_that_a_normal_one_erases_starts_again() {
    fn fate(from_a: bool, now: u64, nth: usize) -> Option<u64> {
        if from_a && now == 70 {
            None
        } else if nth == 6 {
            Some(20) // A's ACK of handshake 2, held as in N46
        } else {
            Some(0)
        }
    }
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(0), B, Do::Connect),
        (
            When::AfterPackets(11),
            B,
            Do::Erase([0x0E, 0x0F, 0x10, 0x11]),
        ),
    ];
    let name = "AwaitPK2, its session erased by a normal one";
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 10, hands);
    sim.free = Some(fate);
    sim.run(1_000);

    let first: [u8; 8] = vector("n45-n46-first-contact")
        .get("N45")
        .get("pair key at the end")
        .array();
    assert_eq!(
        sim.shared.borrow().exchanges,
        3,
        "{name}: the second exchange was abandoned and a third begun"
    );
    let a = sim.a.endpoint.pair_keys(&sim.a.peer).expect("known");
    let b = sim.b.endpoint.pair_keys(&sim.b.peer).expect("known");
    assert!(b.refresher, "{name}: B is R");
    assert!(b.current.is_some(), "{name}: R has a key");
    assert_ne!(b.current, Some(first), "{name}: a newer key than the first");
    assert_eq!(a.current, b.current, "{name}: both ends on the same key");
    assert_eq!(
        b.previous,
        Some(first),
        "{name}: the first key is the previous one"
    );
    assert_eq!(b.pending, None, "{name}: nothing pending at R");
    assert!(!b.done, "{name}: R is Idle");
    for (m, who) in [(&sim.a, "A"), (&sim.b, "B")] {
        let slot = |s: Slot| m.endpoint.session(&m.peer, s);
        assert!(
            slot(Slot::Current).is_some(),
            "{name}: {who} has a normal session"
        );
        assert!(slot(Slot::RestrictedMine).is_none(), "{name}: {who}");
        assert!(slot(Slot::RestrictedTheirs).is_none(), "{name}: {who}");
    }
}

/// Draft 36's clocked negative vectors (§8.4's dead session, §9.1's back-off after a
/// restricted completion), each after V1, V8 and V2 at 0, compared packet by packet.
fn dead_session(case: &str, hands: Vec<(When, bool, Do)>, end: u64) {
    let file = vector("n34d-n34b-n47-n49-dead-session");
    let v = file.get(case);
    let mut all = vec![(When::At(0), A, Do::Connect)];
    all.extend(hands);
    let mut sim = Sim::new(case, v.get("trace"), 0, all);
    sim.run(end);
    sim.check_end(v);
}

/// N34b (one case since draft 50), every packet of the reference's clocked record: R
/// restarts without its pair keys and handshakes restricted; O's stale session is alive
/// and O has sent nothing on it. When the restricted session becomes Established O
/// sends a `PK_PING` on the stale session (§8.5, draft 51); it ignores R's `PK1` until
/// that session is dead 15 s later, and takes R's next resend.
#[test]
fn n34b_o_pings_its_stale_session_and_takes_pk1_once_it_is_dead() {
    let hands = vec![
        (When::At(5_000), B, Do::Reimage),
        (When::At(10_000), B, Do::Connect),
    ];
    dead_session("N34b", hands, 45_000);
}

/// Draft 50's clocked vector N59, each case after V1, V8 and V2 at 0, compared packet
/// by packet. The record's own trace says which packets are lost (every INIT of R's).
fn dead_current_session(case: &str, hands: Vec<(When, bool, Do)>, end: u64) {
    let file = vector("n59-dead-current-session");
    let v = file.get(case);
    let mut all = vec![(When::At(0), A, Do::Connect)];
    all.extend(hands);
    let mut sim = Sim::new(case, v.get("trace"), 0, all);
    sim.run(end);
    sim.check_end(v);
}

/// N59 (a): O restarts without its pair keys and handshakes restricted; R holds a stale
/// normal session, has sent nothing on it, and none of its INITs arrives (a hub's
/// case). R sends a `PK_PING` when the restricted session becomes Established; 15 s
/// later its session is dead and the restricted session already there is the trigger
/// (§8.4, draft 50).
#[test]
fn n59_a_r_that_starts_no_handshake_pings_and_starts_on_the_restricted_session() {
    let hands = vec![
        (When::At(5_000), A, Do::Reimage),
        (When::At(10_000), A, Do::Connect),
    ];
    dead_current_session("N59 (a)", hands, 45_000);
}

/// N59 (b): the same with R in AwaitPK2 on the stale session (its refresh by hand at
/// 6 s, nothing answers the `PK1`). No `PK_PING`: the 15 s already run. When the session
/// is dead R abandons that exchange and starts a new one on the restricted session.
#[test]
fn n59_b_r_in_await_pk2_on_the_dead_session_starts_again_on_the_restricted_one() {
    let hands = vec![
        (When::At(5_000), A, Do::Reimage),
        (When::At(6_000), B, Do::Refresh),
        (When::At(10_000), A, Do::Connect),
    ];
    dead_current_session("N59 (b)", hands, 45_000);
}

/// N55, every packet of the reference's clocked record to 60 s: O (A) has rotated its
/// static keys; R (B) is behind on the roster and at 10 s handshakes to O's OLD key by
/// hand. O answers (the 24 hours), and drops every `PK1` in that session: counted, the
/// session stays. R's exchange ends by its own timers. At 50 s R takes O's rotation
/// entry and handshakes by hand again, to the new key: the exchange on that session
/// commits and §8.5's handshake follows.
#[test]
fn n55_no_pair_key_frame_in_a_session_made_with_a_previous_key() {
    let file = vector("n-rotation-24h");
    let v = file.get("N55");
    assert!(
        v.get("O's new key")
            .text()
            .starts_with("s the byte 39 repeated, ML-KEM seed 3A"),
        "N55: the hand action `Rotate` uses these"
    );
    let hands = vec![
        (When::At(0), A, Do::Rotate),
        (When::At(10_000), B, Do::Connect),
        (When::At(50_000), B, Do::TakeRotation),
        (When::At(50_000), B, Do::Connect),
    ];
    let mut sim = Sim::new("N55", v.get("trace"), 0, hands);
    sim.run(60_000);
    // What the record counts and holds at the end.
    assert_eq!(
        sim.a.endpoint.counters().pair_key_ignored,
        v.get("pair-key frames O dropped there").number(),
        "N55: pair-key frames O dropped in the old-key session"
    );
    assert!(v.get("O's alarms").list().is_empty());
    let key: [u8; 8] = v.get("the pair key both hold at the end (id)").array();
    for (m, who) in [(&sim.a, "O"), (&sim.b, "R")] {
        let keys = m.endpoint.pair_keys(&m.peer).expect("known");
        assert_eq!(keys.current, Some(key), "N55: {who}'s pair key at the end");
        assert_eq!((keys.previous, keys.pending), (None, None), "N55: {who}");
    }
    // "sessions at O at the end, made with current keys": one, normal; both restricted
    // sessions are gone (the old-key one was replaced in its slot at 50 s).
    let sessions: Vec<&str> = v
        .get("sessions at O at the end, made with current keys")
        .list()
        .iter()
        .map(Json::text)
        .collect();
    assert_eq!(sessions, ["normal"]);
    let slot = |s: Slot| sim.a.endpoint.session(&sim.a.peer, s).map(|(_, kind)| kind);
    assert_eq!(slot(Slot::Current), Some(Kind::Normal), "N55: O's session");
    assert_eq!(slot(Slot::RestrictedMine), None, "N55: O");
    assert_eq!(slot(Slot::RestrictedTheirs), None, "N55: O");
}

/// N47: O restarts without its pair keys; R's handshake under `DEAD_AFTER` completes
/// restricted and is a trigger; after the commit R names the new key.
#[test]
fn n47_r_recovers_an_o_that_lost_its_keys() {
    let hands = vec![
        (When::At(5_000), A, Do::Reimage),
        (When::At(20_000), B, Do::SendIp),
    ];
    dead_session("N47", hands, 46_000);
}

/// N48: every handshake completes restricted and no exchange finishes: the attempts
/// follow the back-off.
#[test]
fn n48_restricted_completions_follow_the_back_off() {
    let hands = vec![
        (When::At(5_000), B, Do::Reimage),
        (When::At(10_000), A, Do::SendIp),
    ];
    dead_session("N48", hands, 210_000);
}

/// N34 (d): the path is down and A's session is dead; an impostor with only B's X25519
/// key opens four restricted sessions at A, each with a `PK1` (taken: a pending key)
/// and a `PK3` with a wrong tag (§8.6). A's stored keys never move; when the path is
/// back the real pair's refresh runs. The impostor's packets are the record's own.
#[test]
fn n34d_an_impostor_at_a_dead_session_moves_no_key() {
    let hands = vec![
        (When::At(10_000), A, Do::SendIp),
        (When::At(100_000), B, Do::Refresh),
    ];
    dead_session("N34 (d)", hands, 105_000);
}

/// N34 (d)'s wrong tags as the alarm names them (§8.6, draft 104): each event carries the
/// address the impostor's handshake came from, an IPv4 address as itself, and no mute
/// while that address has had no more than three in a minute.
#[test]
fn n34d_the_alarm_names_the_address_the_impostors_handshake_came_from() {
    let file = vector("n34d-n34b-n47-n49-dead-session");
    let v = file.get("N34 (d)");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(10_000), A, Do::SendIp),
        (When::At(100_000), B, Do::Refresh),
    ];
    let mut sim = Sim::new("N34 (d)", v.get("trace"), 0, hands);
    sim.run(105_000);
    assert!(!sim.alarm_named.is_empty(), "N34 (d) has a wrong tag");
    for (k, (address, muted_until_ms)) in sim.alarm_named.iter().enumerate() {
        assert_eq!(*address, outside_source().addr, "alarm {k}");
        if sim.alarm_named.len() <= 3 {
            assert_eq!(*muted_until_ms, None, "alarm {k}");
        }
    }
}

/// N49: N47 with the handshake R starts at the commit lost, and every `PK3` too, so R
/// stays in Done. Its next handshake, when the give-up's back-off allows (42 s: the
/// attempt that came due at 40 s found the first still under way), names the NEW key
/// again (§8.4: it held a key when the restricted session came); O uses it as pending,
/// the CONF commits it, and the session is normal.
#[test]
fn n49_r_in_done_names_the_new_key_again_after_the_commit_handshake_is_lost() {
    let hands = vec![
        (When::At(5_000), A, Do::Reimage),
        (When::At(20_000), B, Do::SendIp),
    ];
    dead_session("N49", hands, 52_000);
}

/// Draft 56's clocked vector N60, each case compared packet by packet: O (A) has lost its
/// pair keys and R (B) holds no session with it, both new processes at 0 (§10: `bk` 5C…,
/// `rk` 5B…); A is given §10's IP packet once a second, on each whole second from 0. The
/// record's own trace says which packets are lost.
fn restricted_after(case: &str) {
    let file = vector("n60-restricted-after");
    let v = file.get(case);
    let hands = (0..=50u64)
        .map(|second| (When::At(second * 1_000), A, Do::TrySendIp))
        .collect();
    let mut sim = Sim::new(case, v.get("trace"), 0, hands);
    sim.a = machine_with(A, &sim.shared, false, true, KeyStore::default());
    sim.b = machine_with(B, &sim.shared, false, true, KeyStore::default());
    sim.run(50_000);
    sim.check_end(v);
}

/// N60 (a): every `PK2` is lost until 40 s. Since draft 103 each end erases 15 s after a
/// packet of its own that nothing answered (§8.5): R at 15 s, O at 22.5 s (15 s after
/// the `PK2` it answered R's last `PK1` with), keeping its pending key; O's packet of
/// 23 s starts a handshake, restricted, which is R's trigger; the same again (R at 38 s,
/// O at 45.5 s), and the exchange of the session O's packet of 46 s makes commits. (The
/// test's name is the one it had when the ends went at 30 s and at `RESTRICTED_AFTER`.)
#[test]
fn n60_a_pk2_lost_and_o_erases_its_end_at_restricted_after() {
    restricted_after("N60 (a)");
}

/// N60 (b): every `PK3` is lost until 40 s. R commits at 0 s and stays in Done. Since
/// draft 103 O erases its end 15 s after the `PK2` nothing answered, at 15 s, 31 s and
/// 47 s; each session O's next packet makes takes the first one's place at R and is a
/// trigger there; the exchange of the session of 48 s commits. No session lives to
/// `RESTRICTED_AFTER`. (The test's name is the one it had before draft 103.)
#[test]
fn n60_b_pk3_lost_and_each_end_erases_at_restricted_after() {
    restricted_after("N60 (b)");
}

/// Draft 103's clocked vector N101, each case compared packet by packet with the
/// reference's record: a restricted session that is a machine's only session with its
/// peer, whose other end is gone, or whose peer is there and waits.
#[cfg(feature = "test-hooks")]
fn restricted_only_session(case: &str, hands: Vec<(When, bool, Do)>, frame: bool, end: u64) {
    let file = vector("n101-restricted-only-session");
    let v = file.get(case);
    let mut sim = Sim::new(case, v.get("trace"), 0, hands);
    if frame {
        // The record's one frame given by hand: a `GET_HELD` with an empty body, from A
        // at 0 s, on the restricted session Established at it.
        let given = v.get("input: frames given by hand").list();
        assert_eq!(given.len(), 1, "{case}: one frame");
        assert_eq!(given[0].get("by").text(), "A");
        assert_eq!(given[0].get("ctype").text(), "0x25 GET_HELD");
        assert_eq!(ms(given[0].get("at (s)")), 0);
        assert!(given[0].get("body (hex)").bytes().is_empty());
        sim.bodies = vec![(0, A, Vec::new())];
    }
    sim.run(end);
    sim.check_end(v);
}

/// §10's IP packet, given to one machine on each whole second from 1 s to `last`.
#[cfg(feature = "test-hooks")]
fn ip_each_second(by_a: bool, last: u64) -> Vec<(When, bool, Do)> {
    (1..=last)
        .map(|second| (When::At(second * 1_000), by_a, Do::TrySendIp))
        .collect()
}

/// N101 (a): R (B) starts a first contact by hand at 0 s; O (A) restarts in the instant
/// the handshake completes at it, after its ACK (the run's fourth datagram). Nothing
/// answers R's `PK1` of 0 s or the four it sends again: at 15 s R erases the session
/// (`DEAD_AFTER` on its only session with O, §8.5) and starts nothing. Its packet of
/// 16 s finds no session and starts the handshake on which the exchange commits.
/// Mutation caught: "a silent restricted only-session is not erased at 15 s".
#[cfg(feature = "test-hooks")]
#[test]
fn n101_a_r_erases_a_restricted_only_session_15_s_after_its_unanswered_pk1() {
    let mut hands = vec![
        (When::At(0), B, Do::Connect),
        (When::AfterPackets(4), A, Do::Restart),
    ];
    hands.extend(ip_each_second(B, 17));
    restricted_only_session("N101 (a)", hands, false, 17_000);
}

/// N101 (b): R restarts in the instant it sends its CONF (the run's third datagram), so
/// O's ACK finds no handshake there; O is given one control frame in the instant the
/// session becomes Established at it. That frame is O's first packet that nothing
/// answers: at 15 s O erases the session, and its packet of 16 s starts a handshake.
#[cfg(feature = "test-hooks")]
#[test]
fn n101_b_o_erases_it_15_s_after_a_control_frame_nothing_answered() {
    let mut hands = vec![
        (When::At(0), B, Do::Connect),
        (When::AfterPackets(3), B, Do::Restart),
        (When::AfterPackets(4), A, Do::SendControl(GET_HELD)),
    ];
    hands.extend(ip_each_second(A, 17));
    restricted_only_session("N101 (b)", hands, true, 17_000);
}

/// N101 (c): as (b) with no control frame. O sends nothing non-empty on the session
/// (its ACK is empty), so no 15 s run: `RESTRICTED_AFTER` erases it at 45 s, and O's
/// packet of 46 s starts the handshake.
#[cfg(feature = "test-hooks")]
#[test]
fn n101_c_an_o_that_sends_nothing_waits_for_restricted_after() {
    let mut hands = vec![
        (When::At(0), B, Do::Connect),
        (When::AfterPackets(3), B, Do::Restart),
    ];
    hands.extend(ip_each_second(A, 47));
    restricted_only_session("N101 (c)", hands, false, 47_000);
}

/// N101 (d): after V1, V8 and V2 at 0 s (twelve datagrams), R loses its pair keys and
/// its sessions in that instant and handshakes by hand: restricted. O still holds V2's
/// normal session, pings it, and ignores R's `PK1`; the one empty packet it owes on the
/// restricted session at 10 s (`KEEPALIVE_AFTER`) ends R's 15 s, and R does not erase.
/// At 15 s O's normal session is dead (its INIT is lost), R's `PK1` of 15.5 s is taken,
/// and the exchange commits.
/// Mutation caught: "a packet that authenticates does not end the run of a restricted
/// only-session".
#[cfg(feature = "test-hooks")]
#[test]
fn n101_d_a_peer_that_is_there_and_waits_is_not_erased() {
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::AfterPackets(12), B, Do::Reimage),
        (When::AfterPackets(12), B, Do::Connect),
    ];
    restricted_only_session("N101 (d)", hands, false, 16_000);
}

/// The first instant from `from` at the end of which machine `a` holds no restricted
/// session with its peer, among the instants of the run.
fn restricted_gone(sim: &Sim, a: bool, from: u64) -> Option<u64> {
    let at = usize::from(!a);
    sim.held
        .iter()
        .filter(|(t, _)| *t >= from)
        .find(|(_, both)| !both[at].iter().any(|(_, kind)| *kind == Kind::Restricted))
        .map(|(t, _)| *t)
}

/// A first contact (V1 at 0, no pair key at either end) in which R's `PK1` and every
/// packet R sends after it are lost: R's datagrams from the run's fifth on (INIT, RESP,
/// CONF and ACK are the first four, §10's order). No exchange ever finishes. No record.
fn first_contact_pk1_lost(name: &str, more: Vec<(When, bool, Do)>) -> Sim {
    fn fate(from_a: bool, _now: u64, nth: usize) -> Option<u64> {
        (from_a || nth < 4).then_some(0)
    }
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(more);
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.kinds = Some(Vec::new());
    sim.run(60_000);
    sim
}

/// §8.5 (draft 56), the rule itself: O's restricted session, its only session with R, is
/// erased 45 s after it became Established, not at its `REJECT_AFTER` (180 s): O sends
/// nothing on it, so no 15 s run there. R's end goes at 15 s (draft 103): nothing
/// answered its `PK1` of 0 s. (Before draft 103 it went at 30 s, when R abandoned the
/// exchange, §8.4.)
/// Mutations caught: "waits for REJECT_AFTER" (no `RESTRICTED_AFTER`); "a silent
/// restricted only-session is not erased at 15 s"; "the deadline of that erasure is not
/// given".
#[test]
fn a_restricted_session_alone_is_erased_at_restricted_after_not_reject_after() {
    let name = "first contact, PK1 lost";
    let sim = first_contact_pk1_lost(name, Vec::new());
    assert_eq!(
        restricted_gone(&sim, B, 1),
        Some(15_000),
        "{name}: R erases its end 15 s after its PK1, which nothing answered"
    );
    assert_eq!(
        restricted_gone(&sim, A, 1),
        Some(RESTRICTED_AFTER_MS),
        "{name}: O erases its end at RESTRICTED_AFTER"
    );
}

/// §8.5 (draft 103): a restricted only-session is erased 15 s after a non-empty packet
/// sent on it that nothing answered, at O as at R. A (O) sends one control frame at 1 s,
/// on the restricted session (it holds no other, §5); nothing R sends arrives, so A
/// erases its end at 16 s, not at 45 s. That frame authenticates at B (R) and ends the
/// run of its `PK1` of 0 s; the `PK1` it sends again at 1.5 s begins another, and B
/// erases its end at 16.5 s.
/// Mutations caught: "a silent restricted only-session is not erased at 15 s"; "a packet
/// that authenticates does not end the run of a restricted only-session".
#[test]
fn a_restricted_only_session_is_erased_15_s_after_a_frame_nothing_answered() {
    let name = "first contact, PK1 lost, O sends a control frame at 1 s";
    let more = vec![(When::At(1_000), A, Do::SendControl(0x10))];
    let sim = first_contact_pk1_lost(name, more);
    assert_eq!(
        restricted_gone(&sim, A, 1),
        Some(16_000),
        "{name}: O erases its end 15 s after its frame"
    );
    assert_eq!(
        restricted_gone(&sim, B, 1),
        Some(16_500),
        "{name}: R erases its end 15 s after the PK1 it sent after O's frame"
    );
}

/// §8.5 (draft 103): "The rule erases and does nothing else: it starts no handshake."
/// As above, and A has an IP packet at 20 s. Nothing is sent by either machine from the
/// instant R's end is gone (16.5 s) until that packet, which finds no session and starts
/// a handshake (§9.1).
#[test]
fn the_erasure_of_a_silent_restricted_session_starts_no_handshake() {
    let name = "first contact, PK1 lost, a frame at 1 s, a packet at 20 s";
    let more = vec![
        (When::At(1_000), A, Do::SendControl(0x10)),
        (When::At(20_000), A, Do::TrySendIp),
    ];
    let mut sim = first_contact_pk1_lost(name, more);
    assert_eq!(restricted_gone(&sim, A, 1), Some(16_000), "{name}");
    assert_eq!(restricted_gone(&sim, B, 1), Some(16_500), "{name}");
    let kinds = sim.kinds.take().expect("recorded");
    let late: Vec<(u64, u8)> = kinds.into_iter().filter(|(at, _)| *at >= 16_000).collect();
    assert!(
        late.iter().all(|(at, _)| *at >= 20_000),
        "{name}: nothing is sent from 16 s until A's packet of 20 s: {late:?}"
    );
    assert_eq!(
        late.first(),
        Some(&(20_000, 0x01)),
        "{name}: A's packet of 20 s starts a handshake: {late:?}"
    );
}

/// §8.5 (draft 56): "The rule erases and does nothing else: it starts no handshake."
/// Nothing is sent by either machine at the instant O erases its end, and A has no
/// standing want then; the next thing A has to send (at 46 s) finds no session and
/// starts a handshake (§9.1).
/// Mutation caught: "the erasure starts a handshake".
#[test]
fn the_erasure_at_restricted_after_starts_no_handshake() {
    let name = "first contact, PK1 lost, a packet at 46 s";
    let more = vec![(When::At(46_000), A, Do::TrySendIp)];
    let mut sim = first_contact_pk1_lost(name, more);
    assert_eq!(
        restricted_gone(&sim, A, 1),
        Some(RESTRICTED_AFTER_MS),
        "{name}"
    );
    let kinds = sim.kinds.take().expect("recorded");
    let late: Vec<(u64, u8)> = kinds.into_iter().filter(|(at, _)| *at > 30_000).collect();
    assert!(
        late.iter().all(|(at, _)| *at >= 46_000),
        "{name}: nothing is sent from 30 s until A's packet of 46 s: {late:?}"
    );
    assert_eq!(
        late.first(),
        Some(&(46_000, 0x01)),
        "{name}: A's packet of 46 s starts a handshake: {late:?}"
    );
}

/// §8.5 (draft 56): "Whether an exchange ran on the session, or committed on it, makes no
/// difference." A first contact whose exchange commits at both ends (R has its `PK_ACK`
/// and is Idle), and the handshake §8.5 then asks of O is lost with everything O sends
/// after it (O's datagrams from the run's ninth on). Each end's restricted session is
/// its only session and is erased at 45 s.
/// Mutation caught: "counted only when no exchange committed".
#[test]
fn a_restricted_session_an_exchange_committed_on_is_erased_at_restricted_after() {
    fn fate(from_a: bool, _now: u64, nth: usize) -> Option<u64> {
        (!from_a || nth < 8).then_some(0)
    }
    let name = "first contact, committed, the normal handshake lost";
    let hands = vec![(When::At(0), A, Do::Connect)];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.run(60_000);
    let a = sim.a.endpoint.pair_keys(&sim.a.peer).expect("known");
    let b = sim.b.endpoint.pair_keys(&sim.b.peer).expect("known");
    assert!(b.refresher, "{name}: B is R");
    assert!(a.current.is_some(), "{name}: O committed");
    assert_eq!(a.current, b.current, "{name}: both ends hold the key");
    assert!(!b.done, "{name}: R had its PK_ACK and is Idle");
    for (machine, who) in [(A, "O"), (B, "R")] {
        assert_eq!(
            restricted_gone(&sim, machine, 1),
            Some(RESTRICTED_AFTER_MS),
            "{name}: {who} erases the session committed on at RESTRICTED_AFTER"
        );
    }
}

/// §8.5 (draft 56): the 45 s run from the later of when the restricted session became
/// Established and when the last normal session stopped counting. After V1, V8 and V2 at
/// 0, B (R) restarts without its pair keys at 5 s and handshakes by hand at 10 s: the
/// session is restricted, and A's normal session still counts (A ignores R's `PK1`, and
/// sends a `PK_PING` on it). Everything B sends after 10 s is lost, so the `PK_PING` is
/// unanswered and A's normal session is dead at 25 s (`DEAD_AFTER`). A erases the
/// restricted session at 25 + 45 = 70 s, not at 10 + 45 = 55 s.
/// Mutation caught: "counted from Established beside a normal session that died later".
#[test]
fn restricted_after_counts_from_when_the_normal_session_beside_it_died() {
    fn fate(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        (from_a || now <= 10_000).then_some(0)
    }
    let name = "a restricted session beside a normal one that dies at 25 s";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), B, Do::Reimage),
        (When::At(10_000), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.run(100_000);
    // At the end of 10 s A holds both: its normal session, and the restricted one.
    let at_10 = &sim
        .held
        .iter()
        .find(|(t, _)| *t == 10_000)
        .expect("an instant at 10 s")
        .1[0];
    assert!(
        at_10.iter().any(|(_, kind)| *kind == Kind::Normal)
            && at_10.iter().any(|(_, kind)| *kind == Kind::Restricted),
        "{name}: A at 10 s holds {at_10:x?}"
    );
    assert_eq!(
        restricted_gone(&sim, A, 10_000),
        Some(25_000 + RESTRICTED_AFTER_MS),
        "{name}: A erases the restricted session 45 s after its normal session died"
    );
}

/// §8.4 (L539, draft 57): a previous session counts, so a restricted session beside only
/// a previous one is not a machine's only session (§8.5). After V1, V8 and V2 at 0, B
/// handshakes by hand at 1 s naming the pair key: A's new current session is normal and
/// V2 is previous. At 2 s A's current session is erased by hand, so A holds V2, previous,
/// and no current one. B restarts without its pair keys at 2.5 s and handshakes by hand
/// at 3 s: restricted. R's `PK1` and everything B sends after it are lost (B's datagrams
/// from the run's 21st on). A's restricted session's 45 s run from when V2 goes
/// (`KEEP_PREVIOUS`), not from when it became Established.
/// Mutation caught: "a previous session doesn't count".
#[cfg(feature = "test-hooks")]
#[test]
fn a_previous_session_counts_so_restricted_after_runs_from_its_end() {
    fn fate(from_a: bool, _now: u64, nth: usize) -> Option<u64> {
        (from_a || nth < 20).then_some(0)
    }
    let name = "a restricted session beside only a previous one";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), B, Do::Connect),
        (When::At(2_000), A, Do::Erase([0xA3; 4])),
        (When::At(2_500), B, Do::Reimage),
        (When::At(3_000), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.kinds = Some(Vec::new());
    sim.run(100_000);
    let kinds = sim.kinds.take().expect("recorded");
    assert_eq!(
        kinds.get(16),
        Some(&(3_000, 0x01)),
        "{name}: the 17th datagram is B's INIT at 3 s: {kinds:?}"
    );
    let a_at = |t: u64| -> Vec<(u32, Kind)> {
        sim.held
            .iter()
            .find(|(when, _)| *when == t)
            .unwrap_or_else(|| panic!("{name}: an instant at {t} ms"))
            .1[0]
            .clone()
    };
    let at_3 = a_at(3_000);
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::Current),
        None,
        "{name}: A has no current session"
    );
    assert!(
        at_3.iter().any(|(_, kind)| *kind == Kind::Normal)
            && at_3.iter().any(|(_, kind)| *kind == Kind::Restricted),
        "{name}: A at 3 s holds V2 (previous) and the restricted session: {at_3:x?}"
    );
    let previous_gone = sim
        .held
        .iter()
        .find(|(t, both)| *t > 3_000 && !both[0].iter().any(|(_, kind)| *kind == Kind::Normal))
        .map(|(t, _)| *t)
        .expect("V2 goes by KEEP_PREVIOUS");
    assert!(
        previous_gone > 3_000 && previous_gone < 3_000 + RESTRICTED_AFTER_MS,
        "{name}: V2 went at {previous_gone} ms"
    );
    assert_eq!(
        restricted_gone(&sim, A, 3_000),
        Some(previous_gone + RESTRICTED_AFTER_MS),
        "{name}: A erases the restricted session 45 s after its previous session went"
    );
}

/// §8.4 (L539, draft 57): a session made with a previous static key counts. After V1,
/// V8 and V2 at 0, B rotates its static keys at 1 s and A takes the roster entry, so V2
/// at A is a session made with B's previous key. B restarts without its pair keys (and
/// with its old static key) at 5 s and handshakes by hand at 10 s: restricted, made with
/// B's previous key too (accepted for its 24 hours, §2). A sends its `PK_PING` on V2;
/// everything B sends after 10 s is lost, so V2 is dead at 25 s. A erases the restricted
/// session at 25 + 45 = 70 s: V2 counted until it was dead.
/// Mutation caught: "a session under a previous static key doesn't count".
#[test]
fn a_session_under_a_previous_static_key_counts_until_it_is_dead() {
    fn fate(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        (from_a || now <= 10_000).then_some(0)
    }
    let name = "a restricted session beside a normal one under B's previous key";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), A, Do::TakeRotation),
        (When::At(1_000), B, Do::Rotate),
        (When::At(5_000), B, Do::Reimage),
        (When::At(10_000), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.run(100_000);
    let at_10 = &sim
        .held
        .iter()
        .find(|(t, _)| *t == 10_000)
        .expect("an instant at 10 s")
        .1[0];
    assert!(
        at_10.iter().any(|(_, kind)| *kind == Kind::Normal)
            && at_10.iter().any(|(_, kind)| *kind == Kind::Restricted),
        "{name}: A at 10 s holds {at_10:x?}"
    );
    assert_eq!(
        sim.a.endpoint.counters().pair_key_pings,
        1,
        "{name}: A pinged V2 once, when the restricted session came"
    );
    assert_eq!(
        restricted_gone(&sim, A, 10_000),
        Some(25_000 + RESTRICTED_AFTER_MS),
        "{name}: A erases the restricted session 45 s after V2 died"
    );
}

/// §8.4 (L539, draft 57): O does not take a `PK1` on a restricted session while a normal
/// session made with a previous static key counts. After V1, V8 and V2 at 0, A (O)
/// rotates its static keys at 1 s, so V2 is a session made with A's previous key. B (R)
/// restarts without its pair keys at 5 s, takes A's rotation, and handshakes by hand at
/// 10 s to A's new key: restricted, made with both machines' current keys. R's `PK1`
/// goes on it at once and is resent; until 20 s V2 is alive (A's `PK_PING` on it at 10 s
/// is unanswered until 25 s), so O ignores every one: counted, and no pending key.
/// Mutation caught: "best() leaves out a session no exchange runs in".
#[test]
fn o_ignores_pk1_on_a_restricted_session_beside_a_normal_one_under_an_old_key() {
    fn fate(_from_a: bool, _now: u64, _nth: usize) -> Option<u64> {
        Some(0)
    }
    let name = "PK1 beside a normal session under O's previous key";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), A, Do::Rotate),
        (When::At(5_000), B, Do::Reimage),
        (When::At(5_000), B, Do::TakeRotation),
        (When::At(10_000), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.run(20_000);
    let slot = |s: Slot| sim.a.endpoint.session(&sim.a.peer, s).map(|(_, kind)| kind);
    assert_eq!(slot(Slot::Current), Some(Kind::Normal), "{name}: V2 at A");
    assert_eq!(
        slot(Slot::RestrictedTheirs),
        Some(Kind::Restricted),
        "{name}: R's restricted session at A"
    );
    let keys = sim.a.endpoint.pair_keys(&sim.a.peer).expect("known");
    assert!(!keys.refresher, "{name}: A is O");
    assert_eq!(keys.pending, None, "{name}: O took no PK1");
    assert!(
        sim.a.endpoint.counters().pair_key_ignored >= 1,
        "{name}: the PK1s were ignored and counted"
    );
}

/// §8.4 (K5P draft 58): a previous session is not judged dead by its own
/// silence. After V1, V8 and V2 at 0, A sends §10's IP packet on V2 at 2 s, which
/// nothing answers. At 8 s B handshakes by hand naming the pair key: V2 becomes
/// previous at A, its 15 s still running (they end at 17 s). A's new current session is
/// erased by hand at 8.5 s. B restarts without its pair keys at 9 s and handshakes by
/// hand at 9.5 s: restricted; R's `PK1` and everything B sends after it are lost (B's
/// datagrams from the run's 22nd on). V2 counts until `KEEP_PREVIOUS` erases it (18 s),
/// not until its silence reaches 15 s (17 s), so A's restricted session goes 45 s after
/// V2 does.
/// Mutation caught: "a previous session is judged dead by 15 s of silence".
#[cfg(feature = "test-hooks")]
#[test]
fn a_previous_session_is_not_judged_dead_by_its_own_silence() {
    fn fate(from_a: bool, _now: u64, nth: usize) -> Option<u64> {
        (from_a || nth < 21).then_some(0)
    }
    let name = "a previous session whose 15 s end after it became previous";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(2_000), A, Do::SendIp),
        (When::At(8_000), B, Do::Connect),
        (When::At(8_500), A, Do::Erase([0xA3; 4])),
        (When::At(9_000), B, Do::Reimage),
        (When::At(9_500), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.kinds = Some(Vec::new());
    sim.run(100_000);
    let kinds = sim.kinds.take().expect("recorded");
    assert_eq!(
        (kinds.get(13), kinds.get(17)),
        (Some(&(8_000, 0x01)), Some(&(9_500, 0x01))),
        "{name}: B's INITs are the run's 14th and 18th datagrams: {kinds:?}"
    );
    let previous_gone = sim
        .held
        .iter()
        .find(|(t, both)| *t > 9_500 && !both[0].iter().any(|(_, kind)| *kind == Kind::Normal))
        .map(|(t, _)| *t)
        .expect("V2 goes by KEEP_PREVIOUS");
    assert_eq!(
        previous_gone, 18_000,
        "{name}: V2 goes 10 s after it became previous"
    );
    assert_eq!(
        restricted_gone(&sim, A, 9_500),
        Some(previous_gone + RESTRICTED_AFTER_MS),
        "{name}: V2 counted until it was erased"
    );
}

/// §8.4 (K5P draft 58): a current session that is
/// dead becomes previous when a new normal session comes up, and stays dead until a
/// packet authenticates on it or it is erased. After V1, V8 and V2 at 0, A sends §10's
/// IP packet on V2 at 2 s; B's packets are lost from 2 s until 17 s, so V2 is dead at
/// 17 s, and A's `DEAD_AFTER` handshake then makes a new normal session: V2 is previous,
/// and dead. The new session is erased by hand at 17.5 s. B restarts without its pair
/// keys at 18 s and handshakes by hand at 19 s: restricted; R's `PK1` and everything B
/// sends after it are lost (B's datagrams from the run's 23rd on). V2, still held
/// (until 27 s), does not count, so A's restricted session goes 45 s after it became
/// Established (64 s), not 45 s after V2 is erased (72 s).
/// Mutation caught: "a dead session counts again once it is previous".
#[cfg(feature = "test-hooks")]
#[test]
fn a_dead_current_session_stays_dead_when_it_becomes_previous() {
    fn fate(from_a: bool, now: u64, nth: usize) -> Option<u64> {
        let cut = (2_000..17_000).contains(&now) || nth >= 22;
        (from_a || !cut).then_some(0)
    }
    let name = "a dead session that becomes previous";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(2_000), A, Do::SendIp),
        (When::At(17_500), A, Do::Erase([0x93; 4])),
        (When::At(18_000), B, Do::Reimage),
        (When::At(19_000), B, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 0, hands);
    sim.free = Some(fate);
    sim.kinds = Some(Vec::new());
    sim.run(100_000);
    let kinds = sim.kinds.take().expect("recorded");
    assert_eq!(
        (kinds.get(14), kinds.get(18)),
        (Some(&(17_000, 0x01)), Some(&(19_000, 0x01))),
        "{name}: A's DEAD_AFTER INIT and B's INIT are the run's 15th and 19th datagrams: \
         {kinds:?}"
    );
    let at_19 = &sim
        .held
        .iter()
        .find(|(t, _)| *t == 19_000)
        .expect("an instant at 19 s")
        .1[0];
    assert!(
        at_19.iter().any(|(_, kind)| *kind == Kind::Normal)
            && at_19.iter().any(|(_, kind)| *kind == Kind::Restricted),
        "{name}: A at 19 s holds V2 (previous, dead) and the restricted session: {at_19:x?}"
    );
    assert_eq!(
        restricted_gone(&sim, A, 19_000),
        Some(19_000 + RESTRICTED_AFTER_MS),
        "{name}: V2, dead, did not count"
    );
}

/// N50 (§9.1, draft 39), against the reference's record, packet by packet: after V1, V8
/// and V2 at 0, each machine is given an IP packet to send once a second; every datagram
/// from 60 s until 400 s is lost. Both sessions are erased at 180 s; the waits after
/// that are 8 s; a normal session is back on both sides 9 s after the path. (Draft 40:
/// nothing is sent on a session at the instant its REJECT_AFTER falls.)
#[test]
fn n50_a_long_cut_and_the_back_off_with_no_session() {
    let file = vector("n50-long-cut");
    let v = file.get("N50");
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    for second in 1..460u64 {
        hands.push((When::At(second * 1_000), A, Do::TrySendIp));
        hands.push((When::At(second * 1_000 + 500), B, Do::TrySendIp));
    }
    let mut sim = Sim::new("N50", v.get("trace"), 0, hands);
    sim.run(460_000);
    sim.check_end(v);
    // What the record's own account says, read from this run: each side loses its
    // normal session at 180 s and has one again at 409 s.
    for a in [true, false] {
        let changes: Vec<(u64, bool)> = sim
            .watch
            .iter()
            .filter(|w| w.1 == a)
            .map(|w| (w.0, w.2))
            .collect();
        assert_eq!(changes.len(), 3, "N50: {changes:?}");
        assert_eq!(changes[1], (180_000, false), "N50: erased at REJECT_AFTER");
        assert!(
            changes[2].1 && (409_000..410_000).contains(&changes[2].0),
            "N50: a normal session 9 s after the path is back: {changes:?}"
        );
    }
}

/// §9.1 (draft 39), the same schedule with a latency and no record: with NO session at
/// all with a peer, the back-off is capped at 8 s.
/// Both directions are cut for 340 s, far longer than `REJECT_AFTER`, with traffic
/// offered every second on both sides; the sessions are erased at 180 s and the
/// attempts go on, each given up after 5 s. When the path is back, a normal session is
/// back within one wait and one attempt: at most 8 s, plus the 5 s of an attempt that
/// was under way and is lost, plus the handshake. (With the 60 s cap this run took
/// more than a minute; it is the case of a machine reaching home after the home
/// network was down a while.) Nothing is compared with a record.
#[test]
fn after_a_long_cut_with_no_session_left_the_next_attempt_is_at_most_8_s_away() {
    const CUT_FROM: u64 = 60_000;
    const CUT_TO: u64 = 400_000;
    fn fate(_from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        if (CUT_FROM..CUT_TO).contains(&now) {
            None
        } else {
            Some(0)
        }
    }
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    for second in 1..460u64 {
        hands.push((When::At(second * 1_000), A, Do::TrySendIp));
        hands.push((When::At(second * 1_000 + 500), B, Do::TrySendIp));
    }
    let name = "a cut of 340 s";
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 10, hands);
    sim.free = Some(fate);
    sim.run(460_000);

    for a in [true, false] {
        let who = if a { "A" } else { "B" };
        let changes: Vec<(u64, bool)> = sim
            .watch
            .iter()
            .filter(|w| w.1 == a)
            .map(|w| (w.0, w.2))
            .collect();
        // Up before the cut; erased at REJECT_AFTER; up again after the cut. Nothing else.
        assert_eq!(changes.len(), 3, "{name}: {who}: {changes:?}");
        assert!(
            changes[0].1 && changes[0].0 < 1_000,
            "{name}: {who}: {changes:?}"
        );
        assert!(
            !changes[1].1 && (180_000..181_000).contains(&changes[1].0),
            "{name}: {who}: its session is erased at REJECT_AFTER: {changes:?}"
        );
        let back = changes[2].0;
        assert!(changes[2].1 && back >= CUT_TO, "{name}: {who}: {changes:?}");
        assert!(
            back - CUT_TO <= 8_000 + 5_000 + 1_000,
            "{name}: {who}: a normal session is back {} ms after the path, more than one \
             wait of 8 s and one attempt",
            back - CUT_TO
        );
    }
}

/// As the daemon runs it in its soak: the path layer has marked the
/// path SMALL on both sides, so with no cookie held an attempt is a cookie request and
/// nothing else, resent at 1 s and 3 s (§9.1). The same cut as N50. When the path is
/// back, the first cookie request that arrives is answered (§4.7: always, with no
/// state), the INIT follows in fragments with the cookie, and a normal session is back
/// within the same bound. So nothing in K5P keeps a pair that sends only cookie
/// requests from coming back: a cookie request that reaches the peer is answered.
#[test]
fn after_a_long_cut_on_a_small_path_the_cookie_request_is_answered_and_the_pair_is_back() {
    const CUT_FROM: u64 = 60_000;
    const CUT_TO: u64 = 400_000;
    fn fate(_from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        if (CUT_FROM..CUT_TO).contains(&now) {
            None
        } else {
            Some(0)
        }
    }
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(59_000), A, Do::SmallPath),
        (When::At(59_000), B, Do::SmallPath),
    ];
    for second in 1..460u64 {
        hands.push((When::At(second * 1_000), A, Do::TrySendIp));
        hands.push((When::At(second * 1_000 + 500), B, Do::TrySendIp));
    }
    let name = "a cut of 340 s on a small path";
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 10, hands);
    sim.free = Some(fate);
    sim.kinds = Some(Vec::new());
    sim.run(460_000);

    // During the cut, once the cookies held are too old (120 s), each side sends
    // cookie requests and nothing else.
    let kinds = sim.kinds.take().expect("recorded");
    let late_cut: Vec<u8> = kinds
        .iter()
        .filter(|(at, _)| (300_000..CUT_TO).contains(at))
        .map(|(_, kind)| *kind)
        .collect();
    assert!(
        !late_cut.is_empty(),
        "{name}: attempts go on during the cut"
    );
    assert!(
        late_cut.iter().all(|k| *k == 0x07),
        "{name}: only cookie requests late in the cut: {late_cut:02x?}"
    );
    // After it: a cookie reply (0x03), fragments (0x05), and the session.
    let after: Vec<u8> = kinds
        .iter()
        .filter(|(at, _)| *at >= CUT_TO)
        .map(|(_, kind)| *kind)
        .collect();
    assert!(
        after.contains(&0x03),
        "{name}: the cookie request is answered"
    );
    assert!(after.contains(&0x05), "{name}: the INIT goes as fragments");
    for a in [true, false] {
        let who = if a { "A" } else { "B" };
        let back = sim.watch.iter().rev().find(|w| w.1 == a).expect("a change");
        assert!(back.2 && back.0 >= CUT_TO, "{name}: {who}: {:?}", sim.watch);
        assert!(
            back.0 - CUT_TO <= 8_000 + 5_000 + 1_000,
            "{name}: {who}: back {} ms after the path",
            back.0 - CUT_TO
        );
    }
}

/// A record that the reference STEPPED BY HAND (`n-scenarios`, "how these are run"): two
/// machines on which no timer ever runs. Each step is a hand action at its instant, and
/// the packets it causes fly at that instant until neither machine has more to send.
/// `all` is everything the two sent, lost or not.
struct Stepped {
    a: Machine,
    b: Machine,
    shared: Rc<RefCell<Numbering>>,
    lose: Lose,
    all: Sent,
}

impl Stepped {
    fn new(lose: Lose) -> Self {
        let shared = Rc::new(RefCell::new(Numbering::default()));
        Stepped {
            a: machine(true, &shared),
            b: machine(false, &shared),
            shared,
            lose,
            all: Vec::new(),
        }
    }

    fn step(&mut self, now: u64, by_a: bool, what: Do) {
        let m = if by_a { &mut self.a } else { &mut self.b };
        let mut out = Output::default();
        match what {
            Do::Connect => {
                let _ = m
                    .endpoint
                    .connect_by_hand(&P, &m.peer, now, &mut m.entropy, &mut out);
            }
            Do::Refresh => {
                m.endpoint
                    .refresh_pair_key(&P, &m.peer, now, &mut m.entropy, &mut out);
            }
            _ => panic!("not an action of a stepped record"),
        }
        let queue = out.send.into_iter().map(|d| (by_a, d.bytes)).collect();
        self.fly(now, queue, true);
    }

    /// Packets fly at one instant until neither machine has more to send. `record_first`:
    /// whether the packets the queue starts with are sent now (or were sent before).
    fn fly(&mut self, now: u64, mut queue: VecDeque<(bool, Vec<u8>)>, record_first: bool) {
        let mut held_back = if record_first { 0 } else { queue.len() };
        while let Some((from_a, bytes)) = queue.pop_front() {
            if held_back > 0 {
                held_back -= 1;
            } else {
                self.all.push((now, from_a, bytes.clone()));
                if (self.lose)(from_a, now, &bytes) {
                    continue;
                }
            }
            let m = if from_a { &mut self.b } else { &mut self.a };
            if bytes[0] == 0x01 {
                let index: [u8; 4] = bytes[4..8].try_into().expect("4 bytes");
                m.entropy.answering = *self
                    .shared
                    .borrow()
                    .by_index
                    .get(&index)
                    .expect("a known handshake");
            }
            let out = m
                .endpoint
                .datagram_in(&P, &bytes, source_of(from_a), now, &mut m.entropy);
            queue.extend(out.send.into_iter().map(|d| (!from_a, d.bytes)));
        }
    }
}

/// Draft 52's clocked records (§10: a stepped record holds no state a clocked machine
/// could not reach), each after V1, V8 and V2 at 0, compared packet by packet. The
/// attacker's packets are the record's own, given to the machine they are addressed to.
fn clocked_since_draft_52(case: &str, hands: Vec<(When, bool, Do)>, end: u64) {
    let file = vector("n34a-n42-n43-n44-clocked");
    let v = file.get(case);
    let mut all = vec![(When::At(0), A, Do::Connect)];
    all.extend(hands);
    let mut sim = Sim::new(case, v.get("trace"), 0, all);
    sim.run(end);
    sim.check_end(v);
}

/// N34 (a), clocked: an attacker with only B's X25519 key opens a restricted session at
/// A (O) at 10, 20, 30 and 40 s, each with a `PK1` and a `PK3` with a wrong tag. A
/// ignores them: its normal session counts throughout, because B's empty packet answers
/// each `PK_PING` A sends (§8.5) within `KEEPALIVE_AFTER`. The real refresh at 60 s
/// commits.
#[test]
fn n34_a_an_attackers_restricted_sessions_do_not_touch_the_normal_one() {
    let hands = vec![(When::At(60_000), B, Do::Refresh)];
    clocked_since_draft_52("N34 (a)", hands, 70_000);
}

/// N42, clocked (draft 53's row): R (B) in Done with a kept `PK3`, every `PK3` lost for
/// 100 s, an attacker's restricted session at B at 3, 33, 63 and 93 s. When B's normal
/// session is dead while an attacker's session is Established, that is a trigger: B
/// erases its kept `PK3` and its `PK1` goes on the attacker's session, where it cannot
/// commit; B's pending trigger then runs a real exchange with A. At the end both hold
/// one current key and B is Idle.
#[test]
fn n42_an_attackers_session_takes_r_out_of_done_and_the_pair_ends_on_one_key() {
    let hands = vec![(When::At(2_000), B, Do::Refresh)];
    clocked_since_draft_52("N42", hands, 120_000);
}

/// N43, clocked: O (A) is in AwaitPK3 and the path is down from the moment R (B) has
/// `PK2` until 310 s; every session ends meanwhile. R is asked for a handshake by hand
/// at 310 s, hands its kept `PK3` to the session it gives, and O, which kept its pending
/// key, commits five minutes after its `PK2`.
#[test]
fn n43_a_pk3_five_minutes_late_still_commits() {
    let hands = vec![
        (When::At(10_000), B, Do::Refresh),
        (When::At(310_000), B, Do::Connect),
    ];
    clocked_since_draft_52("N43", hands, 320_000);
}

/// N44, clocked: R (B) is Idle and its normal session is quiet. An attacker's `PK_REQ`
/// on a restricted session at 10, 70 and 130 s is ignored and no exchange starts
/// anywhere; B sends a `PK_PING` on the normal session when the attacker's session
/// becomes Established, and A's empty packet answers it.
#[test]
fn n44_a_pk_req_on_an_attackers_session_starts_nothing_at_an_idle_r() {
    clocked_since_draft_52("N44", Vec::new(), 145_000);
}

/// N56 (K5P drafts 43 and 44), every packet of the reference's clocked record to 21 s:
/// six normal sessions, the handshakes by hand at 0 (V1's, which this machine follows
/// at once with the one that names the key), 2, 4, 6, 8 and 10 s. At 9 s the peer sends
/// on each of the four previous sessions; at 10 s a fifth becomes previous and the
/// oldest is erased at once; the packet at 10.5 s, sealed under that erased session, is
/// dropped. Sessions 2 to 4 end at 19 s and session 5 at 20 s, each by its own
/// `KEEP_PREVIOUS`; the peer's own end by the same rules at 10, 14, 16, 18 and 20 s.
///
/// Five of the record's packets are taken from it as they are and given to A: an
/// endpoint sends data on its current session only, so B here cannot be made to send on
/// a previous session, nor under one it has erased (the record says the last is an
/// injected stale packet). What A does with them is this crate's; and the record's
/// account (each timer, each session made and erased, at both ends) is compared by
/// `check_end`.
#[test]
fn n56_four_previous_sessions_each_by_its_own_ten_seconds() {
    fn from_the_record(what: &str) -> bool {
        what.starts_with("IP packet on session ")
    }
    let file = vector("n56-previous-sessions");
    let v = file.get("N56");
    let trace = v.get("trace");
    let stale = trace.list().last().expect("the stale packet");
    assert!(
        stale
            .get("dropped at the receiver")
            .text()
            .starts_with("4.5/no-session"),
        "N56: the record's verdict on the last packet has moved"
    );
    let hands = [0u64, 2_000, 4_000, 6_000, 8_000, 10_000]
        .into_iter()
        .map(|t| (When::At(t), A, Do::Connect))
        .collect();
    let mut sim = Sim::new("N56", trace, 0, hands);
    sim.inject = Some(from_the_record);
    sim.run(21_000);
    sim.check_end(v);
    // The one packet A dropped: the stale one. The four at 9 s were accepted, or
    // sessions 2 to 4 would have ended at 14, 16 and 18 s and not at 19 s (checked
    // against the record's account above).
    assert_eq!(sim.a.endpoint.counters().dropped, 1, "N56: A's drops");
}

/// N57 (K5P draft 45), every packet of the reference's clocked record to 11 s: B is a
/// hub and holds a normal session and a pair key with the member A. At 5 s B learns
/// that A is suspended: it erases the session at once and keeps the pair key. At 10 s A
/// handshakes naming the key and gets the door, a control-only session; B holds no
/// normal session with A. On the door a `SUBMIT` (0x17) is dropped by its type and an
/// IP packet by the transport, each counted.
///
/// The record's last two packets are taken from it as they are and given to B: a
/// member here sends no IP to a hub at all, and the record's `SUBMIT` has a stand-in
/// body. What B does with them is this crate's.
#[test]
fn n57_a_hub_erases_a_suspended_members_session_and_answers_with_the_door() {
    fn from_the_record(what: &str) -> bool {
        what == "0x17" || what == "IP packet"
    }
    let file = vector("n57-suspended-at-hub");
    let v = file.get("N57");
    let trace = v.get("trace");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), B, Do::Suspend),
        (When::At(10_000), A, Do::Connect),
    ];
    let mut sim = Sim::new("N57", trace, 0, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.inject = Some(from_the_record);
    sim.run(11_000);
    sim.check_end(v);
    // At 5 s: the hub holds no session with A from that instant until the handshake at
    // 10 s. (The record's account, compared by `check_end`, has the erasure at 5 s too.)
    for (t, held) in &sim.held {
        let at_b = &held[1];
        if *t < 5_000 {
            assert!(!at_b.is_empty(), "N57: B's session before the suspension");
        } else if *t < 10_000 {
            assert!(
                at_b.is_empty(),
                "N57: at {t} ms the hub still holds {at_b:x?} with a suspended member"
            );
        }
    }
    assert!(
        sim.held.iter().any(|(t, _)| *t == 5_000),
        "N57: 5 s is an instant"
    );
    // The pair key was kept: the handshake at 10 s named it (its session is control-only,
    // not restricted), and it is the key at the end.
    let key: [u8; 8] = v.get("keys at the end").get("B (R)").get("current").array();
    assert_eq!(
        sim.b
            .endpoint
            .pair_keys(&sim.b.peer)
            .expect("known")
            .current,
        Some(key),
        "N57: the pair key is kept"
    );
    let (refused, limited) = (0, 0);
    // The door: control-only, and no normal session beside it.
    let door = v.get("door at B");
    assert_eq!(door.get("kind").text(), "control-only");
    let index = u32::from_le_bytes(door.get("index").array::<4>());
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::ControlOnly),
        Some((index, Kind::ControlOnly))
    );
    assert_eq!(sim.b.endpoint.session(&sim.b.peer, Slot::Current), None);
    // What it dropped on the door, by the record's two counts.
    let c = sim.b.endpoint.counters();
    assert_eq!(
        c.ctype_refused - refused,
        door.get("frames dropped by type").number(),
        "N57: the SUBMIT, dropped by its type"
    );
    assert_eq!(
        c.limited - limited,
        door.get("packets dropped and counted by the transport")
            .number(),
        "N57: the IP packet, 6/limited"
    );
}

/// N5b (K5P draft 109) on the reference's record: which control frames the hub's end of
/// the door takes from the suspended member and which it drops by their type. As N57 to
/// 10 s; A is not told, so its end is a normal session's and sends each frame of the
/// record, with the record's body, at the record's instant.
///
/// The record's IP packet has a run of its own: a member of this crate sends no IP to a
/// hub, so there A takes B, which is a hub, for a peer that is none.
///
/// **What of the record is compared:** the session's kind at B, what B took and what it
/// dropped, in order and each at its instant, the count, and the IP packet's drop. What
/// B's path rules do with the list is `k5-net-path`'s `tests/door.rs`.
#[test]
fn n5b_the_references_record_of_the_frames_the_door_takes_and_drops() {
    let v = vector("n57-suspended-at-hub")
        .get("N5b (the door's frames, K5P draft 109)")
        .clone();
    let name = "N5b";
    let to_the_door = [
        (When::At(0), A, Do::Connect),
        (When::At(5_000), B, Do::Suspend),
        (When::At(10_000), A, Do::Connect),
    ];
    let run = |hands: Vec<(When, bool, Do)>, bodies: Vec<Body>, a_knows_the_hub: bool| {
        let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
        sim.a = machine_of(true, &sim.shared, a_knows_the_hub);
        sim.b = machine_of(false, &sim.shared, true);
        sim.free = Some(everything_arrives);
        sim.bodies = bodies;
        sim.run(11_000);
        assert_eq!(
            sim.b
                .endpoint
                .session(&sim.b.peer, Slot::ControlOnly)
                .map(|s| s.1),
            Some(kind(v.get("the session at B"))),
            "{name}: the session at B"
        );
        assert_eq!(sim.b.endpoint.session(&sim.b.peer, Slot::Current), None);
        assert!(sim.refused_out.is_empty(), "{name}: {:?}", sim.refused_out);
        sim
    };
    let mut hands = to_the_door.to_vec();
    let mut bodies: Vec<Body> = Vec::new();
    let mut given: Vec<(u64, u8)> = Vec::new();
    for frame in v.get("input: frames given by hand").list() {
        assert_eq!(frame.get("by").text(), "A", "{name}: the record");
        let at = ms(frame.get("at (s)"));
        let (hex, _) = frame
            .get("ctype")
            .text()
            .split_once(' ')
            .expect("a type and its name");
        let ctype = u8::from_str_radix(hex.trim_start_matches("0x"), 16).expect("a type");
        hands.push((When::At(at), A, Do::SendControl(ctype)));
        bodies.push((at, A, frame.get("body (hex)").bytes()));
        given.push((at, ctype));
    }
    assert_eq!(given.len(), 7, "{name}: the record");
    let sim = run(hands, bodies, true);
    // The record's words for each frame.
    let words = |ctype: u8| match ctype {
        0x1A => "a veto (OBJECTION)",
        0x15 => "a suspension notice (SUSPENSION)",
        0x30 => "its candidate list (CAND, gen 1)",
        0x31 => "a CAND_ACK",
        0x11 => "a GET_ENTRIES",
        0x17 => "a SUBMIT",
        0x38 => "a relay request (RELAY_OPEN)",
        other => panic!("{name}: a frame the record does not have: {other:#04x}"),
    };
    let (mut taken, mut dropped) = (Vec::new(), Vec::new());
    for (at, ctype) in &given {
        let took = sim.control_in.contains(&(*at, B, *ctype));
        let refused = sim
            .counted
            .iter()
            .filter(|c| **c == (*at, B, "refused"))
            .count();
        assert_eq!(
            refused,
            usize::from(!took),
            "{name}: {} is taken, or dropped and counted once",
            words(*ctype)
        );
        let list = if took { &mut taken } else { &mut dropped };
        list.push(words(*ctype));
    }
    let recorded =
        |key: &str| -> Vec<String> { v.get(key).list().iter().map(|w| w.text().into()).collect() };
    assert_eq!(taken, recorded("taken at B (past the door)"), "{name}");
    assert_eq!(
        dropped,
        recorded("dropped on the door and counted at B"),
        "{name}"
    );
    assert_eq!(
        sim.b.endpoint.counters().ctype_refused,
        v.get("B's count of door drops").number(),
        "{name}: B's count"
    );
    // The IP packet: sent by A, and dropped by the transport at B.
    let mut hands = to_the_door.to_vec();
    hands.push((When::At(10_200), A, Do::TrySendIp));
    let sim = run(hands, Vec::new(), false);
    assert!(
        v.get("the IP packet").text().starts_with("6/limited"),
        "{name}: the record"
    );
    assert!(sim.counted.contains(&(10_200, B, "limited")), "{name}");
    assert!(!sim.ip_in.iter().any(|(_, at)| *at == B), "{name}");
}

// ---- A promotion and the door's end on the reference's records (drafts 69 and 73) ----

/// A stored pair key whose age this process knows: made at `at_ms` on its clock.
fn key_made(at_ms: u64) -> KeyStore {
    key_made_of([0x77; 32], at_ms)
}

/// This pair key, stored, made at `at_ms` on this process's clock.
fn key_made_of(key: [u8; 32], at_ms: u64) -> KeyStore {
    let mut key = StoredKey::loaded(&P, Zeroizing::new(key));
    key.made_ms = Some(at_ms);
    KeyStore::new(Some(key), None)
}

/// The pair key a record's world starts with, as the record's file states it: the
/// replay starts from the record's key, not from one of its own.
fn start_key(file: &str) -> [u8; 32] {
    stated(
        &vector(file),
        "the pair key the two machines hold at the start: current and Idle, made at 0 s (32 bytes)",
    )
}

/// One of a record's "input: values made by hand", by the name the record gives it:
/// a value the reference chose by hand for the record's world, which a replay takes
/// from the record and does not choose again.
fn stated<const N: usize>(at: &Json, name: &str) -> [u8; N] {
    at.get("input: values made by hand").get(name).array::<N>()
}

fn everything_arrives(_from_a: bool, _now: u64, _nth: usize) -> Option<u64> {
    Some(0)
}

/// A record's index, as the machine holds it.
fn index(j: &Json) -> u32 {
    u32::from_le_bytes(j.array::<4>())
}

/// A record's word for a session's kind.
fn kind(j: &Json) -> Kind {
    match j.text() {
        "normal" => Kind::Normal,
        "control-only" => Kind::ControlOnly,
        "restricted" => Kind::Restricted,
        "join" => Kind::Join,
        other => panic!("a kind the record names: {other}"),
    }
}

/// The record of one row of `n69-n70-promotion` or `n76-promotion-pair-key`.
fn promotion_record(file: &str, id: &str) -> Json {
    vector(file)
        .get("records")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("{file} has a record {id}"))
        .clone()
}

/// What a machine held at the end of the last instant at or before `t`.
fn held_at(sim: &Sim, t: u64) -> &[Held; 2] {
    &sim.held
        .iter()
        .rev()
        .find(|(when, _)| *when <= t)
        .expect("an instant at or before it")
        .1
}

/// The instants at which a machine sent a datagram that begins with `first`.
fn sent_at(sim: &Sim, by_a: bool, first: u8) -> Vec<u64> {
    sim.all
        .iter()
        .filter(|s| s.1 == by_a && s.2 == first)
        .map(|s| s.0)
        .collect()
}

/// The first instant at whose end a machine held the session with this index: the
/// instant it became Established there (a session is in no slot before that).
fn first_held(sim: &Sim, by_a: bool, index: u32) -> Option<u64> {
    sim.held
        .iter()
        .find(|(_, held)| held[usize::from(!by_a)].iter().any(|(x, _)| *x == index))
        .map(|(t, _)| *t)
}

/// Each instant at whose end a machine no longer held a session that it held at the end
/// of the instant before: when it erased it.
fn erased_at(sim: &Sim, by_a: bool, index: u32) -> Vec<u64> {
    let has = |held: &[Held; 2]| held[usize::from(!by_a)].iter().any(|(x, _)| *x == index);
    sim.held
        .windows(2)
        .filter(|w| has(&w[0].1) && !has(&w[1].1))
        .map(|w| w[1].0)
        .collect()
}

/// The wire's first byte of a transport packet (§3).
const TRANSPORT: u8 = 0x06;

/// N69 on the reference's record (`n69-n70-promotion`, (a) and (b)): the session of 0 s
/// is control-only at B until B's lease is back at 2 s, and normal and current at both
/// ends from then; A's IP packet of 1 s is dropped and counted at B; the two of 2 s are
/// delivered; nobody starts a handshake after 0 s.
///
/// **What of the record is compared:** every value of "(a) and (b)" but "B's log at
/// 2 s" (the reference's own words). Every packet takes 1 ms, as in the record.
#[test]
fn n69_the_references_record_of_a_control_only_session_whose_lease_returns() {
    let v = promotion_record("n69-n70-promotion", "N69");
    let ab = v.get("(a) and (b)");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), A, Do::SendIp),
        (When::At(2_000), B, Do::Lease(false)),
        (When::At(2_000), A, Do::SendIp),
        (When::At(2_000), B, Do::SendIp),
    ];
    let mut sim = Sim::new("N69", &Json::parse("[]"), 1, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n69-n70-promotion"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n69-n70-promotion"), 0),
    );
    let mut a_at_b = the_peer(&sim.b, false);
    a_at_b.lease_out = true;
    sim.b.endpoint.set_member(a_at_b, KeyStore::default());
    sim.free = Some(everything_arrives);
    sim.run(115_000);

    let pair = ab.get("the session of 0 s (A's index, B's)").list();
    let (at_a, at_b) = (index(&pair[0]), index(&pair[1]));
    let kinds = ab.get("its kind at A and at B just before 2 s").list();
    let before = held_at(&sim, 1_999);
    assert_eq!(
        before[0],
        vec![(at_a, kind(&kinds[0]))],
        "N69: at A before 2 s"
    );
    assert_eq!(
        before[1],
        vec![(at_b, kind(&kinds[1]))],
        "N69: at B before 2 s"
    );
    // (a) A's packet of 1 s at B.
    let fate = ab.get("(a) A's IP packet at 1 s at B").list();
    assert_eq!(fate.len(), 1);
    assert!(
        fate[0].text().starts_with("6/limited"),
        "N69 (a): the record"
    );
    assert_eq!(
        sim.counted,
        vec![(1_001, B, "limited")],
        "N69 (a): dropped and counted at B, and nothing else dropped in the run"
    );
    assert!(
        sim.ip_in.iter().all(|(t, _)| *t > 2_000),
        "N69 (a): not delivered: {:?}",
        sim.ip_in
    );
    // (b) Both packets of 2 s are delivered, on the session of 0 s.
    let delivered = ab
        .get("(b) IP delivered on the session of 0 s (at A, at B)")
        .list();
    for (who, n) in [(A, &delivered[0]), (B, &delivered[1])] {
        assert_eq!(
            sim.ip_in.iter().filter(|(_, at)| *at == who).count() as u64,
            n.number(),
            "N69 (b): delivered at {}",
            if who { "A" } else { "B" }
        );
    }
    let current = ab.get("current at A and at B at the end").list();
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::Current),
        Some((index(&current[0]), Kind::Normal)),
        "N69 (b): current at A at the end"
    );
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::Current),
        Some((
            index(&current[1]),
            kind(ab.get("B's kind of it at the end"))
        )),
        "N69 (b): current at B at the end"
    );
    assert_eq!(
        (index(&current[0]), index(&current[1])),
        (at_a, at_b),
        "N69 (b): the record's own two lines name one session"
    );
    for (t, held) in sim.held.iter().filter(|(t, _)| *t >= 2_000) {
        assert_eq!(
            held[1],
            vec![(at_b, Kind::Normal)],
            "N69 (b): at B at {t} ms"
        );
    }
    // Everything each machine sent from 2 s to the end of the run (115 s), by what it
    // is: the IP packet's length is that of A's packet of 1 s; a shorter transport
    // packet is the empty one, which the record calls a keepalive.
    let ip_len = sim
        .all
        .iter()
        .find(|s| s.0 == 1_000 && s.1 == A)
        .expect("A's IP packet of 1 s")
        .3;
    let sent = |by_a: bool, from: u64, to: u64| -> Vec<(u64, String)> {
        sim.all
            .iter()
            .filter(|s| s.1 == by_a && s.0 >= from && s.0 <= to)
            .map(|s| {
                let what = match (s.2, s.3) {
                    (0x01, _) => "INIT".to_string(),
                    (_, len) if len == ip_len => "IP packet".to_string(),
                    (_, len) if len < ip_len => "keepalive".to_string(),
                    (first, len) => format!("{first:#04x} of {len} bytes"),
                };
                (s.0, what)
            })
            .collect()
    };
    let recorded = |field: &str| -> Vec<(u64, String)> {
        ab.get(field)
            .list()
            .iter()
            .map(|e| (ms(&e.list()[0]), e.list()[1].text().to_string()))
            .collect()
    };
    assert_eq!(
        sent(B, 2_000, 2_000),
        recorded("what B sent at 2 s (t, what)"),
        "N69 (b): what B sent at 2 s"
    );
    assert_eq!(
        sent(B, 2_000, 115_000),
        recorded("what B sent from 2 s to 115 s (t, what)"),
        "N69 (b): what B sent from 2 s to 115 s"
    );
    assert_eq!(
        sent(A, 2_000, 115_000),
        recorded("what A sent from 2 s to 115 s (t, what)"),
        "N69 (b): what A sent from 2 s to 115 s"
    );
    // Handshakes started in the whole run.
    let mut started: Vec<(u64, &str)> = sim
        .all
        .iter()
        .filter(|s| s.2 == 0x01)
        .map(|s| (s.0, if s.1 { "A" } else { "B" }))
        .collect();
    started.sort_unstable();
    let recorded: Vec<(u64, &str)> = ab
        .get("handshakes started (t, by)")
        .list()
        .iter()
        .map(|e| (ms(&e.list()[0]), e.list()[1].text()))
        .collect();
    assert_eq!(started, recorded, "N69 (b): handshakes started");
}

/// N69 (c) on the reference's record: with a normal session made 100 s before (V2's,
/// after a first contact at 0 s; the row's 0 s is 100 s here), which B stopped using
/// for data when its lease went out at 50 s, the session of the row's 0 s is current at
/// B from the row's 2 s and the older one is previous from then.
#[test]
fn n69_c_the_references_record_of_the_older_session_made_previous() {
    let v = promotion_record("n69-n70-promotion", "N69");
    let c = v.get("(c)");
    let zero = 100_000;
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(50_000), B, Do::Lease(true)),
        (When::At(zero), A, Do::Connect),
        (When::At(zero + 2_000), B, Do::Lease(false)),
        (When::At(zero + 2_000), A, Do::SendIp),
        (When::At(zero + 2_000), B, Do::SendIp),
    ];
    let mut sim = Sim::new("N69 (c)", &Json::parse("[]"), 1, hands);
    sim.free = Some(everything_arrives);
    sim.run(zero + 115_000);
    let older = index(c.get("B's session of -100 s (V2's)"));
    let newer = index(c.get("B's session of 0 s"));
    let from = zero + ms(c.get("V2's session at B: previous from (s after the row's 0)"));
    let at_b = |t: u64| -> &Placed {
        &sim.placed
            .iter()
            .rev()
            .find(|(when, _)| *when <= t)
            .expect("an instant")
            .1[1]
    };
    assert_eq!(
        at_b(zero - 1),
        &vec![(Slot::Current, older)],
        "N69 (c): V2's session at B before the row's 0 s"
    );
    assert_eq!(
        at_b(from - 1),
        &vec![(Slot::Current, older), (Slot::ControlOnly, newer)],
        "N69 (c): just before the lease is back"
    );
    assert_eq!(
        at_b(from),
        &vec![(Slot::Current, newer), (Slot::Previous, older)],
        "N69 (c): at the instant the lease is back"
    );
    assert!(
        sim.placed.iter().any(|(t, _)| *t == from),
        "N69 (c): the row's 2 s is an instant"
    );
    assert_eq!(
        index(c.get("current at B at 2 s on")),
        newer,
        "N69 (c): the record's two lines name one session"
    );
    for (t, placed) in sim.placed.iter().filter(|(t, _)| *t >= from) {
        assert!(
            placed[1].contains(&(Slot::Current, newer)),
            "N69 (c): current at B at {t} ms: {:x?}",
            placed[1]
        );
    }
    assert_eq!(
        sim.ip_in
            .iter()
            .filter(|(t, at)| *at == B && *t >= from)
            .count() as u64,
        c.get("IP at 2 s delivered at B on the session of 0 s")
            .number(),
        "N69 (c): A's IP packet of 2 s at B"
    );
}

/// N70 on the reference's record: the door is erased at each end when the suspension
/// ends there, and the member's INIT follows at that instant.
///
/// **What of the record is compared:** every value of the case. The hub's last HEAD
/// (draft 72) is the layer above's frame: here the hub is handed it at that instant,
/// before it learns that the suspension has ended.
fn n70(case: &str, more: Vec<(When, bool, Do)>, end: u64) {
    let v = promotion_record("n69-n70-promotion", "N70");
    let c = v.get(case);
    let name = format!("N70 {case}");
    // The row's 0 s is 10 s here (V1, V8 and V2 at 0 s; suspended at both at 5 s).
    let zero = 10_000;
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), B, Do::Suspend),
        (When::At(5_000), A, Do::Suspended(true)),
        (When::At(zero), A, Do::Connect),
        (When::At(20_000), B, Do::SendControl(0x10)),
        (When::At(20_000), B, Do::EndSuspension),
    ];
    hands.extend(more);
    let mut sim = Sim::new(&name, &Json::parse("[]"), 1, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.free = Some(everything_arrives);
    sim.run(end);

    let door = c.get("the door: A's index, B's").list();
    let (door_a, door_b) = (index(&door[0]), index(&door[1]));
    let before = held_at(&sim, 19_999);
    assert!(
        before[0].contains(&(door_a, Kind::ControlOnly)),
        "{name}: the door at A: {:x?}",
        before[0]
    );
    assert_eq!(
        before[1],
        vec![(door_b, Kind::ControlOnly)],
        "{name}: the door at B"
    );
    let erased = c.get("the door erased (at A, at B)").list();
    let last = held_at(&sim, end);
    for (i, who) in ["A", "B"].into_iter().enumerate() {
        let gone = !last[i].iter().any(|(x, _)| *x == [door_a, door_b][i]);
        assert_eq!(
            gone,
            matches!(erased[i], Json::Bool(true)),
            "{name}: the door erased at {who}"
        );
        assert!(matches!(erased[i], Json::Bool(_)), "{name}: the record");
    }
    // The hub erases at 20 s, whatever the member does.
    assert!(
        !held_at(&sim, 20_000)[1].iter().any(|(x, _)| *x == door_b),
        "{name}: the hub's end is gone at 20 s"
    );
    // Draft 74: the member's older session, V2's, which it kept beside the door, goes
    // with the door when the suspension ends at the member.
    let older = held_at(&sim, 4_999)[0].clone();
    assert_eq!(older.len(), 1, "{name}: A's one session before 5 s");
    assert_eq!(older[0].1, Kind::Normal, "{name}: V2's session at A");
    assert_eq!(
        first_held(&sim, A, older[0].0),
        Some(10),
        "{name}: it is the record's session of 0.01 s"
    );
    let recorded: Vec<u64> = c
        .get("A's session of 0.01 s (V2's): erased at A at (s) (draft 74)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(recorded.len(), 1, "{name}: the record");
    assert_eq!(
        erased_at(&sim, A, older[0].0),
        recorded,
        "{name}: when A erased V2's session"
    );
    let inits: Vec<u64> = c.get("A's INITs at (s)").list().iter().map(ms).collect();
    assert_eq!(sent_at(&sim, A, 0x01), inits, "{name}: A's INITs");
    assert_eq!(
        sent_at(&sim, B, 0x01),
        Vec::<u64>::new(),
        "{name}: B's INITs"
    );
    let new = c
        .get("the new session (A's kind, B's kind, A's index, B's index)")
        .list();
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::Current),
        Some((index(&new[2]), kind(&new[0]))),
        "{name}: the new session at A"
    );
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::Current),
        Some((index(&new[3]), kind(&new[1]))),
        "{name}: the new session at B"
    );
    // What B dropped and counted as for no session.
    let no_session: Vec<u64> = sim
        .counted
        .iter()
        .filter(|(_, at, what)| *at == B && *what == "dropped")
        .map(|(t, _, _)| *t)
        .collect();
    let recorded: Vec<u64> = c
        .get("B's count of packets for no session (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(no_session, recorded, "{name}: B's count for no session");
    for e in c
        .get("packets on the door after the hub's end (t, from, dropped)")
        .list()
    {
        let e = e.list();
        let t = ms(&e[0]);
        assert_eq!(e[1].text(), "A", "{name}: the record");
        assert!(
            e[2].text().starts_with("4.5/no-session"),
            "{name}: the record"
        );
        assert!(
            sim.all.iter().any(|s| s.0 == t && s.1 == A && s.2 != 0x01),
            "{name}: A sent a packet at {t} ms"
        );
        assert!(
            no_session.contains(&(t + 1)),
            "{name}: and B dropped it as it arrived"
        );
    }
    // The hub's last HEAD.
    for e in c
        .get("the hub's last HEAD (t, on B's door, how A took it) (draft 72)")
        .list()
    {
        let e = e.list();
        let t = ms(&e[0]);
        assert!(
            sim.all
                .iter()
                .any(|s| s.0 == t && s.1 == B && s.2 != 0x02 && s.2 != 0x01),
            "{name}: B sent its HEAD at {t} ms"
        );
        let delivered = sim.control_in.contains(&(t + 1, A, 0x10));
        let dropped = sim.counted.contains(&(t + 1, A, "dropped"));
        match e[2].text() {
            "delivered" => assert!(delivered && !dropped, "{name}: the HEAD at A"),
            how if how.starts_with("4.5/no-session") => {
                assert!(dropped && !delivered, "{name}: the HEAD at A");
            }
            how => panic!("{name}: the record has the HEAD taken as {how}"),
        }
    }
    if let Some(sent) = c.opt("B sent at 21 s (as it arrives, 21.001 s)") {
        assert!(sent.list().is_empty(), "{name}: the record");
        assert!(
            !sim.all.iter().any(|s| s.0 == 21_001 && s.1 == B),
            "{name}: B answers the member's frame with nothing"
        );
    }
}

#[test]
fn n70_a_the_references_record_of_a_door_that_ends_at_both_at_once() {
    n70(
        "(a)",
        vec![(When::At(20_000), A, Do::Suspended(false))],
        25_000,
    );
}

#[test]
fn n70_b_the_references_record_of_a_door_that_ends_at_the_hub_first() {
    n70(
        "(b)",
        vec![
            (When::At(21_000), A, Do::SendControl(0x25)),
            (When::At(30_000), A, Do::Suspended(false)),
        ],
        35_000,
    );
}

/// One case of N75 on the reference's record (`n75-door-member`): hub B and member A
/// hold a pair key (first contact at 0 s); at 5 s A learns that a suspension against it
/// is in force (in (a) the hub suspends it at that instant too); A handshakes at 10 s;
/// at 11 s A sends a `GET_ENTRIES`, a `GET_HELD` and a `CAND`; at 12 s the hub sends an
/// `ENTRY`, a `HEAD` and a `CAND_ACK`, and in (b), from its normal end, a `HEARTBEAT`, a
/// `PK_REQ` and a `CAND` (which no hub sends) too.
/// Every packet takes 1 ms, as in the record.
///
/// **What of the record is compared:** every value of the case.
fn n75(case: &str, in_force_at_the_hub: bool) {
    const NAMES: [(&str, u8); 8] = [
        ("GET_ENTRIES", 0x11),
        ("GET_HELD", 0x25),
        ("CAND", 0x30),
        ("ENTRY", 0x12),
        ("HEAD", 0x10),
        ("CAND_ACK", 0x31),
        ("HEARTBEAT", 0x13),
        ("PK_REQ", 0x04),
    ];
    let v = promotion_record("n75-door-member", "N75");
    let c = v.get(case);
    let name = format!("N75 {case}");
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    if in_force_at_the_hub {
        hands.push((When::At(5_000), B, Do::Suspend));
    }
    hands.extend([
        (When::At(5_000), A, Do::Suspended(true)),
        (When::At(10_000), A, Do::Connect),
        (When::At(11_000), A, Do::SendControl(0x11)),
        (When::At(11_000), A, Do::SendControl(0x25)),
        (When::At(11_000), A, Do::SendControl(0x30)),
        (When::At(12_000), B, Do::SendControl(0x12)),
        (When::At(12_000), B, Do::SendControl(0x10)),
        (When::At(12_000), B, Do::SendControl(0x31)),
    ]);
    if !in_force_at_the_hub {
        hands.extend([
            (When::At(12_000), B, Do::SendControl(0x13)),
            (When::At(12_000), B, Do::SendControl(0x04)),
            (When::At(12_000), B, Do::SendControl(0x30)),
        ]);
    }
    let mut sim = Sim::new(&name, &Json::parse("[]"), 1, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.free = Some(everything_arrives);
    sim.run(13_000);

    // Each end of the session of 10 s.
    let at_m = c.get("M's end: kind, the door's limits").list();
    assert!(matches!(at_m[1], Json::Bool(true)), "{name}: the record");
    assert_eq!(
        sim.a
            .endpoint
            .session(&sim.a.peer, Slot::ControlOnly)
            .map(|s| s.1),
        Some(kind(&at_m[0])),
        "{name}: M's end"
    );
    let at_hub = c.get("the hub's end: kind, the door").list();
    let door = matches!(at_hub[1], Json::Bool(true));
    assert_eq!(door, in_force_at_the_hub, "{name}: the record");
    let slot = if door {
        Slot::ControlOnly
    } else {
        Slot::Current
    };
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, slot).map(|s| s.1),
        Some(kind(&at_hub[0])),
        "{name}: the hub's end"
    );
    // What each end did with the other's frames, as they arrived.
    let mut drops = [0usize; 2];
    for (key, at, at_a, i) in [
        (
            "at the hub, M's frames of 11 s (as they arrive, 11.001 s)",
            11_001,
            B,
            0,
        ),
        ("at M, the hub's frames of 12 s (12.001 s)", 12_001, A, 1),
    ] {
        let frames = c.get(key);
        let mut named = 0;
        for (frame, ctype) in NAMES {
            let Some(fate) = frames.opt(frame) else {
                assert!(
                    !sim.control_in.contains(&(at, at_a, ctype)),
                    "{name}: a {frame} the record does not have was delivered"
                );
                continue;
            };
            named += 1;
            let delivered = sim.control_in.contains(&(at, at_a, ctype));
            match fate.text() {
                "taken" => assert!(
                    delivered,
                    "{name}: the {frame} is taken. At that instant this end counted {:?}; \
                     the two held {:x?} just before, and at the end M has {:x?} and the \
                     hub {:x?}",
                    sim.counted
                        .iter()
                        .filter(|x| x.0 == at && x.1 == at_a)
                        .collect::<Vec<_>>(),
                    held_at(&sim, at - 2),
                    sim.placed.last().map(|p| &p.1[0]),
                    sim.placed.last().map(|p| &p.1[1]),
                ),
                "dropped and counted (the door)" => {
                    assert!(!delivered, "{name}: the {frame} is dropped");
                    drops[i] += 1;
                }
                other => panic!("{name}: the record has the {frame} {other}"),
            }
        }
        let sent = if at_a == B || in_force_at_the_hub {
            3
        } else {
            6
        };
        assert_eq!(named, sent, "{name}: the record names each frame sent");
        let counted = sim
            .counted
            .iter()
            .filter(|x| **x == (at, at_a, "refused"))
            .count();
        assert_eq!(counted, drops[i], "{name}: counted as they arrived, {key}");
    }
    let recorded: Vec<usize> = c
        .get("door drops counted at the hub, at M")
        .list()
        .iter()
        .map(|n| usize::try_from(n.number()).expect("a small count"))
        .collect();
    assert_eq!(recorded, drops, "{name}: the record's own counts");
    for (i, at_a) in [B, A].into_iter().enumerate() {
        let all = sim
            .counted
            .iter()
            .filter(|x| x.1 == at_a && x.2 == "refused")
            .count();
        assert_eq!(
            all, drops[i],
            "{name}: nothing else was dropped by its type"
        );
    }
    // M was refused nothing (a refusal stops the run), and sent its three frames.
    assert_eq!(
        c.get("M's refusals to send").number(),
        0,
        "{name}: the record"
    );
    let sent: Vec<&str> = c
        .get("what M sent at 11 s")
        .list()
        .iter()
        .map(Json::text)
        .collect();
    assert_eq!(sent, ["0x11", "0x25", "0x30"], "{name}: the record");
    assert_eq!(
        sim.all.iter().filter(|s| s.0 == 11_000 && s.1 == A).count(),
        3,
        "{name}: M's three packets at 11 s"
    );
    // Draft 76: M's two sessions at 11 s, each with the instant it became Established
    // at M, and the one §5 picks for its frames: the one made last.
    let sessions = c
        .get("M's sessions with the hub at 11 s (index, kind, Established at)")
        .list();
    let at_11 = &held_at(&sim, 11_000)[0];
    assert_eq!(at_11.len(), sessions.len(), "{name}: M's sessions at 11 s");
    for s in sessions {
        let s = s.list();
        let (session, of_kind, since) = (index(&s[0]), kind(&s[1]), ms(&s[2]));
        assert!(
            at_11.contains(&(session, of_kind)),
            "{name}: M holds {session:08x} as the record says: {at_11:x?}"
        );
        assert_eq!(
            first_held(&sim, A, session),
            Some(since),
            "{name}: when {session:08x} became Established at M"
        );
    }
    let on = index(c.get("the session M's frames of 11 s went on (draft 76, §5)"));
    let made_last = at_11
        .iter()
        .map(|(x, _)| (first_held(&sim, A, *x), *x))
        .max()
        .expect("M holds a session");
    assert_eq!(
        made_last.1, on,
        "{name}: the record's session is the one M made last"
    );
    // M's three packets name one session of the hub's: its end of the handshake of 10 s.
    let to: Vec<u32> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 11_000 && w.1 == A && w.2 == TRANSPORT)
        .map(|w| w.3)
        .collect();
    assert_eq!(to.len(), 3, "{name}: M's three transport packets at 11 s");
    assert!(to.iter().all(|x| *x == to[0]), "{name}: all on one session");
    assert!(
        first_held(&sim, B, to[0]).is_some_and(|t| t >= 10_000),
        "{name}: M's frames went on the session made at 10 s, not on the older one: \
         the hub has held {:08x} since {:?} ms",
        to[0],
        first_held(&sim, B, to[0])
    );
    assert!(
        sim.control_on
            .iter()
            .filter(|c| c.0 == 11_001 && c.1 == B)
            .all(|c| c.3 == to[0]),
        "{name}: and the hub took them there"
    );
}

#[test]
fn n75_a_the_references_record_of_the_members_end_with_the_suspension_in_force_at_the_hub() {
    n75("(a) the suspension in force at the hub", true);
}

#[test]
fn n75_b_the_references_record_of_the_members_end_with_a_hub_that_no_longer_suspends() {
    n75("(b) not in force at the hub", false);
}

/// The record of one row of `n77-n79-door-and-members`.
fn door_and_members(id: &str) -> Json {
    promotion_record("n77-n79-door-and-members", id)
}

/// The one session a machine held first within `[from, to)`.
fn made_in(sim: &Sim, by_a: bool, from: u64, to: u64, name: &str) -> (u32, u64) {
    let mut found: Vec<(u32, u64)> = Vec::new();
    for (_, held) in &sim.held {
        for (x, _) in &held[usize::from(!by_a)] {
            let since = first_held(sim, by_a, *x).expect("it is held");
            if since >= from && since < to && !found.contains(&(*x, since)) {
                found.push((*x, since));
            }
        }
    }
    assert_eq!(
        found.len(),
        1,
        "{name}: one session made from {from} to {to} ms at {}: {found:x?}",
        if by_a { "A" } else { "B" }
    );
    found[0]
}

/// A run of N77 or N78 (`n77-n79-door-and-members`): hub B and member A (M) hold a
/// pair key and V2's normal session; no suspension against M is in force at the hub. At
/// 5 s M learns that a notice against it is in force. `more` is what the row has after
/// 5 s (N78 is "as N77 to 5 s": it is a run of its own, without N77's frames of 6 s,
/// which would leave each end owing an empty packet on the session of 0 s at 16 s).
/// Every packet takes 1 ms, as in the record.
fn door_run(name: &str, more: Vec<(When, bool, Do)>, end: u64) -> Sim {
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), A, Do::Suspended(true)),
    ];
    hands.extend(more);
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.free = Some(everything_arrives);
    sim.run(end);
    sim
}

/// The control frames the records of this file name, by type.
fn frame_named(what: &str) -> u8 {
    match what {
        "GET_ENTRIES" | "0x11" => 0x11,
        "GET_HELD" | "0x25" => 0x25,
        "HEARTBEAT" | "0x13" => 0x13,
        "SUBMIT" | "0x17" => 0x17,
        "PK_REQ" | "0x04" => 0x04,
        "HEAD" | "0x10" => 0x10,
        "ENTRY" | "0x12" => 0x12,
        "CAND" | "0x30" => 0x30,
        "CAND_ACK" | "0x31" => 0x31,
        other => panic!("a frame the record names: {other}"),
    }
}

fn frames(list: &Json) -> Vec<u8> {
    list.list().iter().map(|f| frame_named(f.text())).collect()
}

/// N77 on the reference's record: from the moment M learns of the notice against it,
/// its older normal session with the hub is under the door's limits at M (three of the
/// six frames it is given are refused, three of the hub's six are dropped and counted),
/// and a handshake the hub starts gives M a control-only session that never becomes a
/// normal one.
///
/// **What of the record is compared:** every value of (a) and (b) but the two that say
/// "the door's limits" of a session at M and "the door" at the hub, which are flags
/// inside a machine: what they cause is compared (what M refuses to send, what it drops,
/// and that the session of 7 s is control-only at M and never normal).
#[test]
fn n77_the_references_record_of_an_older_session_under_the_door() {
    let v = door_and_members("N77");
    let name = "N77";
    // At 6 s M is given a `GET_ENTRIES`, a `GET_HELD`, a `CAND`, a `HEARTBEAT`, a
    // `SUBMIT` and a `CAND_ACK`, and the hub sends a `HEARTBEAT`, a `PK_REQ`, a `CAND`, a
    // `HEAD`, an `ENTRY` and a `CAND_ACK`; at 7 s the hub starts a handshake.
    let sim = door_run(
        name,
        vec![
            (When::At(6_000), A, Do::TrySendControl(0x11)),
            (When::At(6_000), A, Do::TrySendControl(0x25)),
            (When::At(6_000), A, Do::TrySendControl(0x30)),
            (When::At(6_000), A, Do::TrySendControl(0x13)),
            (When::At(6_000), A, Do::TrySendControl(0x17)),
            (When::At(6_000), A, Do::TrySendControl(0x31)),
            (When::At(6_000), B, Do::SendControl(0x13)),
            (When::At(6_000), B, Do::SendControl(0x04)),
            (When::At(6_000), B, Do::SendControl(0x30)),
            (When::At(6_000), B, Do::SendControl(0x10)),
            (When::At(6_000), B, Do::SendControl(0x12)),
            (When::At(6_000), B, Do::SendControl(0x31)),
            (When::At(7_000), B, Do::Connect),
        ],
        19_999,
    );
    let a = v.get("(a) the session of 0 s under the door");
    // The session of 0 s: a normal session at both ends, and M's current one.
    let s0 = held_at(&sim, 4_999);
    assert_eq!((s0[0].len(), s0[1].len()), (1, 1), "{name}: one session");
    let (m0, h0) = (s0[0][0], s0[1][0]);
    let at_m = a
        .get("M's session of 0 s: its kind at M, its door's limits at M from 5 s")
        .list();
    assert_eq!(m0.1, kind(&at_m[0]), "{name}: the kind at M");
    assert!(matches!(at_m[1], Json::Bool(true)), "{name}: the record");
    let at_hub = a.get("the hub's end of it: kind, the door").list();
    assert_eq!(h0.1, kind(&at_hub[0]), "{name}: the kind at the hub");
    assert!(matches!(at_hub[1], Json::Bool(false)), "{name}: the record");
    assert!(
        held_at(&sim, 6_500)[0].contains(&m0),
        "{name}: M still holds it, as a normal session, after 5 s"
    );
    // What M was given, sent and refused.
    let given = frames(a.get("M was given (6 s)"));
    assert_eq!(
        given,
        [0x11, 0x25, 0x30, 0x13, 0x17, 0x31],
        "{name}: the record"
    );
    let sent = frames(a.get("M sent (6 s)"));
    let refused: Vec<u8> = sim
        .refused_out
        .iter()
        .filter(|r| r.0 == 6_000 && r.1 == A)
        .map(|r| r.2.expect("a control frame"))
        .collect();
    assert_eq!(
        refused.len() as u64,
        a.get("M refused to send (counted)").number(),
        "{name}: M's refusals: {:?}",
        sim.refused_out
    );
    let not_sent: Vec<u8> = given
        .iter()
        .copied()
        .filter(|g| !sent.contains(g))
        .collect();
    assert_eq!(refused, not_sent, "{name}: which frames M refused");
    assert_eq!(
        sim.refused_out.len(),
        refused.len(),
        "{name}: nothing else was refused in the run"
    );
    let m_packets: Vec<u32> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 6_000 && w.1 == A)
        .map(|w| w.3)
        .collect();
    assert_eq!(
        m_packets,
        vec![h0.0; sent.len()],
        "{name}: M's packets at 6 s, each on the session of 0 s"
    );
    let took: Vec<(u8, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.0 == 6_001 && c.1 == B)
        .map(|c| (c.2, c.3))
        .collect();
    let recorded: Vec<(u8, u32)> = frames(a.get("the hub took (6.001 s)"))
        .into_iter()
        .map(|f| (f, h0.0))
        .collect();
    assert_eq!(took, recorded, "{name}: what the hub took");
    assert_eq!(recorded.len(), sent.len(), "{name}: the record");
    // What the hub sent, and what M did with each.
    let hub_sent = frames(a.get("the hub sent (6 s)"));
    assert_eq!(
        hub_sent,
        [0x13, 0x04, 0x30, 0x10, 0x12, 0x31],
        "{name}: the record"
    );
    let hub_packets: Vec<u32> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 6_000 && w.1 == B)
        .map(|w| w.3)
        .collect();
    assert_eq!(
        hub_packets,
        vec![m0.0; hub_sent.len()],
        "{name}: the hub's packets at 6 s, each on the session of 0 s"
    );
    let delivered: Vec<(u8, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.0 == 6_001 && c.1 == A)
        .map(|c| (c.2, c.3))
        .collect();
    let recorded: Vec<(u8, u32)> = frames(a.get("delivered at M (6.001 s)"))
        .into_iter()
        .map(|f| (f, m0.0))
        .collect();
    assert_eq!(delivered, recorded, "{name}: what M took");
    let dropped = frames(a.get("dropped and counted at M (6.001 s)"));
    let left: Vec<u8> = hub_sent
        .iter()
        .copied()
        .filter(|f| !delivered.iter().any(|d| d.0 == *f))
        .collect();
    assert_eq!(left, dropped, "{name}: what M did not take");
    let counted = sim
        .counted
        .iter()
        .filter(|x| **x == (6_001, A, "refused"))
        .count();
    assert_eq!(
        counted,
        dropped.len(),
        "{name}: each one counted as it arrived"
    );
    assert_eq!(
        sim.counted.len(),
        dropped.len(),
        "{name}: nothing else was dropped and counted in the run: {:?}",
        sim.counted
    );

    // (b) The handshake the hub starts at 7 s.
    let b = v.get("(b) a handshake the hub starts");
    let started = b.get("started by").list();
    assert_eq!(started.len(), 1, "{name}: the record");
    assert_eq!(started[0].text(), "B", "{name}: the record");
    assert_eq!(
        sim.all
            .iter()
            .filter(|s| s.0 == 7_000 && s.2 == 0x01)
            .map(|s| s.1)
            .collect::<Vec<_>>(),
        [B],
        "{name}: the hub's INIT at 7 s"
    );
    let kinds = b
        .get("the hub's handshake of 7 s: kind at M, at the hub")
        .list();
    let (at_m, _) = made_in(&sim, A, 7_000, 8_000, name);
    let (at_hub, _) = made_in(&sim, B, 7_000, 8_000, name);
    let just_after = held_at(&sim, 7_500);
    assert!(
        just_after[0].contains(&(at_m, kind(&kinds[0].list()[0]))),
        "{name}: the kind at M: {:x?}",
        just_after[0]
    );
    assert!(
        just_after[1].contains(&(at_hub, kind(&kinds[1].list()[0]))),
        "{name}: the kind at the hub: {:x?}",
        just_after[1]
    );
    let limits = b.get("its door's limits at M; made normal ever").list();
    assert!(
        matches!(limits[0].list()[0], Json::Bool(true)),
        "{name}: the record"
    );
    assert!(
        matches!(limits[1].list()[0], Json::Bool(false)),
        "{name}: the record"
    );
    for (t, held) in &sim.held {
        assert!(
            !held[0].contains(&(at_m, Kind::Normal)),
            "{name}: the session of 7 s is never a normal one at M (at {t} ms)"
        );
    }
}

/// N78 on the reference's record, a run of its own from 5 s: at 8 s M starts a
/// handshake with the hub; at 20 s the suspension ends at M, which erases every session
/// it holds with the hub, the older normal one with the door's, and starts a handshake
/// at once; the session that makes is normal at both ends. A `HEAD` that the hub then
/// sends by hand on what it still holds from before 20 s, a session M has erased, is for
/// no session at M.
///
/// **What of the record is compared:** every value.
#[cfg(feature = "test-hooks")]
#[test]
fn n78_the_references_record_of_the_end_of_a_suspension_at_the_member() {
    let v = door_and_members("N78");
    let r = v.get("the end of the suspension at M");
    let name = "N78";
    let sim = door_run(
        name,
        vec![
            (When::At(8_000), A, Do::Connect),
            (When::At(20_000), A, Do::Suspended(false)),
            (
                When::At(20_500),
                B,
                Do::SendControlOnHeldBefore(20_000, 0x10),
            ),
        ],
        21_000,
    );
    let m0 = held_at(&sim, 4_999)[0][0].0;
    let (m8, _) = made_in(&sim, A, 8_000, 9_000, name);
    let (h8, _) = made_in(&sim, B, 8_000, 9_000, name);
    let kinds = r.get("the session of 8 s: kind at M, at the hub").list();
    let before = held_at(&sim, 19_999);
    assert!(
        before[0].contains(&(m8, kind(&kinds[0]))),
        "{name}: the session of 8 s at M: {:x?}",
        before[0]
    );
    assert!(
        before[1].contains(&(h8, kind(&kinds[1]))),
        "{name}: the session of 8 s at the hub: {:x?}",
        before[1]
    );
    let erased = r
        .get("M's sessions at 20 s: erased (of 0 s, of 8 s)")
        .list();
    for (i, session) in [m0, m8].into_iter().enumerate() {
        assert!(matches!(erased[i], Json::Bool(true)), "{name}: the record");
        assert_eq!(
            erased_at(&sim, A, session),
            [20_000],
            "{name}: M erased {session:08x} at 20 s"
        );
    }
    let inits: Vec<u64> = r
        .get("M's INITs from 20 s (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(
        sent_at(&sim, A, 0x01)
            .into_iter()
            .filter(|t| *t >= 20_000)
            .collect::<Vec<_>>(),
        inits,
        "{name}: M's INITs from 20 s"
    );
    let after = r
        .get("the session made after: kind at M, at the hub")
        .list();
    let (m20, _) = made_in(&sim, A, 20_000, 21_000, name);
    let (h20, _) = made_in(&sim, B, 20_000, 21_000, name);
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::Current),
        Some((m20, kind(&after[0].list()[0]))),
        "{name}: the session made after, at M"
    );
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::Current),
        Some((h20, kind(&after[1].list()[0]))),
        "{name}: the session made after, at the hub"
    );
    let new = r.get("its indexes new at each end").list();
    for (i, (by_a, session)) in [(A, m20), (B, h20)].into_iter().enumerate() {
        assert!(matches!(new[i], Json::Bool(true)), "{name}: the record");
        assert_eq!(
            first_held(&sim, by_a, session).map(|t| t >= 20_000),
            Some(true),
            "{name}: an index this end had not held before"
        );
    }
    // The hub's frames at 20.5 s on what it still holds from before 20 s.
    let late = r
        .get("packets to M on the erased sessions after 20 s (t, what, at M)")
        .list();
    let recorded: Vec<u64> = late.iter().map(|e| ms(&e.list()[0])).collect();
    for e in late {
        let e = e.list();
        assert_eq!(frame_named(e[1].text()), 0x10, "{name}: the record");
        assert!(
            e[2].text().starts_with("4.5/no-session"),
            "{name}: the record"
        );
    }
    let hub_sent: Vec<(u64, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.0 > 20_000 && w.1 == B && w.2 == TRANSPORT && w.3 != m20)
        .map(|w| (w.0, w.3))
        .collect();
    // What a mismatch here needs beside it: every transport packet of the run from 6 s
    // to 20 s (when, whether M sent it, the receiver's index), and when the hub erased
    // each session it ever held.
    let transport: Vec<(u64, bool, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.0 >= 6_000 && w.0 < 20_000 && w.2 == TRANSPORT)
        .map(|w| (w.0, w.1, w.3))
        .collect();
    let mut hub_held: Vec<u32> = Vec::new();
    for (_, held) in &sim.held {
        for (x, _) in &held[1] {
            if !hub_held.contains(x) {
                hub_held.push(*x);
            }
        }
    }
    let hub_erased: Vec<(u32, Option<u64>, Vec<u64>)> = hub_held
        .iter()
        .map(|x| (*x, first_held(&sim, B, *x), erased_at(&sim, B, *x)))
        .collect();
    assert_eq!(
        hub_sent.iter().map(|x| x.0).collect::<Vec<_>>(),
        recorded,
        "{name}: the hub's packets after 20 s on sessions from before 20 s (t in ms, M's \
         index): {hub_sent:x?}. The hub held {:x?} just before 20 s. Transport packets \
         from 6 s to 20 s (ms, from M, the receiver's index): {transport:?}. Each session \
         the hub held (index, Established at, erased at, in ms): {hub_erased:?}",
        before[1]
    );
    let dropped: Vec<u64> = sim
        .counted
        .iter()
        .filter(|x| x.0 > 20_000 && x.1 == A && x.2 == "dropped")
        .map(|x| x.0)
        .collect();
    assert_eq!(
        dropped,
        recorded.iter().map(|t| t + 1).collect::<Vec<_>>(),
        "{name}: each one for no session at M as it arrives"
    );
    assert!(
        !sim.control_in.iter().any(|c| c.0 > 20_000 && c.1 == A),
        "{name}: and none is delivered"
    );
}

/// N79 on the reference's record: a suspended machine and a member that is no hub. From
/// the instant M learns of the notice it holds no session and no pair key with P, sends
/// P nothing (an IP packet it is given, a handshake it is asked for by hand), and takes
/// no packet on the erased session and no INIT of P's. With a hub the same M keeps its
/// session and its pair key.
///
/// **What of the record is compared:** every value (the record remade for draft 79),
/// and the words for why M dropped each of P's packets (the
/// reference's own): P's packet and its INITs are dropped and counted as each arrives; a
/// cookie request names no member, and M answers it as any machine answers any (§4.7);
/// P then sends its INIT as two fragments (§9.1), of which M takes the first and drops
/// the INIT the second completes. Every packet takes 1 ms here, as in the record.
#[test]
fn n79_the_references_record_of_a_suspended_machine_and_a_member_that_is_no_hub() {
    let v = door_and_members("N79");
    let r = v.get("record");
    let name = "N79";
    // Toward the hub H.
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), A, Do::Suspended(true)),
    ];
    let mut sim = Sim::new("N79 with H", &Json::parse("[]"), 1, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.free = Some(everything_arrives);
    sim.run(10_000);
    let with_h = r
        .get("with H at 10 s: M's session of 0 s live, under the door; M's pair key with H held")
        .list();
    assert_eq!(with_h.len(), 3, "{name}: the record");
    assert!(
        with_h.iter().all(|x| matches!(x, Json::Bool(true))),
        "{name}: the record"
    );
    let m0 = held_at(&sim, 4_999)[0].clone();
    assert_eq!(m0.len(), 1, "{name}: M's one session with H");
    assert_eq!(
        held_at(&sim, 10_000)[0],
        m0,
        "{name}: M's session with H at 10 s"
    );
    assert!(
        sim.a
            .endpoint
            .pair_keys(&sim.a.peer)
            .is_some_and(|k| k.current.is_some()),
        "{name}: M's pair key with H"
    );

    // Toward the member P.
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), A, Do::Suspended(true)),
        (When::At(6_000), A, Do::TrySendIp),
        (When::At(6_500), A, Do::Connect),
        (When::At(7_000), B, Do::SendIp),
        (When::At(8_000), B, Do::Connect),
    ];
    let mut sim = Sim::new("N79 with P", &Json::parse("[]"), 1, hands);
    sim.free = Some(everything_arrives);
    sim.run(10_000);
    let m0 = held_at(&sim, 4_999)[0].clone();
    let p0 = held_at(&sim, 4_999)[1].clone();
    assert_eq!((m0.len(), p0.len()), (1, 1), "{name}: one session with P");
    let erased: Vec<u64> = r
        .get("with P: M's session of 0 s erased at (s)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(
        erased_at(&sim, A, m0[0].0),
        erased,
        "{name}: when M erased it"
    );
    assert!(
        matches!(r.get("with P: M's pair key with P at 5 s on"), Json::Null),
        "{name}: the record"
    );
    let keys = sim.a.endpoint.pair_keys(&sim.a.peer);
    assert!(
        keys.is_none_or(|k| k.current.is_none() && k.previous.is_none()),
        "{name}: M holds no pair key with P from 5 s on: {keys:?}"
    );
    assert!(
        held_at(&sim, 10_000)[0].is_empty(),
        "{name}: and holds no session with P at the end"
    );
    // What P sent, and what M did with each as it arrived.
    //
    // **The cookie request (§4.7).** It names no member, so a machine cannot tell whose
    // it is, and answers it as it answers any, suspended or not: a cookie reply.
    //
    // **And what follows from the answer (§9.1).** P now holds a cookie that answered
    // its request while nothing answered its whole INIT: it marks the path small and
    // sends the INIT as two fragments at once, the instant the reply arrives. M takes
    // the first; the INIT the second completes is from a member that is no hub, and M
    // drops and counts it as it does the whole ones.
    let from_p = r
        .get("with P: what P sent M from 5 s (t sent, what, at M)")
        .list();
    let mut recorded: Vec<(u64, u8)> = Vec::new();
    let mut dropped_at: Vec<u64> = Vec::new();
    // The fragments at M: when, index × 16 + total, dropped, sent in answer.
    let mut fragments_recorded: Vec<(u64, u8, bool, usize)> = Vec::new();
    let mut requests = 0;
    for e in from_p {
        let e = e.list();
        let (t, what, fate) = (ms(&e[0]), e[1].text(), e[2].text());
        if what == "IP packet" {
            assert!(fate.starts_with("4.5/no-session"), "{name}: the record");
            recorded.push((t, TRANSPORT));
            dropped_at.push(t + 1);
        } else if let Some(rest) = what.strip_prefix("INIT fragment ") {
            let (index, total) = rest
                .split(',')
                .next()
                .and_then(|of| of.split_once('/'))
                .expect("index/total");
            let (index, total): (u8, u8) = (
                index.parse().expect("an index"),
                total.parse().expect("a total"),
            );
            let dropped = fate.starts_with("2/suspended");
            assert!(dropped || fate == "taken", "{name}: the record: {fate}");
            recorded.push((t, 0x05));
            fragments_recorded.push((t + 1, index * 16 + total, dropped, 0));
            if dropped {
                dropped_at.push(t + 1);
            }
        } else if what.starts_with("INIT") {
            assert!(fate.starts_with("2/suspended"), "{name}: the record");
            recorded.push((t, 0x01));
            dropped_at.push(t + 1);
        } else if what.starts_with("cookie request") {
            assert_eq!(fate, "taken", "{name}: the record");
            recorded.push((t, 0x07));
            requests += 1;
        } else {
            panic!("{name}: the record has P send {what}");
        }
    }
    assert_eq!(requests, 1, "{name}: P's one cookie request");
    let p_sent: Vec<(u64, u8)> = sim
        .all
        .iter()
        .filter(|s| s.0 >= 5_000 && s.1 == B)
        .map(|s| (s.0, s.2))
        .collect();
    assert_eq!(
        p_sent, recorded,
        "{name}: what P sent from 5 s (when in ms, the first byte)"
    );
    let fragments: Vec<(u64, u8, bool, usize)> = sim
        .delivered
        .iter()
        .filter(|d| d.1 == A && d.2[0] == 0x05)
        .map(|d| (d.0, d.2[3], d.3, d.4))
        .collect();
    assert_eq!(
        fragments, fragments_recorded,
        "{name}: M takes fragment 0 of 2 and drops the INIT that fragment 1 of 2 \
         completes (when in ms, index × 16 + total, dropped, sent in answer)"
    );
    assert_eq!(fragments.len(), 2, "{name}: two fragments");
    let dropped: Vec<u64> = sim
        .counted
        .iter()
        .filter(|x| x.1 == A && x.2 == "dropped")
        .map(|x| x.0)
        .collect();
    assert_eq!(
        dropped, dropped_at,
        "{name}: M dropped and counted P's packet and its INITs as each arrived"
    );
    assert!(
        !sim.ip_in.iter().any(|(t, at)| *at == A && *t >= 5_000),
        "{name}: and P's IP packet is not delivered"
    );
    let m_recorded: Vec<(u64, u8)> = r
        .get("with P: what M sent from 5 s (t, what)")
        .list()
        .iter()
        .map(|e| {
            let e = e.list();
            match e[1].text() {
                "cookie reply" => (ms(&e[0]), 0x03),
                other => panic!("{name}: the record has M send {other}"),
            }
        })
        .collect();
    assert_eq!(m_recorded.len(), 1, "{name}: the record: one cookie reply");
    let m_sent: Vec<(u64, u8)> = sim
        .all
        .iter()
        .filter(|s| s.0 >= 5_000 && s.1 == A)
        .map(|s| (s.0, s.2))
        .collect();
    assert_eq!(
        m_sent, m_recorded,
        "{name}: M sends P nothing but the cookie reply §4.7 owes any cookie request \
         (when in ms, the first byte)"
    );
    let at_p = r
        .get("P at 10 s: its session of 0 s live; its pair key held")
        .list();
    assert!(
        at_p.len() == 2 && at_p.iter().all(|x| matches!(x, Json::Bool(true))),
        "{name}: the record"
    );
    assert!(
        held_at(&sim, 10_000)[1].contains(&p0[0]),
        "{name}: P still holds its session of 0 s"
    );
    assert!(
        sim.b
            .endpoint
            .pair_keys(&sim.b.peer)
            .is_some_and(|k| k.current.is_some()),
        "{name}: and its pair key"
    );
}

/// §6 on the reference's record (K5P draft 75): no IP packet is sent on a session with
/// a hub, by the member or by the hub; each refuses it where it is given.
///
/// **What of the record is compared:** every value.
#[test]
fn the_references_record_of_no_ip_sent_on_a_session_with_a_hub() {
    let v = door_and_members("§6");
    let r = v.get("record");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(6_000), A, Do::TrySendIp),
        (When::At(6_000), B, Do::TrySendIp),
    ];
    let mut sim = Sim::new("§6", &Json::parse("[]"), 1, hands);
    sim.a = machine_of(true, &sim.shared, true);
    sim.b = machine_of(false, &sim.shared, true);
    sim.free = Some(everything_arrives);
    sim.run(7_000);
    assert!(
        r.get("sent at 6 s (from, what)").list().is_empty(),
        "§6: the record"
    );
    let sent: Vec<_> = sim.all.iter().filter(|s| s.0 >= 6_000).collect();
    assert!(sent.is_empty(), "§6: sent from 6 s: {sent:x?}");
    let refused = r
        .get("refused at the sender (counted) at M, at the hub")
        .list();
    for (i, by_a) in [A, B].into_iter().enumerate() {
        assert_eq!(
            sim.refused_out
                .iter()
                .filter(|x| x.0 == 6_000 && x.1 == by_a && x.2.is_none())
                .count() as u64,
            refused[i].number(),
            "§6: refused at {}: {:?}",
            if by_a { "M" } else { "the hub" },
            sim.refused_out
        );
    }
    assert_eq!(sim.refused_out.len(), 2, "§6: and nothing else");
}

/// The record of one row of `n80-n81-control-session`.
fn control_session(id: &str) -> Json {
    promotion_record("n80-n81-control-session", id)
}

/// N80 on the reference's record: with B's lease out, B's control-only session of 20 s
/// was made after its normal session of 0 s, so a `HEAD` it is given at 40 s goes on the
/// session of 20 s; A erased the session of 0 s at 30 s, and would not have had it.
///
/// **What of the record is compared:** every value but "treated as restricted", a
/// flag inside B. No latency, as in the record.
#[test]
fn n80_the_references_record_of_a_control_frame_on_the_session_made_last() {
    let v = control_session("N80");
    let r = v.get("result");
    let name = "N80";
    let hands = vec![
        (When::At(0), B, Do::Connect),
        (When::At(10_000), B, Do::Lease(true)),
        (When::At(20_000), B, Do::Connect),
        (When::At(40_000), B, Do::SendControl(0x10)),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n80-n81-control-session"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n80-n81-control-session"), 0),
    );
    sim.free = Some(everything_arrives);
    sim.run(40_000);
    let first = held_at(&sim, 19_999);
    assert_eq!(
        (first[0].len(), first[1].len()),
        (1, 1),
        "{name}: the session of 0 s"
    );
    let (a0, b0) = (first[0][0].0, first[1][0].0);
    // At B at 40 s.
    let at_b = r.get("at 40 s, at B");
    let of_0 = at_b
        .get("the session of 0 s: kind, current, treated as restricted, erased")
        .list();
    assert!(
        matches!(of_0[1], Json::Bool(true)) && matches!(of_0[3], Json::Bool(false)),
        "{name}: the record"
    );
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::Current),
        Some((b0, kind(&of_0[0]))),
        "{name}: B's session of 0 s at 40 s, its current one"
    );
    let of_20 = at_b.get("the session of 20 s: kind, Established at").list();
    let picked = index(at_b.get("the session §5 picks"));
    assert_eq!(
        sim.b.endpoint.session(&sim.b.peer, Slot::ControlOnly),
        Some((picked, kind(&of_20[0]))),
        "{name}: B's session of 20 s"
    );
    assert_eq!(
        first_held(&sim, B, picked),
        Some(ms(&of_20[1])),
        "{name}: when it became Established at B"
    );
    // At A at 40 s.
    let at_a = r.get("at 40 s, at A");
    assert!(
        matches!(at_a.get("the session of 0 s erased"), Json::Bool(true)),
        "{name}: the record"
    );
    let erased: Vec<u64> = r
        .get("A erased the session of 0 s at (s)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(
        erased_at(&sim, A, a0),
        erased,
        "{name}: when A erased the session of 0 s"
    );
    let current = at_a.get("A's current session: kind, Established at").list();
    let (a20, a_kind) = sim
        .a
        .endpoint
        .session(&sim.a.peer, Slot::Current)
        .expect("A's current session");
    assert_eq!(a_kind, kind(&current[0]), "{name}: A's current session");
    assert_eq!(
        first_held(&sim, A, a20),
        Some(ms(&current[1])),
        "{name}: when it became Established at A"
    );
    assert_eq!(
        held_at(&sim, 40_000)[0],
        vec![(a20, a_kind)],
        "{name}: A's sessions at 40 s"
    );
    // What B sent.
    assert!(
        r.get("what B sent on the session of 0 s after 20 s (t, frame)")
            .list()
            .is_empty(),
        "{name}: the record"
    );
    let on_the_older: Vec<_> = sim
        .wire
        .iter()
        .filter(|w| w.0 > 20_000 && w.1 == B && w.2 == TRANSPORT && w.3 == a0)
        .collect();
    assert!(
        on_the_older.is_empty(),
        "{name}: B sent on the session of 0 s after 20 s: {on_the_older:x?}"
    );
    let sent = r.get("what B sent at 40 s (frame, kind, index)").list();
    assert_eq!(sent.len(), 1, "{name}: the record");
    let one = sent[0].list();
    assert_eq!(frame_named(one[0].text()), 0x10, "{name}: the record");
    assert_eq!(kind(&one[1]), kind(&of_20[0]), "{name}: the record");
    assert_eq!(index(&one[2]), picked, "{name}: the record");
    assert_eq!(
        sim.wire
            .iter()
            .filter(|w| w.0 == 40_000 && w.1 == B)
            .map(|w| (w.2, w.3))
            .collect::<Vec<_>>(),
        [(TRANSPORT, a20)],
        "{name}: B's one packet at 40 s, on the session of 20 s"
    );
    let taken: Vec<u32> = r
        .get("a HEAD taken at A at 40 s, on")
        .list()
        .iter()
        .map(index)
        .collect();
    assert_eq!(
        taken,
        [a20],
        "{name}: the record's two lines name one session"
    );
    assert_eq!(
        sim.control_on
            .iter()
            .filter(|c| c.0 == 40_000)
            .copied()
            .collect::<Vec<_>>(),
        [(40_000, A, 0x10, a20)],
        "{name}: the HEAD taken at A"
    );
}

/// One run of N81 on the reference's record: a holder of B's X25519 key alone makes a
/// restricted session at A at 5 s, the session A made last; the `HEAD`s A is given at
/// 6, 12, 18 and 24 s go on its session of 0 s with B all the same, a normal one or (the
/// second run, A's lease out from before 0 s) a control-only one.
///
/// **What of the record is compared:** every value of the run.
fn n81(run: &str, lease_out_at_a: bool) {
    let v = control_session("N81");
    let r = v.get("result").get(run);
    let name = format!("N81, {run}");
    let hands = vec![
        (When::At(0), B, Do::Connect),
        (When::At(5_000), A, Do::Impostor),
        (When::At(6_000), A, Do::SendControl(0x10)),
        (When::At(12_000), A, Do::SendControl(0x10)),
        (When::At(18_000), A, Do::SendControl(0x10)),
        (When::At(24_000), A, Do::SendControl(0x10)),
    ];
    let mut sim = Sim::new(&name, &Json::parse("[]"), 0, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n80-n81-control-session"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n80-n81-control-session"), 0),
    );
    if lease_out_at_a {
        let mut b_at_a = the_peer(&sim.a, true);
        b_at_a.lease_out = true;
        sim.a.endpoint.set_member(b_at_a, KeyStore::default());
    }
    sim.free = Some(everything_arrives);
    sim.run(30_000);
    let of_0 = r.get("A's session of 0 s: kind, index").list();
    let a0 = (index(&of_0[1]), kind(&of_0[0]));
    assert_eq!(
        a0.1 == Kind::ControlOnly,
        lease_out_at_a,
        "{name}: the record"
    );
    let first = held_at(&sim, 4_999);
    assert_eq!(first[0], vec![a0], "{name}: A's session of 0 s");
    assert_eq!(first[1].len(), 1, "{name}: B's session of 0 s");
    let b0 = first[1][0].0;
    let restricted = r
        .get("the restricted session of 5 s at A: index, live at 30 s")
        .list();
    assert!(
        matches!(restricted[1], Json::Bool(true)),
        "{name}: the record"
    );
    let a5 = index(&restricted[0]);
    assert_eq!(
        first_held(&sim, A, a5),
        Some(5_000),
        "{name}: the restricted session of 5 s"
    );
    let at_the_end = held_at(&sim, 30_000);
    assert_eq!(
        at_the_end[0].len(),
        2,
        "{name}: A's sessions at 30 s: {:x?}",
        at_the_end[0]
    );
    assert!(
        at_the_end[0].contains(&a0) && at_the_end[0].contains(&(a5, Kind::Restricted)),
        "{name}: A's sessions at 30 s: {:x?}",
        at_the_end[0]
    );
    // What A sent at 6 s.
    let sent = r.get("what A sent at 6 s (frame, kind, index)").list();
    assert_eq!(sent.len(), 1, "{name}: the record");
    let one = sent[0].list();
    assert_eq!(frame_named(one[0].text()), 0x10, "{name}: the record");
    assert_eq!((index(&one[2]), kind(&one[1])), a0, "{name}: the record");
    assert_eq!(
        sim.wire
            .iter()
            .filter(|w| w.0 == 6_000 && w.1 == A)
            .map(|w| (w.2, w.3))
            .collect::<Vec<_>>(),
        [(TRANSPORT, b0)],
        "{name}: A's one packet at 6 s, on the session of 0 s"
    );
    // Every HEAD, and nothing on the restricted session.
    let heads: Vec<(u64, u32)> = r
        .get("HEADs A sent (t, index)")
        .list()
        .iter()
        .map(|e| (ms(&e.list()[0]), index(&e.list()[1])))
        .collect();
    assert_eq!(
        heads,
        [6_000u64, 12_000, 18_000, 24_000].map(|t| (t, a0.0)),
        "{name}: the record"
    );
    let taken: Vec<(u64, bool, u8, u32)> = heads.iter().map(|(t, _)| (*t, B, 0x10, b0)).collect();
    assert_eq!(
        sim.control_on, taken,
        "{name}: every control frame delivered in the run: A's four HEADs, at B, on \
         the session of 0 s"
    );
    assert!(
        r.get("control frames A sent on the restricted session (t, frame)")
            .list()
            .is_empty(),
        "{name}: the record"
    );
    let elsewhere: Vec<_> = sim
        .wire
        .iter()
        .filter(|w| w.0 > 5_000 && w.1 == A && w.2 == TRANSPORT && w.3 != b0)
        .collect();
    assert!(
        elsewhere.is_empty(),
        "{name}: A sent on another session than that of 0 s after 5 s: {elsewhere:x?}"
    );
    let at_b: Vec<u32> = r
        .get("a HEAD taken at B at 6 s, on")
        .list()
        .iter()
        .map(index)
        .collect();
    assert_eq!(at_b, [b0], "{name}: B's index for the session of 0 s");
}

#[test]
fn n81_the_references_record_of_a_restricted_session_made_last_beside_a_normal_one() {
    n81("a normal session of 0 s", false);
}

#[test]
fn n81_the_references_record_of_a_restricted_session_made_last_beside_a_control_only_one() {
    n81(
        "second run: A's lease out, a control-only session of 0 s",
        true,
    );
}

/// The invite of the join runs: the code of V3 (`v03-v14-join`), its `invite_id` and
/// its join key.
fn the_invite() -> ([u8; 8], Secret) {
    let file = vector("v03-v14-join");
    let code = normalize_code(file.get("suite 1").get("join code").text()).expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("a join key");
    (id, Zeroizing::new(*psk))
}

/// One machine of a join: the hub that holds the live invite (the pair's B, as a hub),
/// or a machine with the code and with this `peer_id`, static secret and ML-KEM seed.
/// Its `peer` is the invite's principal.
fn join_machine(
    hub: bool,
    shared: &Rc<RefCell<Numbering>>,
    mine: ([u8; 16], [u8; 32], [u8; 64]),
) -> Machine {
    let (id, psk) = the_invite();
    let (peer_id, secret, seed) = mine;
    let me = Identity {
        peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(secret),
        kem: P.kem_keygen(&seed),
        hub,
    };
    let mut entropy = Numbered {
        shared: Rc::clone(shared),
        refresher: false,
        answering: 0,
        restarted: false,
        given_init: VecDeque::new(),
        given_resp: VecDeque::new(),
        by_hand: None,
        drew: Vec::new(),
        again_after: Vec::new(),
    };
    let mut endpoint = Endpoint::new(&P, me, Config::default(), OpenGate, &mut entropy, 0);
    endpoint.set_roster(7, [0x1A; 8]);
    let peer = if hub {
        endpoint.add_invite(id, psk)
    } else {
        endpoint.join_through(P.dh_public(&[0x02; 32]), id, psk)
    };
    Machine {
        endpoint,
        entropy,
        peer,
    }
}

/// N82's run to `end`: hub B (H) holds a live invite and A (J) the code. J starts a
/// join handshake at 0 s, at 10 s and at 40 s, and sends a `J_HELLO` at 45 s; a notice
/// against H itself is in force at H from 5 s to 30 s. No packet takes any time.
fn n82_run(end: u64) -> Sim {
    let ids = vector("v01-restricted");
    let id = |name: &str| -> [u8; 16] { ids.get("identities").get(name).get("peer_id").array() };
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), B, Do::Suspended(true)),
        (When::At(10_000), A, Do::Connect),
        (When::At(30_000), B, Do::Suspended(false)),
        (When::At(40_000), A, Do::Connect),
        (When::At(45_000), A, Do::SendControl(0x20)),
    ];
    let mut sim = Sim::new("N82", &Json::parse("[]"), 0, hands);
    sim.a = join_machine(
        false,
        &sim.shared,
        (id("initiator"), [0x01; 32], [0x06; 64]),
    );
    sim.b = join_machine(true, &sim.shared, (id("responder"), [0x02; 32], [0x07; 64]));
    sim.free = Some(everything_arrives);
    sim.run(end);
    sim
}

/// A packet of a handshake as N82's record names it, or as it is on the wire: its first
/// byte, the number of its handshake (§10), and of a fragment its index, its `total` and
/// its transmission number (§4.8).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Named {
    first: u8,
    handshake: u32,
    fragment: Option<(u8, u8, u32)>,
}

/// The record's words for a packet J sent: "INIT (handshake 2)", "INIT resend
/// (handshake 2)", "cookie request (handshake 2)", "INIT fragment 1/4, transmission 1
/// (handshake 2)".
fn packet_named(what: &str) -> Named {
    let number = |text: &str| -> u32 {
        text.trim()
            .parse()
            .unwrap_or_else(|_| panic!("a number in the record's {what:?}"))
    };
    let (words, handshake) = what
        .strip_suffix(')')
        .and_then(|w| w.split_once(" (handshake "))
        .unwrap_or_else(|| panic!("the record names a handshake: {what:?}"));
    let handshake = number(handshake);
    if let Some(fragment) = words.strip_prefix("INIT fragment ") {
        let (place, transmission) = fragment
            .split_once(", transmission ")
            .unwrap_or_else(|| panic!("a transmission: {what:?}"));
        let (index, total) = place
            .split_once('/')
            .unwrap_or_else(|| panic!("an index and a total: {what:?}"));
        return Named {
            first: 0x05,
            handshake,
            fragment: Some((
                number(index) as u8,
                number(total) as u8,
                number(transmission),
            )),
        };
    }
    let first = match words {
        "INIT" | "INIT resend" => 0x01,
        "cookie request" => 0x07,
        other => panic!("a packet the record names: {other:?}"),
    };
    Named {
        first,
        handshake,
        fragment: None,
    }
}

/// The same of a packet's first 12 bytes: an INIT, a cookie request or a fragment of an
/// INIT. Each carries the initiator's index in bytes 4 to 7 (§4.1, §4.7, §4.8).
fn packet_on_the_wire(sim: &Sim, head: &[u8]) -> Named {
    let index: [u8; 4] = head[4..8].try_into().expect("4 bytes");
    let handshake = *sim
        .shared
        .borrow()
        .by_index
        .get(&index)
        .unwrap_or_else(|| panic!("the index {index:02x?} is of no handshake"));
    let fragment = (head[0] == 0x05).then(|| {
        assert_eq!(head[2], 0x01, "a fragment of an INIT");
        (
            head[3] / 16,
            head[3] % 16,
            u32::from_le_bytes(head[8..12].try_into().expect("4 bytes")),
        )
    });
    Named {
        first: head[0],
        handshake,
        fragment,
    }
}

/// What the record says H did with a packet of J's.
#[derive(Clone, Copy, Debug, PartialEq)]
enum AtH {
    /// It sent an answer.
    Answered,
    /// A fragment that completed nothing, or completed an INIT that was answered:
    /// nothing is dropped.
    Taken,
    /// Dropped and counted, and nothing sent: §4.1 step 6, a suspension of this hub is
    /// in force here.
    DroppedSuspended,
}

fn at_h(what: &str) -> AtH {
    match what {
        "answered" => AtH::Answered,
        "taken" => AtH::Taken,
        w if w.starts_with("4.1/6 (a suspension of this hub is in force here") => {
            AtH::DroppedSuspended
        }
        other => panic!("a fate the record names: {other:?}"),
    }
}

/// N82 on the reference's record (`n82-hub-suspended-invite`): a hub under a suspension
/// of its own erases its join session at once and sends nothing on it, answers no join
/// handshake while the suspension is in force at it (a cookie request it answers as
/// any machine does, §4.7, and it takes fragments, but the INIT they complete is
/// dropped at §4.1 step 6), keeps its invite live and bound, and answers the joiner
/// again once the suspension has ended.
///
/// **What of the record is compared:** every line. The three lines of the invite are
/// each read at the end of a run of their own that stops at that instant (a run here is
/// not stopped and gone on with), where "live" is what `end_invite` returns. Of a fate
/// "4.1/6" what is compared is that the hub dropped and counted the packet and sent
/// nothing; the step is the record's word. The last line's INIT of 50 s is built by a
/// third machine with the code and given to H directly, as in the record.
#[test]
fn n82_the_references_record_of_a_hub_under_a_suspension_of_its_own() {
    let record = promotion_record("n82-hub-suspended-invite", "N82");
    let r = record.get("result");
    let (invite, _) = the_invite();
    let s_i = P.dh_public(&[0x01; 32]);
    let truths = |line: &str| -> Vec<bool> {
        r.get(line)
            .list()
            .iter()
            .map(|b| matches!(b, Json::Bool(true)))
            .collect()
    };
    // The invite at 1 s, after 5 s and at the end of the suspension.
    for (line, end) in [
        ("the invite at 1 s: live, bound to J's S_i", 1_000),
        ("the invite after 5 s: live, bound to J's S_i", 5_000),
        (
            "the invite at the end of the suspension (30 s): live, bound to J's S_i",
            30_000,
        ),
    ] {
        let mut sim = n82_run(end);
        let bound = sim.b.endpoint.invite_bound_to(&invite) == Some(s_i);
        let live = sim.b.endpoint.end_invite(&invite);
        assert_eq!(vec![live, bound], truths(line), "{line}");
    }
    let mut sim = n82_run(49_999);
    // H's join sessions: these two and no other, each Established when the record says.
    let sessions = r
        .get("H's join sessions (index, Established at, erased)")
        .list();
    let mut named: Vec<u32> = sessions.iter().map(|s| index(&s.list()[0])).collect();
    named.sort_unstable();
    let mut ever: Vec<u32> = sim
        .held
        .iter()
        .flat_map(|(_, held)| held[1].iter().map(|(x, _)| *x))
        .collect();
    ever.sort_unstable();
    ever.dedup();
    assert_eq!(ever, named, "the sessions H ever held: {ever:08x?}");
    for s in sessions {
        let s = s.list();
        let x = index(&s[0]);
        assert_eq!(
            first_held(&sim, B, x),
            Some(ms(&s[1])),
            "{x:08x}: Established at H"
        );
        assert_eq!(
            !erased_at(&sim, B, x).is_empty(),
            matches!(s[2], Json::Bool(true)),
            "{x:08x}: erased at H by the end"
        );
    }
    let of_0s = index(&sessions[0].list()[0]);
    let recorded: Vec<u64> = r
        .get("H's join session of 0 s: erased at H at (s)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(
        erased_at(&sim, B, of_0s),
        recorded,
        "the session of 0 s: erased at H"
    );
    // What H sent while the suspension was in force: one cookie reply, and no packet on
    // the session it erased.
    let recorded: Vec<(u64, u8)> = r
        .get("what H sent from 5 s to 30 s")
        .list()
        .iter()
        .map(|e| {
            let e = e.list();
            let first = match e[1].text() {
                "cookie reply" => 0x03,
                other => panic!("a packet of H's the record names: {other:?}"),
            };
            (ms(&e[0]), first)
        })
        .collect();
    let h_sent: Vec<(u64, u8)> = sim
        .all
        .iter()
        .filter(|s| !s.1 && (5_000..=30_000).contains(&s.0))
        .map(|s| (s.0, s.2))
        .collect();
    assert_eq!(h_sent, recorded, "what H sent from 5 s to 30 s");
    // What J sent from 10 s to 30 s. No packet takes any time and none is lost, so what
    // H was given in those 20 s is what J sent in them, in order: the same instants and
    // first bytes as J's own sends.
    let j_sent: Vec<(u64, u8)> = sim
        .all
        .iter()
        .filter(|s| s.1 && (10_000..=30_000).contains(&s.0))
        .map(|s| (s.0, s.2))
        .collect();
    let given: Vec<&Given> = sim
        .delivered
        .iter()
        .filter(|d| !d.1 && (10_000..=30_000).contains(&d.0))
        .collect();
    assert_eq!(
        given.iter().map(|d| (d.0, d.2[0])).collect::<Vec<_>>(),
        j_sent,
        "H was given what J sent, in order"
    );
    let recorded: Vec<(u64, Named)> = r
        .get("what J sent from 10 s to 30 s")
        .list()
        .iter()
        .map(|e| {
            let e = e.list();
            (ms(&e[0]), packet_named(e[1].text()))
        })
        .collect();
    let mine: Vec<(u64, Named)> = given
        .iter()
        .map(|d| (d.0, packet_on_the_wire(&sim, &d.2)))
        .collect();
    assert_eq!(mine, recorded, "what J sent from 10 s to 30 s");
    // What H did with each whole INIT of J's, in the whole run.
    let fate = |d: &Given| -> AtH {
        match (d.3, d.4) {
            (true, 0) => AtH::DroppedSuspended,
            (false, _) if d.2[0] == 0x05 => AtH::Taken,
            (false, n) if n > 0 => AtH::Answered,
            other => panic!(
                "at {} ms H dropped: {}, and sent {} in answer to {:02x?}",
                d.0, other.0, other.1, d.2
            ),
        }
    };
    let recorded: Vec<(u64, AtH)> = r
        .get("J's INITs (t, at H)")
        .list()
        .iter()
        .map(|e| {
            let e = e.list();
            (ms(&e[0]), at_h(e[1].text()))
        })
        .collect();
    let mine: Vec<(u64, AtH)> = sim
        .delivered
        .iter()
        .filter(|d| !d.1 && d.2[0] == 0x01)
        .map(|d| (d.0, fate(d)))
        .collect();
    assert_eq!(mine, recorded, "J's INITs at H");
    // H's RESPs: a whole one to the INIT of 0 s; and to the INIT the fragments of 40 s
    // complete, one sent as fragments with the same `total` (§4.8 step 7). No packet
    // takes any time and none is lost, so what J was given is what H sent.
    assert_eq!(sent_at(&sim, B, 0x02), [0], "the whole RESPs H sent");
    let resp_fragments: Vec<(u64, u8)> = sim
        .delivered
        .iter()
        .filter(|d| d.1 && d.2[0] == 0x05 && d.2[2] == 0x02)
        .map(|d| (d.0, d.2[3]))
        .collect();
    assert_eq!(
        resp_fragments,
        [(40_000, 0x02), (40_000, 0x12)],
        "the RESP fragments H sent (t, index and total)"
    );
    // And with each fragment.
    let line = r
        .opt("J's INIT fragments (t, what, at H): the cookie reply of 11 s marked the path small (§9.1)")
        .expect("the record's line of J's fragments");
    let recorded: Vec<(u64, Named, AtH)> = line
        .list()
        .iter()
        .map(|e| {
            let e = e.list();
            (ms(&e[0]), packet_named(e[1].text()), at_h(e[2].text()))
        })
        .collect();
    let mine: Vec<(u64, Named, AtH)> = sim
        .delivered
        .iter()
        .filter(|d| !d.1 && d.2[0] == 0x05)
        .map(|d| (d.0, packet_on_the_wire(&sim, &d.2), fate(d)))
        .collect();
    assert_eq!(mine, recorded, "J's INIT fragments at H");
    // A cookie request is answered, as any is (§4.7): at 11 s under the suspension (the
    // cookie reply above), and at 40 s, when J holds no cookie (it forgot the one of
    // 11 s when it gave up the handshake whose INIT went as fragments, §4.6) and its
    // path is still marked small, so it asks before it sends its fragments.
    let requests: Vec<(u64, AtH)> = sim
        .delivered
        .iter()
        .filter(|d| !d.1 && d.2[0] == 0x07)
        .map(|d| (d.0, fate(d)))
        .collect();
    assert_eq!(
        requests,
        [(11_000, AtH::Answered), (40_000, AtH::Answered)],
        "J's cookie requests at H"
    );
    assert_eq!(
        sent_at(&sim, B, 0x03),
        [11_000, 40_000],
        "the cookie replies H sent"
    );
    // The J_HELLO of 45 s.
    assert_eq!(
        vec![sim.control_in.contains(&(45_000, B, 0x20))],
        vec![matches!(
            r.get("J_HELLO delivered at H at 45 s"),
            Json::Bool(true)
        )],
        "the J_HELLO at H: {:?}",
        sim.control_in
    );
    // H started no handshake: no INIT, whole or in fragments, and no cookie request.
    assert!(r.get("INITs H sent").list().is_empty(), "the record's line");
    // The only fragments it sent are the two of its RESP of 40 s.
    for first in [0x01, 0x07] {
        assert_eq!(sent_at(&sim, B, first), [0u64; 0], "H sent no {first:#04x}");
    }
    assert_eq!(
        sent_at(&sim, B, 0x05),
        [40_000, 40_000],
        "the fragments H sent"
    );
    assert!(
        !sim.delivered
            .iter()
            .any(|d| d.1 && d.2[0] == 0x05 && d.2[2] == 0x01),
        "H sent no INIT fragment"
    );
    // 50 s: another machine with a static key of its own and the same code.
    assert_eq!(
        r.get("the other machine's INIT at 50 s").text(),
        "dropped at 4.1/6 (invite unknown, not live, or bound to another S_i)",
        "the record's line"
    );
    let mut other = join_machine(false, &sim.shared, (C_ID, [0x0C; 32], [0x0D; 64]));
    let mut out = Output::default();
    other
        .endpoint
        .connect_by_hand(&P, &other.peer, 50_000, &mut other.entropy, &mut out)
        .expect("the other machine starts a join handshake");
    assert_eq!(out.send.len(), 1, "one packet");
    let init = &out.send[0].bytes;
    assert_eq!(init[0], 0x01, "a whole INIT");
    let its: [u8; 4] = init[4..8].try_into().expect("4 bytes");
    sim.b.entropy.answering = sim.shared.borrow().by_index[&its];
    let before = sim.b.endpoint.counters().dropped;
    let got = sim
        .b
        .endpoint
        .datagram_in(&P, init, outside_source(), 50_000, &mut sim.b.entropy);
    assert!(got.send.is_empty(), "no answer at 50 s");
    assert_eq!(sim.b.endpoint.counters().dropped, before + 1, "counted");
    assert_eq!(
        sim.b.endpoint.invite_bound_to(&invite),
        Some(s_i),
        "the invite kept its binding"
    );
}

/// The row's 0 s in the N76 runs: late enough for a key made 26 hours before it, and
/// off the grid of `bk` and `rk` (§10), whose next rotation is then past the run's end.
const N76_ZERO: u64 = 96_005_000;
const N76_END: u64 = N76_ZERO + 110_000;

/// One case of N76 on the reference's record (`n76-promotion-pair-key`): A is O and B
/// is R; A's lease for B is out; B handshakes by hand at 0 s; A's lease is back at
/// 100 s. The run ends at 110 s.
///
/// **What of the record is compared:** every value of the case. "Pair-key frames sent
/// by R" is how the record was made in (a) and (b) (R's machine answers nothing), and
/// a result in (c): no exchange begins in any case.
fn n76(case: &str, more: Vec<(When, bool, Do)>, mute: bool) -> (Sim, Json) {
    let v = promotion_record("n76-promotion-pair-key", "N76");
    let c = v.get(case).clone();
    let name = format!("N76 {case}");
    let mut hands = vec![
        (When::At(N76_ZERO), B, Do::Connect),
        (When::At(N76_ZERO + 100_000), A, Do::Lease(false)),
    ];
    hands.extend(more);
    let mut sim = Sim::new(&name, &Json::parse("[]"), 0, hands);
    let made = N76_ZERO - ms(c.get("O's key made (s before 0)"));
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n76-promotion-pair-key"), made),
    );
    // R's own copy is an hour old: R has no reason of its own to refresh it.
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n76-promotion-pair-key"), N76_ZERO - 3_600_000),
    );
    assert!(
        !sim.a
            .endpoint
            .pair_keys(&sim.a.peer)
            .expect("known")
            .refresher,
        "A is O"
    );
    let mut b_at_a = the_peer(&sim.a, true);
    b_at_a.lease_out = true;
    sim.a.endpoint.set_member(b_at_a, KeyStore::default());
    #[cfg(feature = "test-hooks")]
    if mute {
        assert!(sim.b.endpoint.mute_exchange(&sim.b.peer));
    }
    #[cfg(not(feature = "test-hooks"))]
    assert!(!mute, "a muted R needs the test hooks");
    sim.free = Some(everything_arrives);
    sim.run(N76_END);

    // The session of 0 s at O: its kind before 100 s, and after.
    let kinds = c
        .get("the session of 0 s at O: kind before 100 s, after")
        .list();
    let (at_a, _) = held_at(&sim, N76_ZERO)[0][0];
    assert!(
        held_at(&sim, N76_ZERO + 99_999)[0].contains(&(at_a, kind(&kinds[0]))),
        "{name}: before 100 s"
    );
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::Current),
        Some((at_a, kind(&kinds[1]))),
        "{name}: after"
    );
    assert_eq!(
        sim.a.endpoint.session(&sim.a.peer, Slot::ControlOnly),
        None,
        "{name}: the control-only slot is empty"
    );
    // Everything O sent after its handshake's packets of 0 s is its PK_REQ.
    let after_handshake: Vec<u64> = sim
        .all
        .iter()
        .filter(|s| s.1 == A && s.0 > N76_ZERO)
        .map(|s| s.0 - N76_ZERO)
        .collect();
    let recorded: Vec<u64> = c
        .get("PK_REQ sent by O (t, on the session of 0 s)")
        .list()
        .iter()
        .map(|e| ms(&e.list()[0]))
        .collect();
    assert_eq!(after_handshake, recorded, "{name}: what O sent, and when");
    // Every instant at which O had something due and was asked for it.
    let asked: Vec<u64> = sim
        .ticks
        .iter()
        .filter(|(t, a)| *a == A && *t >= N76_ZERO)
        .map(|(t, _)| t - N76_ZERO)
        .collect();
    let recorded: Vec<u64> = c
        .get("instants O was asked what is due")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(asked, recorded, "{name}: instants O was asked what is due");
    assert!(
        c.get("pair-key frames sent by R").list().is_empty(),
        "{name}: the record"
    );
    assert_eq!(
        sim.shared.borrow().exchanges,
        0,
        "{name}: no exchange begins"
    );
    (sim, c)
}

/// N76 (a): O's key is 26 hours old at the control-only session's 5 s mark, so its
/// `PK_REQ` goes then, once, on that session; nothing is due at 100 s or 105 s.
#[cfg(feature = "test-hooks")]
#[test]
fn n76_a_the_references_record_of_an_old_key_read_at_the_control_only_sessions_mark() {
    let (sim, c) = n76("(a) O's key 26 h old at 0 s", Vec::new(), true);
    let sent = c.get("PK_REQ sent by O (t, on the session of 0 s)").list();
    assert_eq!(
        sim.b.endpoint.muted_frames(&sim.b.peer),
        vec![0x04; sent.len()],
        "N76 (a): what R's muted machine took is O's PK_REQ"
    );
    assert_eq!(sent.len(), 1, "N76 (a): the record");
}

/// N76 (b): the key is 26 hours old only from 60 s: nothing at the 5 s mark, and the
/// promotion at 100 s makes no new mark.
#[cfg(feature = "test-hooks")]
#[test]
fn n76_b_the_references_record_of_a_key_that_turns_old_after_the_mark() {
    let (sim, _) = n76(
        "(b) 25 h 59 min old at 0 s (26 h from 60 s)",
        Vec::new(),
        true,
    );
    assert_eq!(
        sim.b.endpoint.muted_frames(&sim.b.peer),
        Vec::<u8>::new(),
        "N76 (b): R was sent no pair-key frame"
    );
}

/// N76 (c): a restricted session made at O beside the control-only one at 50 s is
/// erased at the moment of the promotion, and not before.
#[test]
fn n76_c_the_references_record_of_a_restricted_session_erased_at_the_promotion() {
    let case = "(c) a new key; a restricted session at O from 50 s";
    let (sim, c) = n76(
        case,
        vec![(When::At(N76_ZERO + 50_000), A, Do::Impostor)],
        false,
    );
    let restricted: Vec<u32> = held_at(&sim, N76_ZERO + 50_000)[0]
        .iter()
        .filter(|(_, k)| *k == Kind::Restricted)
        .map(|(i, _)| *i)
        .collect();
    assert_eq!(restricted.len(), 1, "N76 (c): one restricted session at O");
    let holds = |t: u64| held_at(&sim, t)[0].iter().any(|(i, _)| *i == restricted[0]);
    let first_gone = sim
        .held
        .iter()
        .find(|(t, held)| {
            *t > N76_ZERO + 50_000 && !held[0].iter().any(|(i, _)| *i == restricted[0])
        })
        .map(|(t, _)| t - N76_ZERO);
    assert_eq!(
        first_gone,
        Some(ms(c.get(
            "the restricted session of 50 s: erased at O, first at"
        ))),
        "N76 (c): erased at O, first at"
    );
    let by_99 = c.get("erased at O by 99 s");
    assert!(matches!(by_99, Json::Bool(_)), "N76 (c): the record");
    assert_eq!(
        matches!(by_99, Json::Bool(true)),
        !holds(N76_ZERO + 99_000),
        "N76 (c): erased at O by 99 s"
    );
}

// ---- N87 and N89 (K5P drafts 84 and 87): on a path where every datagram takes 100 ms,
// ---- on the reference's records (`spec/vectors/n87-age-from-keys.json` and
// ---- `spec/vectors/n89-counts-from-established.json`) ----
//
// What is compared with a record, in every test below: the instant of every datagram
// each machine sent (so that neither sends one the other does not), each session's
// index and kind and the instant it became Established at each end, and the instant
// each end erased each session. NOT compared: a datagram's bytes (the records hold
// none), and which frame a transport packet carries (this driver keeps a datagram's
// first byte; the two N89 (a) tests with the hooks say what R took).

/// Every datagram takes this long in the runs below. So a handshake started at `t` gives
/// its initiator its keys at `t` + 200 ms (the RESP), makes its responder's end at
/// `t` + 300 ms (the CONF), and is Established at its initiator at `t` + 400 ms (the
/// ACK): the two instants an initiator has for a session are 200 ms apart.
const SLOW: u64 = 100;

/// One run of a record whose file holds one vector: `spec/vectors/<file>.json`, the
/// vector `id`, its member `run`. The run's path delay, where it gives one, is
/// [`SLOW`].
fn recorded_run(file: &str, id: &str, run: &str) -> Json {
    let all = vector(file);
    let vectors = all.get("vectors").list();
    assert_eq!(vectors.len(), 1, "{file}: one vector");
    assert_eq!(vectors[0].get("id").text(), id, "{file}: its vector");
    let run = vectors[0].get(run).clone();
    if let Some(delay) = run.opt("path delay (s, each way)") {
        assert_eq!(ms(delay), SLOW, "{file}: the record's path delay");
    }
    run
}

/// The instants, in ms, of the rows of a record's list that `keep`: each row is a list
/// that begins with its instant in seconds.
fn rows_at(list: &Json, keep: impl Fn(&[Json]) -> bool) -> Vec<u64> {
    list.list()
        .iter()
        .map(Json::list)
        .filter(|row| keep(row))
        .map(|row| ms(&row[0]))
        .collect()
}

/// The instants of the rows of some of a record's lists whose second member is `from`,
/// in order of time: what the record has that machine send.
fn rows_from(lists: &[&Json], from: &str) -> Vec<u64> {
    let mut at: Vec<u64> = lists
        .iter()
        .flat_map(|list| rows_at(list, |row| row[1].text() == from))
        .collect();
    at.sort_unstable();
    at
}

/// Every instant at which a machine sent a datagram, of any kind, from `from` on, less
/// `zero`.
fn all_sent_at(sim: &Sim, by_a: bool, from: u64, zero: u64) -> Vec<u64> {
    sim.all
        .iter()
        .filter(|s| s.1 == by_a && s.0 >= from)
        .map(|s| s.0 - zero)
        .collect()
}

/// A record's line that begins "t=<seconds> ": its instant in ms.
fn line_at(line: &str) -> u64 {
    let t = line.split(' ').next().expect("a first word");
    ms(&Json::Number(t.trim_start_matches("t=").to_string()))
}

/// The session a record's erasure line names: the eight hex digits after "session ".
fn erased_session(line: &str) -> u32 {
    let at = line
        .find("session ")
        .unwrap_or_else(|| panic!("a session in {line:?}"))
        + 8;
    let bytes: [u8; 4] = unhex(&line[at..at + 8]).try_into().expect("4 bytes");
    u32::from_le_bytes(bytes)
}

/// Compares what a machine held with a record's list of its sessions: for each, that
/// it became Established there at the record's instant (the row's member `est`,
/// counted from `zero`) and is of the record's kind then; and that the machine erased
/// it at the instants of `erasures` that name it, and at no other. An erasure is
/// (instant in ms from the record's 0 s, the record's words); with `None` the erasures
/// are not compared (a record that does not list them all).
fn check_sessions(
    sim: &Sim,
    name: &str,
    by_a: bool,
    zero: u64,
    (sessions, est): (&Json, usize),
    erasures: Option<&[(u64, String)]>,
) {
    let rows = sessions.list();
    assert!(!rows.is_empty(), "{name}: the record lists sessions");
    for row in rows.iter().map(Json::list) {
        let (x, at) = (index(&row[0]), zero + ms(&row[est]));
        let named = row[0].text();
        assert_eq!(
            first_held(sim, by_a, x),
            Some(at),
            "{name}: the session {named} becomes Established at the record's instant"
        );
        let held = &held_at(sim, at)[usize::from(!by_a)];
        assert!(
            held.contains(&(x, kind(&row[1]))),
            "{name}: at {at} ms the session {named} is of the record's kind: {held:x?}"
        );
        let Some(erasures) = erasures else {
            continue;
        };
        let erased: Vec<u64> = erasures
            .iter()
            .filter(|(_, words)| erased_session(words) == x)
            .map(|(t, _)| zero + *t)
            .collect();
        assert_eq!(
            erased_at(sim, by_a, x),
            erased,
            "{name}: the instants at which the session {named} is erased"
        );
    }
    for (_, words) in erasures.unwrap_or(&[]) {
        let x = erased_session(words);
        assert!(
            rows.iter().any(|row| index(&row.list()[0]) == x),
            "{name}: the record's erasure is of a session it lists: {words}"
        );
    }
}

/// The instants of `all`, which are in order, that are at or before `end`.
fn by(all: &[u64], end: u64) -> &[u64] {
    &all[..all.iter().take_while(|t| **t <= end).count()]
}

/// A record's run in which no session is erased.
const NONE_ERASED: &[(u64, String)] = &[];

/// A record's erasures given as lines that begin "t=<seconds> ".
fn erasure_lines(list: &Json) -> Vec<(u64, String)> {
    list.list()
        .iter()
        .map(|line| (line_at(line.text()), line.text().to_string()))
        .collect()
}

/// A record's erasures given as rows (instant in seconds, words).
fn erasure_rows(list: &Json) -> Vec<(u64, String)> {
    list.list()
        .iter()
        .map(Json::list)
        .map(|row| (ms(&row[0]), row[1].text().to_string()))
        .collect()
}

/// N87's world: a member M (A) and its hub H (B) hold a pair key, young at both, and no
/// session; M starts a handshake by hand at 0 s.
fn n87_world(name: &str, fate: Fate, end: u64) -> Sim {
    let hands = vec![(When::At(0), A, Do::Connect)];
    let mut sim = Sim::new(name, &Json::parse("[]"), SLOW, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        true,
        false,
        key_made_of(start_key("n87-age-from-keys"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        true,
        false,
        key_made_of(start_key("n87-age-from-keys"), 0),
    );
    sim.free = Some(fate);
    sim.run(end);
    sim
}

/// What both N87 tests compare with their run of the record once the world has run:
/// every datagram's instant, H's RESPs, and each end's sessions and erasures.
fn check_n87(sim: &Sim, name: &str, run: &Json) {
    assert_eq!(
        all_sent_at(sim, A, 0, 0),
        rows_at(run.get("what M sent (t, what, lost)"), |_| true),
        "{name}: every datagram M sent"
    );
    assert_eq!(
        all_sent_at(sim, B, 0, 0),
        rows_at(run.get("what H sent (t, what, lost)"), |_| true),
        "{name}: every datagram H sent"
    );
    assert_eq!(
        sent_at(sim, B, RESP),
        rows_at(run.get("RESPs (t, from, what, lost)"), |row| row[1].text()
            == "H"),
        "{name}: H's RESPs"
    );
    assert_eq!(sent_at(sim, B, INIT), [0u64; 0], "{name}: H starts none");
    check_sessions(
        sim,
        name,
        A,
        0,
        (
            run.get(
                "M's sessions (index, kind, role, keys derived at, Established at, erased by the end)",
            ),
            4,
        ),
        Some(erasure_lines(run.get("M's erasures")).as_slice()),
    );
    check_sessions(
        sim,
        name,
        B,
        0,
        (
            run.get(
                "H's sessions (index, kind, role, keys derived at, Established at, erased by the end)",
            ),
            4,
        ),
        Some(erasure_lines(run.get("H's erasures")).as_slice()),
    );
}

/// M's INITs in a run of N87's record, every one of them M's.
fn n87_inits(run: &Json) -> Vec<u64> {
    let list = run.get("INITs (t, from, what, lost)");
    let inits = rows_at(list, |row| row[1].text() == "M");
    assert_eq!(inits.len(), list.list().len(), "every INIT is M's");
    inits
}

/// N87 (a) (draft 84), on the reference's record: a session's age counts from its keys.
/// M takes the RESP at 0.2 s and the session is that old from then, so its INIT for
/// `REKEY_AFTER` goes at 120.2 s and not at 120.4 s, 120 s after the session became
/// Established at M. The session that handshake makes has its keys at 120.4 s and is
/// renewed at 240.4 s. The record also has each end erase the session of 0 s 10 s after
/// the next became Established THERE (M at 130.6 s, H at 130.5 s: N89 (c)'s rule).
/// Mutation caught: "a session's age counts from Established".
#[test]
fn n87_a_on_a_slow_path_rekey_after_counts_from_the_keys_and_not_from_established() {
    let name = "N87 (a)";
    let run = recorded_run("n87-age-from-keys", "N87", "(a) nothing lost");
    let inits = n87_inits(&run);
    assert_eq!(inits.len(), 3, "{name}: the record's INITs: {inits:?}");
    assert_eq!(
        by(&inits, 120_399).len(),
        2,
        "{name}: the record's second INIT is before 120.4 s: {inits:?}"
    );
    // The first stage ends before the instant 120 s after the session of 0 s became
    // Established at M: the record's second INIT has gone by then.
    let sim = staged(
        name,
        |end| n87_world(name, everything_arrives, end),
        &[(120_399, by(&inits, 120_399)), (249_999, &inits[..])],
    );
    check_n87(&sim, name, &run);
}

/// Every datagram sent from 100 s on is lost, in both directions.
fn all_is_lost_from_100_s(_from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (now < 100_000).then_some(0)
}

/// N87 (b) (draft 84), on the reference's record: `REJECT_AFTER` reads the same age.
/// With everything lost from 100 s, M's INIT for `REKEY_AFTER` goes at 120.2 s, is
/// resent at 1 s and 3 s, is given up at 5 s and tried again under the back-off, to the
/// end; M erases the session at the instant 180.2 s and H its end at 180.3 s, each at
/// 180 s of its own count. The record's back-off draws are all 0, which is what this
/// driver's machines draw, so every INIT's instant is compared; and so is every other
/// datagram's (M's cookie request beside each handshake's first resend).
#[test]
fn n87_b_on_a_slow_path_each_end_erases_the_session_at_180_s_of_its_own_count() {
    let name = "N87 (b)";
    let run = recorded_run(
        "n87-age-from-keys",
        "N87",
        "(b) every datagram from 100 s lost",
    );
    for row in run
        .get("what M sent (t, what, lost)")
        .list()
        .iter()
        .map(Json::list)
    {
        assert_eq!(
            matches!(row[2], Json::Bool(true)),
            ms(&row[0]) >= 100_000,
            "{name}: the record loses what this world loses: {row:?}"
        );
    }
    for draw in run
        .get("the back-off's random bytes at M (each give-up's, in order)")
        .list()
    {
        assert_eq!(draw.number(), 0, "{name}: the record's back-off draws");
    }
    let sim = n87_world(name, all_is_lost_from_100_s, 181_000);
    let inits = n87_inits(&run);
    assert!(inits.len() >= 5, "{name}: the record's INITs: {inits:?}");
    assert_eq!(sent_at(&sim, A, INIT), inits, "{name}: M's INITs");
    check_n87(&sim, name, &run);
}

/// The row's 0 s in the N89 runs with an old key: as N76's.
const N89_ZERO: u64 = N76_ZERO;

/// N89 (a)'s world (draft 87), N71 (b)'s on the slow path: O (A) made the pair key
/// 26 hours before 0 s and R (B) holds it as young. `by_o` says which of them starts the
/// handshake by hand at 0 s. Not yet run.
fn n89_a_world(name: &str, by_o: bool) -> Sim {
    let hands = vec![(When::At(N89_ZERO), by_o, Do::Connect)];
    let mut sim = Sim::new(name, &Json::parse("[]"), SLOW, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(
            start_key("n89-counts-from-established"),
            N89_ZERO - 26 * 3_600_000,
        ),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(
            start_key("n89-counts-from-established"),
            N89_ZERO - 3_600_000,
        ),
    );
    assert!(
        !sim.a
            .endpoint
            .pair_keys(&sim.a.peer)
            .expect("known")
            .refresher,
        "{name}: A is O"
    );
    sim.free = Some(everything_arrives);
    sim
}

/// The record's run of N89 (a) in which this machine starts the handshake.
fn n89_a_run(by_o: bool) -> Json {
    let run = recorded_run(
        "n89-counts-from-established",
        "N89",
        if by_o {
            "(a) O starts the handshake"
        } else {
            "(a) R starts the handshake"
        },
    );
    assert_eq!(
        run.get("the handshake started by").text(),
        if by_o { "O" } else { "R" },
        "the record's run"
    );
    run
}

/// N89 (a) on the reference's record, the whole run to 10 s with nothing muted: O's
/// `PK_REQ` goes 5 s after the session became Established at O, and R answers it. Every
/// datagram each machine sends is at the instant the record has one from it: the
/// handshake's four, then the five of the exchange (`PK_REQ`, `PK1`, `PK2`, `PK3`,
/// `PK_ACK`), and no other. This driver does not see which frame a transport packet
/// carries; the two tests with the hooks below say that the first is O's `PK_REQ`.
fn n89_a_whole(name: &str, by_o: bool) {
    let run = n89_a_run(by_o);
    let mut sim = n89_a_world(name, by_o);
    sim.run(N89_ZERO + 10_000);
    let lists = [
        run.get("handshake packets (t, from, what, lost)"),
        run.get("pair-key frames (t, from, what, lost)"),
    ];
    for (who, by_a) in [("O", A), ("R", B)] {
        assert_eq!(
            all_sent_at(&sim, by_a, 0, N89_ZERO),
            rows_from(&lists, who),
            "{name}: every datagram {who} sent"
        );
        check_sessions(
            &sim,
            name,
            by_a,
            N89_ZERO,
            (
                run.get(&format!(
                    "sessions at {who} (index, kind, role, Established at, keys at)"
                )),
                3,
            ),
            Some(NONE_ERASED),
        );
    }
}

/// N89 (a) with O the initiator, the record's whole run: the `PK_REQ` at 5.4 s.
#[test]
fn n89_a_on_a_slow_path_the_references_run_with_o_the_initiator() {
    n89_a_whole("N89 (a), O the initiator, the whole run", A);
}

/// N89 (a) with R the initiator, the record's whole run: the `PK_REQ` at 5.3 s.
#[test]
fn n89_a_on_a_slow_path_the_references_run_with_r_the_initiator() {
    n89_a_whole("N89 (a), R the initiator, the whole run", B);
}

/// N89 (a) with R's pair-key machine muted, so that it sends no pair-key frame and what
/// it took can be read. Returns every instant after 0 s at which O sent a datagram that
/// is none of its handshake's, what R's muted machine took, and the record's instants
/// of O's `PK_REQ`.
#[cfg(feature = "test-hooks")]
fn n89_a(name: &str, by_o: bool) -> (Vec<u64>, Vec<u8>, Vec<u64>) {
    let run = n89_a_run(by_o);
    let mut sim = n89_a_world(name, by_o);
    assert!(sim.b.endpoint.mute_exchange(&sim.b.peer));
    // To 14 s: before anything that `DEAD_AFTER` could start for an unanswered frame.
    sim.run(N89_ZERO + 14_000);
    // O's handshake packets are an INIT and a CONF (by 0.2 s) where it is the initiator,
    // a RESP and an ACK (by 0.3 s) where it is the responder.
    let sent = all_sent_at(&sim, A, N89_ZERO + 301, N89_ZERO);
    let recorded = rows_at(run.get("PK_REQ (t, on O's session, lost)"), |_| true);
    assert_eq!(recorded.len(), 1, "{name}: the record's PK_REQ, once");
    (sent, sim.b.endpoint.muted_frames(&sim.b.peer), recorded)
}

/// N89 (a) with O the initiator: the 5 s of §8.4 start when the session became
/// Established at O, at 0.4 s, so the `PK_REQ` goes at 5.4 s and not at 5.2 s, 5 s after
/// O took the RESP. Once. The instant is the record's.
/// Mutation caught: "the 5 s mark counts from the keys".
#[cfg(feature = "test-hooks")]
#[test]
fn n89_a_on_a_slow_path_the_initiators_5_s_mark_counts_from_established() {
    let name = "N89 (a), O the initiator";
    let (sent, took, recorded) = n89_a(name, A);
    assert_eq!(sent, recorded, "{name}: what O sent after its handshake");
    assert_eq!(took, [0x04], "{name}: what R took is O's PK_REQ");
}

/// N89 (a) with R the initiator: O's end is made by the CONF at 0.3 s and is
/// Established there then; its `PK_REQ` goes at 5.3 s. Once. The instant is the
/// record's.
/// Mutation caught: "a responder's 5 s mark counts 100 ms after the CONF" (the instant
/// the session becomes Established at the initiator, on this path).
#[cfg(feature = "test-hooks")]
#[test]
fn n89_a_on_a_slow_path_the_responders_5_s_mark_counts_from_the_conf() {
    let name = "N89 (a), R the initiator";
    let (sent, took, recorded) = n89_a(name, B);
    assert_eq!(sent, recorded, "{name}: what O sent after its handshake");
    assert_eq!(took, [0x04], "{name}: what R took is O's PK_REQ");
}

/// What O sends after its `PK_ACK` is lost: the eight datagrams of the first contact
/// arrive (INIT, RESP, CONF, ACK, `PK1`, `PK2`, `PK3`, `PK_ACK`), and from the ninth of
/// the run on nothing of O's does: the INIT of the handshake §8.5 asks of it, and its
/// resends.
fn o_after_the_commit_is_lost(from_a: bool, _now: u64, nth: usize) -> Option<u64> {
    (!from_a || nth < 8).then_some(0)
}

/// N89 (b) (drafts 87 and 107), on the reference's record: a first contact on the slow
/// path, with O given nothing to send. O (A) and R (B) hold no pair key and no session;
/// O's handshake of 0 s is restricted; the exchange commits at both ends and R has its
/// `PK_ACK`; the INIT of the handshake §8.5 then asks of O, and its resends, are lost.
/// Each end's last frame was answered (R's `PK3` by the `PK_ACK`, O's `PK_ACK` by the
/// empty packet R sends 10 s after it), so no 15 s run at either end (§8.5, draft 103),
/// and each end erases the restricted session 45 s after it became Established THERE: O
/// at 45.4 s (not at 45.2 s, 45 s after it took the RESP) and R at 45.3 s. Every
/// datagram's instant is the record's. (Until draft 107 the row ran N60 (b)'s world,
/// which draft 103's rule ends at 15 s.)
/// Mutation caught: "RESTRICTED_AFTER counts from the keys".
#[test]
fn n89_b_on_a_slow_path_restricted_after_counts_from_established_at_each_end() {
    let name = "N89 (b)";
    let run = recorded_run(
        "n89-counts-from-established",
        "N89",
        "(b) a first contact; the exchange commits, O's §8.5 handshake and all after it lost",
    );
    let lists = [
        run.get("handshake packets (t, from, what, lost)"),
        run.get("pair-key frames (t, from, what, lost)"),
        run.get("empty packets (t, from, lost)"),
    ];
    // What the record loses is what this world loses: O's handshake 2, and nothing else.
    for row in lists[..2].iter().flat_map(|l| l.list()).map(Json::list) {
        assert_eq!(
            matches!(row[3], Json::Bool(true)),
            row[1].text() == "O" && row[2].text().contains("(handshake 2)"),
            "{name}: the record loses what this world loses: {row:?}"
        );
    }
    for row in lists[2].list().iter().map(Json::list) {
        assert!(
            matches!(row[2], Json::Bool(false)),
            "{name}: no empty packet is lost: {row:?}"
        );
    }
    let hands = vec![(When::At(0), A, Do::Connect)];
    let mut sim = Sim::new(name, &Json::parse("[]"), SLOW, hands);
    sim.free = Some(o_after_the_commit_is_lost);
    sim.run(50_000);
    assert_eq!(
        sim.shared.borrow().exchanges,
        1,
        "{name}: one exchange begins"
    );
    for (who, by_a) in [("O", A), ("R", B)] {
        assert_eq!(
            all_sent_at(&sim, by_a, 0, 0),
            rows_from(&lists, who),
            "{name}: every datagram {who} sent"
        );
        check_sessions(
            &sim,
            name,
            by_a,
            0,
            (
                run.get(&format!(
                    "sessions at {who} (index, kind, role, Established at, keys at)"
                )),
                3,
            ),
            Some(erasure_rows(run.get(&format!("erasures at {who} (t, what)"))).as_slice()),
        );
        // A handshake is started once and its INIT may be sent again (O's handshake 2,
        // at 1.6 s and 3.6 s): the same bytes. Each start is the first instant of an
        // INIT of its own.
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut started: Vec<u64> = Vec::new();
        for (at, by, bytes) in &sim.inits {
            if *by == by_a && !seen.contains(&bytes.as_slice()) {
                seen.push(bytes);
                started.push(*at);
            }
        }
        assert_eq!(
            started,
            rows_at(
                run.get(&format!("handshakes {who} started (t, number, why)")),
                |_| true
            ),
            "{name}: the handshakes {who} started"
        );
    }
}

/// N89 (c) (draft 87), on the reference's record: A and B hold a pair key, young at
/// both, and the normal session S1 that A's handshake made at 0 s; A starts a handshake
/// by hand at 20 s, which makes the normal session S2. Nothing is sent on S1 after 20 s
/// (nor before: nobody is given anything to send). S2 is current, and S1 previous, at B
/// from 20.3 s and at A from 20.4 s, not from 20.2 s; B erases S1 at 30.3 s and A at
/// 30.4 s (`KEEP_PREVIOUS`). Each of those instants is the record's.
/// Mutation caught: "KEEP_PREVIOUS runs from the new session's keys".
#[test]
fn n89_c_on_a_slow_path_a_session_is_current_and_the_old_one_previous_from_established() {
    let name = "N89 (c)";
    let run = recorded_run(
        "n89-counts-from-established",
        "N89",
        "(c) S1 at 0 s, S2 at 20 s",
    );
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(20_000), A, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), SLOW, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n89-counts-from-established"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n89-counts-from-established"), 0),
    );
    sim.free = Some(everything_arrives);
    sim.run(40_000);
    let packets = run.get("handshake packets (t, from, what, lost)");
    let later = run.get("what was sent from 0.5 s (t, from, what, on the sender's session)");
    for (who, by_a) in [("A", A), ("B", B)] {
        assert_eq!(
            all_sent_at(&sim, by_a, 0, 0),
            rows_from(&[packets], who),
            "{name}: every datagram {who} sent is one of the two handshakes'"
        );
        assert_eq!(
            all_sent_at(&sim, by_a, 500, 0),
            rows_from(&[later], who),
            "{name}: every datagram {who} sent from 0.5 s"
        );
        check_sessions(
            &sim,
            name,
            by_a,
            0,
            (
                run.get(&format!(
                    "sessions at {who} (index, kind, role, Established at, keys at)"
                )),
                3,
            ),
            Some(erasure_rows(run.get(&format!("erasures at {who} (t, what)"))).as_slice()),
        );
        // Each session, as it becomes Established: the current session and the previous
        // ones from that instant until the next, or for the 10 s of `KEEP_PREVIOUS`.
        let each = run.get(&format!(
            "at {who}, each session Established (t, index, kind, current after, previous after)"
        ));
        let each: Vec<&[Json]> = each.list().iter().map(Json::list).collect();
        assert_eq!(each.len(), 2, "{name}: S1 and S2 at {who}");
        for (k, row) in each.iter().enumerate() {
            let from = ms(&row[0]);
            let until = each.get(k + 1).map_or(from + 10_000, |next| ms(&next[0]));
            let current = index(&row[3]);
            let previous: Vec<u32> = row[4].list().iter().map(index).collect();
            let at = usize::from(!by_a);
            for (t, placed) in &sim.placed {
                if *t >= from && *t < until {
                    assert!(
                        placed[at].contains(&(Slot::Current, current))
                            && previous
                                .iter()
                                .all(|old| placed[at].contains(&(Slot::Previous, *old))),
                        "{name}: at {t} ms {who}'s current and previous sessions are the \
                         record's from {from} ms: {:x?}",
                        placed[at]
                    );
                }
            }
        }
    }
    // The record's own look between deliveries: the current session at A and at B.
    let Json::Object(looks) = run.get("the current session at A and at B (between deliveries)")
    else {
        panic!("{name}: the record's looks");
    };
    assert!(!looks.is_empty(), "{name}: the record's looks");
    for (t, both) in looks {
        let t = ms(&Json::Number(t.clone()));
        let both = both.list();
        assert_eq!(
            placed_at(&sim, A, t, Slot::Current),
            Some(index(&both[0])),
            "{name}: A's current session at {t} ms"
        );
        assert_eq!(
            placed_at(&sim, B, t, Slot::Current),
            Some(index(&both[1])),
            "{name}: B's current session at {t} ms"
        );
    }
}

// ---- N90 and N92 (K5P draft 88): which suite an initiator offers. This crate's own
// ---- reading of the rows until the reference's records ----

/// The wire's first byte of a CONF and of a cookie request (§4).
const CONF: u8 = 0x04;
const COOKIE_REQUEST: u8 = 0x07;

/// The suite byte of every INIT (and of every CONF) a machine sent, with its instant.
fn suites_sent(sim: &Sim, by_a: bool, first: u8) -> Vec<(u64, u8)> {
    let at = if first == CONF { 1 } else { 2 };
    sim.heads
        .iter()
        .filter(|h| h.1 == by_a && h.2[0] == first)
        .map(|h| (h.0, h.2[at]))
        .collect()
}

/// What A sends before 6 s is lost.
fn a_is_unheard_before_6_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (!(from_a && now < 6_000)).then_some(0)
}

/// N90's world to `end`: A and B hold a pair key, young at both, and no session. Each
/// lists what the row gives it, and holds the other's record with the other's list. A
/// is given something to send B at each instant of `wants` (once is enough for a
/// handshake given up to be tried again: the want stands, §9.1).
fn n90_world(name: &str, lists: (Suites, Suites), fate: Fate, wants: &[u64], end: u64) -> Sim {
    n90_world_with(name, lists, fate, wants, &[], end)
}

/// The same, with more for the machines to be given.
fn n90_world_with(
    name: &str,
    lists: (Suites, Suites),
    fate: Fate,
    wants: &[u64],
    more: &[(When, bool, Do)],
    end: u64,
) -> Sim {
    let mut hands: Vec<(When, bool, Do)> = wants
        .iter()
        .map(|at| (When::At(*at), A, Do::Want))
        .collect();
    hands.extend(more.iter().copied());
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n90-which-suite"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made_of(start_key("n90-which-suite"), 0),
    );
    for (m, a, own, theirs) in [
        (&mut sim.a, A, lists.0, lists.1),
        (&mut sim.b, B, lists.1, lists.0),
    ] {
        m.endpoint.set_suites(own);
        let peer = the_peer(m, a).suites(theirs);
        m.endpoint.set_member(peer, KeyStore::default());
    }
    sim.free = Some(fate);
    sim.run(end);
    sim
}

/// N90 (a) (draft 88, §4.1 "Which suite"): both list both suites, so A's INIT is in
/// suite 1. With what A sends lost until 6 s, the INIT of 0 s is resent at 1 s and
/// 3 s and given up at 5 s, and the INIT that follows the back-off's first wait is in
/// suite 1 too: a handshake that fails is tried again in the same suite, and no INIT of
/// A's is in suite 2. The session that one makes is in suite 1.
/// Mutations caught: "the suite is this machine's own first, whatever the peer lists",
/// "a handshake given up is tried again in the other suite both list".
#[test]
fn n90_a_both_list_both_suite_1_and_a_retry_in_the_same_suite() {
    let name = "N90 (a)";
    let sim = n90_world(
        name,
        (Suites::BOTH, Suites::BOTH),
        a_is_unheard_before_6_s,
        &[0],
        10_000,
    );
    assert_eq!(
        suites_sent(&sim, A, INIT),
        [(0, 1), (1_000, 1), (3_000, 1), (6_000, 1)],
        "{name}: A's INITs, each with its suite"
    );
    assert_eq!(
        suites_sent(&sim, B, RESP),
        [(6_001, 1)],
        "{name}: B answers the one that arrives, in its suite"
    );
    assert_eq!(
        suites_sent(&sim, A, CONF),
        [(6_002, 1)],
        "{name}: the session is in suite 1"
    );
    assert_eq!(
        sim.a.endpoint.suite_with(&sim.a.peer),
        Some(Some(Suite::AesGcm)),
        "{name}: A's status"
    );
}

/// §4.1, "No fallback" (draft 89): an attempt under way when a list changes keeps its
/// suite to its end, its resends included, and the next attempt follows the new lists.
/// N90 (a)'s world, in which B's record comes to list suite 2 alone at 2 s, at B and in
/// A's copy: A's INIT of 0 s is resent in suite 1 at 3 s as at 1 s, is given up at 5 s,
/// and the INIT that follows is in suite 2, which B answers.
/// Mutation caught: "a record that changes keeps its old list".
#[test]
fn an_attempt_under_way_keeps_its_suite_and_the_next_follows_the_new_lists() {
    let name = "a list changes under an attempt";
    let sim = n90_world_with(
        name,
        (Suites::BOTH, Suites::BOTH),
        a_is_unheard_before_6_s,
        &[0],
        &[
            (When::At(2_000), A, Do::Lists(Suites::BOTH, Suites::TWO)),
            (When::At(2_000), B, Do::Lists(Suites::TWO, Suites::BOTH)),
        ],
        10_000,
    );
    assert_eq!(
        suites_sent(&sim, A, INIT),
        [(0, 1), (1_000, 1), (3_000, 1), (6_000, 2)],
        "{name}: A's INITs, each with its suite"
    );
    assert_eq!(suites_sent(&sim, B, RESP), [(6_001, 2)], "{name}: B's RESP");
    assert_eq!(
        suites_sent(&sim, A, CONF),
        [(6_002, 2)],
        "{name}: the session"
    );
}

/// N90 (b), (c): where one of the two lists suite 2 alone, A's INIT is in suite 2 and
/// so is the session, whichever of them it is.
/// Mutation caught: "the suite is this machine's own first, whatever the peer lists".
#[test]
fn n90_b_c_one_lists_suite_2_alone_suite_2() {
    for (name, lists) in [
        ("N90 (b)", (Suites::BOTH, Suites::TWO)),
        ("N90 (c)", (Suites::TWO, Suites::BOTH)),
    ] {
        let sim = n90_world(name, lists, everything_arrives, &[0], 5_000);
        assert_eq!(suites_sent(&sim, A, INIT), [(0, 2)], "{name}: A's INIT");
        assert_eq!(suites_sent(&sim, B, RESP), [(1, 2)], "{name}: B's RESP");
        assert_eq!(suites_sent(&sim, A, CONF), [(2, 2)], "{name}: the session");
        assert_eq!(
            sim.a.endpoint.suite_with(&sim.a.peer),
            Some(Some(Suite::ChaChaPoly)),
            "{name}: A's status"
        );
    }
}

/// N90 (d): A lists suite 1 alone and B suite 2 alone (a record written against
/// control §3.3). They list no suite in common: A sends no INIT and no cookie request,
/// at 0 s or at any second after though it has something to send at each; its status
/// says so; no want stands; and B sends nothing.
/// Mutation caught: "with no suite in common the initiator offers suite 2".
#[test]
fn n90_d_no_suite_in_common_no_init_and_the_status_says_so() {
    let name = "N90 (d)";
    let each_second: Vec<u64> = (0..=10).map(|second| second * 1_000).collect();
    let sim = n90_world(
        name,
        (Suites::ONE, Suites::TWO),
        everything_arrives,
        &each_second,
        10_000,
    );
    assert_eq!(
        all_sent_at(&sim, A, 0, 0),
        [0u64; 0],
        "{name}: A sends nothing: no INIT, no cookie request"
    );
    assert_eq!(
        all_sent_at(&sim, B, 0, 0),
        [0u64; 0],
        "{name}: B sends nothing"
    );
    assert_eq!(
        sim.a.endpoint.suite_with(&sim.a.peer),
        Some(None),
        "{name}: A's status: the two list no suite in common"
    );
    assert_eq!(
        sim.a.endpoint.wants(&sim.a.peer),
        Some(false),
        "{name}: no handshake is owed"
    );
    assert!(sent_at(&sim, A, COOKIE_REQUEST).is_empty(), "{name}");
}

/// N92's world to `end` (draft 88, §4.9 "The joiner's suite"): V3's joiner (A) and hub
/// (B), each listing both suites. The joiner has its join to start at 0 s (the want
/// stands), and what it sends before 6 s is lost. At 10 s it is given the hub's record,
/// which lists both.
fn n92_world(name: &str, end: u64) -> Sim {
    let ids = vector("v01-restricted");
    let id = |who: &str| -> [u8; 16] { ids.get("identities").get(who).get("peer_id").array() };
    let hands = vec![
        (When::At(0), A, Do::Want),
        (When::At(10_000), A, Do::HubRecord(Suites::BOTH)),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = join_machine(
        false,
        &sim.shared,
        (id("initiator"), [0x01; 32], [0x06; 64]),
    );
    sim.b = join_machine(true, &sim.shared, (id("responder"), [0x02; 32], [0x07; 64]));
    sim.a.endpoint.set_suites(Suites::BOTH);
    sim.b.endpoint.set_suites(Suites::BOTH);
    sim.free = Some(a_is_unheard_before_6_s);
    sim.run(end);
    sim
}

/// N92 (draft 88): a joiner holds no record of its hub before its first handshake, so
/// every handshake it starts until it holds one is in suite 2, whatever it lists
/// itself: the INIT of 0 s, its resends, and the INIT after the give-up. The join
/// session that one makes is in suite 2. Once it holds the hub's record (10 s) its
/// handshakes follow §4.1's rule: the one it starts for `REKEY_AFTER` is in suite 1.
/// **That handshake starts when the join session is 120 s old, with nothing to send:**
/// a join session is a session with a hub (§5).
/// Mutations caught: "a joiner's first handshake follows its own list", "a joiner
/// never takes its hub's list", "a join session waits for something to send".
#[test]
fn n92_a_joiners_first_handshake_is_in_suite_2_and_its_next_in_suite_1() {
    let name = "N92";
    let sim = n92_world(name, 140_000);
    // The join session's keys are the joiner's from the RESP, at 6.002 s.
    let renewal = 6_002 + 120_000;
    assert_eq!(
        suites_sent(&sim, A, INIT),
        [(0, 2), (1_000, 2), (3_000, 2), (6_000, 2), (renewal, 1)],
        "{name}: the joiner's INITs, each with its suite"
    );
    assert_eq!(
        suites_sent(&sim, A, CONF),
        [(6_002, 2), (renewal + 2, 1)],
        "{name}: the join sessions' suites"
    );
    assert_eq!(
        suites_sent(&sim, B, RESP),
        [(6_001, 2), (renewal + 1, 1)],
        "{name}: the hub answers each in its suite"
    );
    let first = held_at(&sim, 7_000);
    assert!(
        first[0].len() == 1 && first[0][0].1 == Kind::Join,
        "{name}: the joiner's join session: {:x?}",
        first[0]
    );
}

// ---- N90, N92 and K4.9.7 on the reference's records (K5P drafts 88 to 90) ----

/// A list of suites as a record writes it.
fn listed(j: &Json) -> Suites {
    match j.text() {
        "1" => Suites::ONE,
        "2" => Suites::TWO,
        "1,2" => Suites::BOTH,
        other => panic!("a list the record gives: {other}"),
    }
}

/// The instant and the suite of each row of a record's list of INITs or of RESPs
/// ("t, from, what, suite, lost") that `from` sent.
fn suite_rows(list: &Json, from: &str) -> Vec<(u64, u8)> {
    list.list()
        .iter()
        .map(Json::list)
        .filter(|row| row[1].text() == from)
        .map(|row| (ms(&row[0]), u8::try_from(row[3].number()).expect("a suite")))
        .collect()
}

/// That what a record's list marks lost (each row's last member) is what `fate` loses:
/// the run is given the record's losses and no others.
fn loses_what_the_record_loses(name: &str, list: &Json, a: &str, fate: Fate) {
    for row in list.list().iter().map(Json::list) {
        let lost = matches!(row.last(), Some(Json::Bool(true)));
        assert_eq!(
            fate(row[1].text() == a, ms(&row[0]), 0).is_none(),
            lost,
            "{name}: whether the record's datagram of {} s is lost",
            row[0].text()
        );
    }
}

/// The one vector of a record's file, by its id.
fn the_vector(file: &str, id: &str) -> Json {
    let all = vector(file);
    let vectors = all.get("vectors").list();
    assert_eq!(vectors.len(), 1, "{file}: one vector");
    assert_eq!(vectors[0].get("id").text(), id, "{file}: its vector");
    vectors[0].clone()
}

/// N90 on the reference's record (`n90-which-suite`), each of its four cases run to its
/// 20 s with the lists the record gives the two machines and the losses it marks: A's
/// INITs and B's RESPs, each at the record's instant and in the record's suite; every
/// datagram of each machine at the record's instant, the cookie request that goes with
/// the first resend among them; each session with the record's index, kind and instant,
/// in the record's suite, and none erased; the suite the record has A offer, and where
/// the record's status says the two list no suite in common, this machine's says so.
#[test]
fn n90_on_the_references_record() {
    let cases = the_vector("n90-which-suite", "N90").get("cases").clone();
    let runs: [(&str, Fate); 4] = [
        (
            "(a) both list both suites; every datagram A sends before 6 s is lost",
            a_is_unheard_before_6_s,
        ),
        (
            "(b) A lists both, B lists suite 2 alone",
            everything_arrives,
        ),
        (
            "(c) A lists suite 2 alone, B lists both",
            everything_arrives,
        ),
        (
            "(d) A lists suite 1 alone, B suite 2 alone",
            everything_arrives,
        ),
    ];
    for (case, fate) in runs {
        let run = cases.get(case);
        let name = format!("N90 {} on the record", &case[..3]);
        assert_eq!(
            ms(run.get("path delay (s, each way)")),
            1,
            "{name}: the record's path delay"
        );
        let a = run.get("A's own list, and the list it holds for B").list();
        let b = run.get("B's own list, and the list it holds for A").list();
        let lists = (listed(&a[0]), listed(&b[0]));
        assert_eq!(
            (listed(&a[1]), listed(&b[1])),
            (lists.1, lists.0),
            "{name}: each holds the other's own list"
        );
        let sim = n90_world(&name, lists, fate, &[0], 20_000);
        let every = run.get("every datagram (t, from, what, lost)");
        let inits = run.get("INITs (t, from, what, suite, lost)");
        let resps = run.get("RESPs (t, from, what, suite, lost)");
        loses_what_the_record_loses(&name, every, "A", fate);
        assert_eq!(
            suites_sent(&sim, A, INIT),
            suite_rows(inits, "A"),
            "{name}: A's INITs, each with its suite"
        );
        assert_eq!(
            suites_sent(&sim, B, RESP),
            suite_rows(resps, "B"),
            "{name}: B's RESPs, each with its suite"
        );
        assert!(
            suite_rows(inits, "B").is_empty() && suites_sent(&sim, B, INIT).is_empty(),
            "{name}: B starts no handshake"
        );
        for (by_a, who) in [(A, "A"), (B, "B")] {
            assert_eq!(
                all_sent_at(&sim, by_a, 0, 0),
                rows_from(&[every], who),
                "{name}: every datagram {who} sends"
            );
        }
        let offers = match run.get("the suite A offers (§4.1)") {
            Json::Null => None,
            suite => Some(match suite.number() {
                1 => Suite::AesGcm,
                2 => Suite::ChaChaPoly,
                other => panic!("{name}: a suite the record names: {other}"),
            }),
        };
        assert_eq!(
            sim.a.endpoint.suite_with(&sim.a.peer),
            Some(offers),
            "{name}: the suite A offers"
        );
        let status = run.get("A's status: no suite in common (at 0 s, 10 s, 20 s)");
        for at in ["0 s", "10 s", "20 s"] {
            assert_eq!(
                matches!(status.get(at), Json::Text(_)),
                offers.is_none(),
                "{name}: the record's status at {at} says so exactly when no suite is offered"
            );
        }
        let confs: Vec<u64> = suites_sent(&sim, A, CONF)
            .iter()
            .map(|c| u64::from(c.1))
            .collect();
        for (by_a, sessions) in [
            (A, "A's sessions (index, kind, suite, Established at)"),
            (B, "B's sessions (index, kind, suite, Established at)"),
        ] {
            let sessions = run.get(sessions);
            let suites: Vec<u64> = sessions
                .list()
                .iter()
                .map(|row| row.list()[2].number())
                .collect();
            assert_eq!(suites, confs, "{name}: each session's suite is its CONF's");
            if sessions.list().is_empty() {
                assert!(
                    sim.held
                        .iter()
                        .all(|(_, held)| held[usize::from(!by_a)].is_empty()),
                    "{name}: no session at any instant"
                );
            } else {
                check_sessions(&sim, &name, by_a, 0, (sessions, 3), Some(NONE_ERASED));
            }
        }
    }
}

/// N92 on the reference's record (`n92-joiner-suites`), run to its 140 s, **its tail
/// included:** the joiner's INITs and the hub's RESPs, each at the record's instant and
/// in the record's suite, the INIT of 126.002 s among them (the join session renewed at
/// `REKEY_AFTER` with nothing to send, in suite 1 now that the joiner holds the hub's
/// record); the hub starts no handshake; both join sessions at each end with the
/// record's index, kind and instant; and the first erased at each end at the record's
/// instant, 10 s after the second became Established there (`KEEP_PREVIOUS`), the
/// second not erased. The suite the record has the joiner offer at 0, 9, 10 and 140 s
/// is the one this machine offers at each.
#[test]
fn n92_on_the_references_record_and_its_tail() {
    let name = "N92 on the record";
    let run = the_vector("n92-joiner-suites", "N92")
        .get("cases")
        .get("N92")
        .clone();
    assert_eq!(
        ms(run.get("path delay (s, each way)")),
        1,
        "{name}: the record's path delay"
    );
    let lists = run
        .get("the joiner's own list (its proposed record), and the hub's")
        .list();
    assert_eq!(
        (listed(&lists[0]), listed(&lists[1])),
        (Suites::BOTH, Suites::BOTH),
        "{name}: the lists this world gives"
    );
    let sim = n92_world(name, 140_000);
    let inits = run.get("INITs (t, from, what, suite, lost)");
    let resps = run.get("RESPs (t, from, what, suite, lost)");
    loses_what_the_record_loses(name, inits, "joiner", a_is_unheard_before_6_s);
    loses_what_the_record_loses(name, resps, "joiner", a_is_unheard_before_6_s);
    assert_eq!(
        suites_sent(&sim, A, INIT),
        suite_rows(inits, "joiner"),
        "{name}: the joiner's INITs, each with its suite"
    );
    assert_eq!(
        suites_sent(&sim, B, RESP),
        suite_rows(resps, "hub"),
        "{name}: the hub's RESPs, each with its suite"
    );
    assert!(
        suite_rows(inits, "hub").is_empty() && suites_sent(&sim, B, INIT).is_empty(),
        "{name}: the hub starts no handshake"
    );
    for (by_a, who, sessions, timers) in [
        (
            A,
            "the joiner",
            "the joiner's sessions (index, kind, suite, Established at, erased by the end)",
            "the joiner's timers that fired (t, what)",
        ),
        (
            B,
            "the hub",
            "the hub's sessions (index, kind, suite, Established at, erased by the end)",
            "the hub's timers that fired (t, what)",
        ),
    ] {
        let sessions = run.get(sessions);
        let erasures: Vec<(u64, String)> = erasure_rows(run.get(timers))
            .into_iter()
            .filter(|(_, words)| words.ends_with(" erased"))
            .collect();
        assert_eq!(
            sessions.list().len(),
            2,
            "{name}: {who}'s two join sessions"
        );
        check_sessions(&sim, name, by_a, 0, (sessions, 3), Some(&erasures));
        for row in sessions.list().iter().map(Json::list) {
            assert_eq!(
                !erased_at(&sim, by_a, index(&row[0])).is_empty(),
                matches!(row[4], Json::Bool(true)),
                "{name}: whether {who} has erased the session {} by the end",
                row[0].text()
            );
        }
        let suites: Vec<(u64, u8)> = sessions
            .list()
            .iter()
            .map(|row| (0, u8::try_from(row.list()[2].number()).expect("a suite")))
            .collect();
        let confs: Vec<(u64, u8)> = suites_sent(&sim, A, CONF)
            .iter()
            .map(|c| (0, c.1))
            .collect();
        assert_eq!(suites, confs, "{name}: each session's suite is its CONF's");
    }
    let offers = run.get("the suite the joiner offers (§4.1, §4.9), at");
    for (at, end) in [
        ("0 s", 0),
        ("9 s", 9_000),
        ("10 s", 10_000),
        ("140 s", 140_000),
    ] {
        let want = match offers.get(at).number() {
            1 => Suite::AesGcm,
            2 => Suite::ChaChaPoly,
            other => panic!("{name}: a suite the record names: {other}"),
        };
        let sim = n92_world(name, end);
        assert_eq!(
            sim.a.endpoint.suite_with(&sim.a.peer),
            Some(Some(want)),
            "{name}: the suite the joiner offers at {at}"
        );
    }
}

/// K4.9.7 on the reference's record (`k5p-audit82-group-c`, remade to draft 89): on a
/// path with no delay a joiner (A) makes a join session with its hub (B) at 0 s and
/// sends `J_HELLO` at 30, 60 and 90 s; B sends `J_NONCE` at 136 s and A `J_HELLO` at
/// 140 s. A starts its second join handshake at 120 s, when its join session's keys
/// are 120 s old, with nothing to send; the hub starts none, at 136 s or ever; the
/// `J_HELLO` of 140 s starts nothing. A's handshakes are at the record's instants, and
/// its two join sessions have the record's indexes and become Established at the
/// record's instants.
#[test]
fn k4_9_7_on_the_references_record_a_join_session_is_renewed_at_120_s() {
    let name = "K4.9.7 on the record";
    let record = promotion_record("k5p-audit82-group-c", "K4.9.7");
    let ids = vector("v01-restricted");
    let id = |who: &str| -> [u8; 16] { ids.get("identities").get(who).get("peer_id").array() };
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(30_000), A, Do::SendControl(0x20)),
        (When::At(60_000), A, Do::SendControl(0x20)),
        (When::At(90_000), A, Do::SendControl(0x20)),
        (When::At(136_000), B, Do::SendControl(0x21)),
        (When::At(140_000), A, Do::SendControl(0x20)),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    sim.a = join_machine(
        false,
        &sim.shared,
        (id("initiator"), [0x01; 32], [0x06; 64]),
    );
    sim.b = join_machine(true, &sim.shared, (id("responder"), [0x02; 32], [0x07; 64]));
    sim.free = Some(everything_arrives);
    sim.run(150_000);
    let at: Vec<u64> = record
        .get("a_handshakes_at")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(at, [0, 120_000], "{name}: the record's two handshakes");
    assert_eq!(sent_at(&sim, A, INIT), at, "{name}: A's handshakes");
    assert_eq!(record.get("b_handshakes").number(), 0, "{name}: the record");
    assert!(
        sent_at(&sim, B, INIT).is_empty(),
        "{name}: the hub starts no handshake"
    );
    let made: Vec<(u64, u32)> = record
        .get("a_events")
        .list()
        .iter()
        .map(Json::text)
        .filter(|line| line.contains("own join session") && line.contains("Established"))
        .map(|line| (line_at(line), erased_session(line)))
        .collect();
    assert_eq!(
        record.get("join_sessions_at_a").number(),
        2,
        "{name}: the record's join sessions at A"
    );
    assert_eq!(made.len(), 2, "{name}: and its two lines that make one");
    for (at, x) in &made {
        assert_eq!(
            first_held(&sim, A, *x),
            Some(*at),
            "{name}: A's join session {x:08x} becomes Established at the record's instant"
        );
        assert!(
            held_at(&sim, *at)[0].contains(&(*x, Kind::Join)),
            "{name}: and is a join session"
        );
    }
    let ever: std::collections::BTreeSet<u32> = sim
        .held
        .iter()
        .flat_map(|(_, held)| held[0].iter().map(|(x, _)| *x))
        .collect();
    assert_eq!(
        ever.len(),
        2,
        "{name}: A held those two sessions and no other"
    );
}

// ---- N65 and N66 on the reference's record (`n65-n66-join-sessions`, K5P draft 90) ----

/// V3's joiner (A) and hub (B) for the join rows: the joiner holds §10's join line and
/// the hub its invite.
fn join_pair(sim: &mut Sim) {
    let ids = vector("v01-restricted");
    let id = |who: &str| -> [u8; 16] { ids.get("identities").get(who).get("peer_id").array() };
    sim.a = join_machine(
        false,
        &sim.shared,
        (id("initiator"), [0x01; 32], [0x06; 64]),
    );
    sim.b = join_machine(true, &sim.shared, (id("responder"), [0x02; 32], [0x07; 64]));
}

/// The join sessions a record's lines have a machine make, in order: the instant and
/// the index of each line "… join session <index> …" that contains `made`.
#[cfg(feature = "test-hooks")]
fn join_sessions_made(lines: &Json, made: &str) -> Vec<(u64, u32)> {
    lines
        .list()
        .iter()
        .map(Json::text)
        .filter(|line| line.contains("join session") && line.contains(made))
        .map(|line| (line_at(line), erased_session(line)))
        .collect()
}

/// A record's "input: frames given by hand" as this harness's hands, and the body the
/// record states for each: its instant, its sender, its `ctype`, and whether it goes on
/// the session §5 picks ("the sender's newest join session") or is made to go on the
/// first one the sender made, which is the one it held before `second_at`.
#[cfg(feature = "test-hooks")]
fn frames_given_by_hand(record: &Json, second_at: u64) -> (Vec<(When, bool, Do)>, Vec<Body>) {
    let mut hands = Vec::new();
    let mut bodies = Vec::new();
    for frame in record.get("input: frames given by hand").list() {
        let at = ms(frame.get("at (s)"));
        let by_a = match frame.get("by").text() {
            "A" => A,
            "B" => B,
            other => panic!("a sender the record names: {other}"),
        };
        let named = frame.get("ctype").text();
        let ctype = u8::from_str_radix(&named[2..4], 16).expect("a ctype as 0x..");
        let on = frame.get("on").text();
        let what = if on.starts_with("the first join session") {
            Do::SendControlOnHeldBefore(second_at, ctype)
        } else if on.starts_with("the sender's newest join session") {
            Do::SendControl(ctype)
        } else {
            panic!("a session the record names: {on}")
        };
        let body = frame.get("body (hex)").bytes();
        assert_eq!(
            body,
            frame.get("body as text").text().as_bytes(),
            "the record's two forms of one body"
        );
        hands.push((When::At(at), by_a, what));
        bodies.push((at, by_a, body));
    }
    (hands, bodies)
}

/// N65 on the reference's record, **on the clock, datagram for datagram:** every
/// datagram either machine sends is the record's, at the record's instant, byte for
/// byte, to 160 s. **Each frame given by hand, and its body, is read from the record**
/// ("input: frames given by hand"): nothing of it is this test's own. The joiner sends `J_HELLO` at 30, 60 and 90 s and nothing at 120 s:
/// asked what is due at 120 s, it starts its second join handshake there (§5: a join
/// session is a session with a hub). The first session is previous at each end from
/// 120 s. The hub is made to send `J_NONCE` on the first at 125 and 129 s, and both are
/// delivered on it at the joiner; the hub erases its end at 130 s; the joiner's empty
/// packet of 135 s finds no session there and is dropped and counted; the joiner erases
/// its end at 139 s; the `J_NONCE` of 150 s comes on the second; the hub starts no
/// handshake.
#[cfg(feature = "test-hooks")]
#[test]
fn n65_on_the_references_record_a_replaced_join_session() {
    let name = "N65 on the record";
    let record = promotion_record("n65-n66-join-sessions", "N65");
    let seen = record.get("observed");
    // The first join session is the one each end held before the second was made.
    let second_at = ms(&seen
        .get("the first session became previous at (joiner, hub)")
        .list()[1]);
    let (given, bodies) = frames_given_by_hand(&record, second_at);
    assert_eq!(
        given,
        [
            (When::At(30_000), A, Do::SendControl(0x20)),
            (When::At(60_000), A, Do::SendControl(0x20)),
            (When::At(90_000), A, Do::SendControl(0x20)),
            (
                When::At(125_000),
                B,
                Do::SendControlOnHeldBefore(120_000, 0x21)
            ),
            (
                When::At(129_000),
                B,
                Do::SendControlOnHeldBefore(120_000, 0x21)
            ),
            (When::At(150_000), B, Do::SendControl(0x21)),
        ],
        "{name}: the frames the record gives by hand are the row's"
    );
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(given);
    let mut sim = Sim::new(name, record.get("trace"), 0, hands);
    sim.bodies = bodies;
    join_pair(&mut sim);
    // The record's last datagram is the joiner's empty packet of 160 s.
    sim.run(160_000);

    let at = |key: &str| -> Vec<u64> { seen.get(key).list().iter().map(ms).collect() };
    assert_eq!(
        sent_at(&sim, A, INIT),
        at("joiner's handshakes at"),
        "{name}: the joiner's handshakes"
    );
    assert_eq!(
        at("joiner's handshakes at"),
        [0, 120_000],
        "{name}: at 0 and 120 s"
    );
    assert!(
        seen.get("hub's handshakes").list().is_empty() && sent_at(&sim, B, INIT).is_empty(),
        "{name}: the hub starts no handshake"
    );
    let events = record.get("events");
    let at_a = join_sessions_made(events.get("A"), "Established");
    let at_b = join_sessions_made(events.get("B"), "created");
    assert_eq!(
        (at_a.len(), at_b.len()),
        (2, 2),
        "{name}: two sessions at each end"
    );
    let named: Vec<u32> = seen
        .get("joiner's sessions")
        .list()
        .iter()
        .map(index)
        .collect();
    assert_eq!(
        named,
        at_a.iter().map(|s| s.1).collect::<Vec<u32>>(),
        "{name}: the record's two sessions of the joiner"
    );
    for (by_a, made) in [(A, &at_a), (B, &at_b)] {
        for (t, x) in made {
            assert_eq!(
                first_held(&sim, by_a, *x),
                Some(*t),
                "{name}: the session {x:08x} is made at the record's instant"
            );
            assert!(
                held_at(&sim, *t)[usize::from(!by_a)].contains(&(*x, Kind::Join)),
                "{name}: and is a join session"
            );
        }
    }
    let ((j1, j2), h1) = ((at_a[0].1, at_a[1].1), at_b[0].1);
    // Previous at each end from 120 s, and not before.
    let previous = seen
        .get("the first session became previous at (joiner, hub)")
        .list();
    for (by_a, x, from) in [(A, j1, ms(&previous[0])), (B, h1, ms(&previous[1]))] {
        assert_eq!(from, 120_000, "{name}: the record's instant");
        assert_eq!(
            placed_at(&sim, by_a, from, Slot::Previous),
            Some(x),
            "{name}: the first session is previous from {from} ms"
        );
        assert_ne!(
            placed_at(&sim, by_a, from - 1, Slot::Previous),
            Some(x),
            "{name}: and not before"
        );
    }
    // The three `J_NONCE`, each on the session the record names.
    let on = |key: &str| -> u32 {
        let rows = seen.get(key).list();
        assert_eq!(rows.len(), 1, "{name}: {key}");
        let row = rows[0].list();
        assert!(matches!(row[1], Json::Null), "{name}: {key}: not dropped");
        index(&row[0])
    };
    let nonces: Vec<(u64, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.1 == A && c.2 == 0x21)
        .map(|c| (c.0, c.3))
        .collect();
    assert_eq!(
        nonces,
        [
            (
                125_000,
                on("J_NONCE at 125 s, on (receiver index, dropped)")
            ),
            (
                129_000,
                on("J_NONCE at 129 s, on (receiver index, dropped)")
            ),
            (150_000, on("J_NONCE at 150 s, on")),
        ],
        "{name}: each J_NONCE is delivered at the joiner on the record's session"
    );
    assert_eq!(
        (nonces[0].1, nonces[2].1),
        (j1, j2),
        "{name}: the first, then the second"
    );
    // Each end erases the first session at its own instant.
    assert_eq!(
        erased_at(&sim, B, h1),
        [ms(seen.get("the first session erased at the hub at"))],
        "{name}: the hub's end"
    );
    assert_eq!(
        erased_at(&sim, A, j1),
        [ms(seen.get("the first session erased at the joiner at"))],
        "{name}: the joiner's end"
    );
    // The joiner's empty packet on the first session, and what the hub does with it.
    let owed: Vec<u64> = sim
        .wire
        .iter()
        .filter(|w| w.1 == A && w.2 == TRANSPORT && w.3 == h1 && w.0 > 120_000)
        .map(|w| w.0)
        .collect();
    assert_eq!(
        owed,
        at("the joiner's keepalive on the first session at"),
        "{name}: the joiner's empty packet on the first session"
    );
    let no_session: Vec<(u64, u32)> = seen
        .get("the hub's count of packets for no session (t, index)")
        .list()
        .iter()
        .map(|row| (ms(&row.list()[0]), index(&row.list()[1])))
        .collect();
    assert_eq!(
        no_session,
        [(135_000, h1)],
        "{name}: the record's count at the hub"
    );
    let counted: Vec<(u64, &str)> = sim
        .counted
        .iter()
        .filter(|c| c.1 == B)
        .map(|c| (c.0, c.2))
        .collect();
    assert_eq!(
        counted,
        [(135_000, "dropped")],
        "{name}: the hub drops and counts that packet, and nothing else"
    );
    assert!(
        matches!(
            seen.get("REKEY_AFTER applies to the joiner's first session (at 130 s)"),
            Json::Bool(false)
        ),
        "{name}: the record: no renewal of the first session"
    );
}

/// N66 (a) on the reference's record: a join session at 0 s, the hub's `J_DONE` on it at
/// 100 s, and the joiner's `GET_ENTRIES` every 10 s from 101 s. The joiner starts no
/// handshake at 120 s or after; each `GET_ENTRIES` to 171 s is carried on the one
/// session; the joiner erases that session at 180 s; the one given at 181 s is not
/// sent.
#[test]
fn n66_a_on_the_references_record_no_join_handshake_after_a_j_done() {
    let name = "N66 (a) on the record";
    let record = promotion_record("n65-n66-join-sessions", "N66");
    let seen = record.get("observed").get("(a)");
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(100_000), B, Do::SendControl(0x23)),
    ];
    hands.extend((0..8).map(|n| (When::At(101_000 + n * 10_000), A, Do::SendControl(0x11))));
    hands.push((When::At(181_000), A, Do::TrySendControl(0x11)));
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    join_pair(&mut sim);
    sim.free = Some(everything_arrives);
    sim.run(185_000);
    let at = |key: &str| -> Vec<u64> { seen.get(key).list().iter().map(ms).collect() };
    assert_eq!(
        at("joiner's handshakes at"),
        [0],
        "{name}: the record's one handshake"
    );
    assert_eq!(
        sent_at(&sim, A, INIT),
        [0],
        "{name}: the joiner's handshakes"
    );
    assert!(sent_at(&sim, B, INIT).is_empty(), "{name}: the hub's");
    let carried: Vec<u64> = sim
        .control_in
        .iter()
        .filter(|c| c.1 == B && c.2 == 0x11)
        .map(|c| c.0)
        .collect();
    assert_eq!(
        carried,
        at("GET_ENTRIES carried at"),
        "{name}: each GET_ENTRIES the hub is handed"
    );
    assert_eq!(carried.len(), 8, "{name}: from 101 s to 171 s");
    let sessions: std::collections::BTreeSet<u32> = sim
        .held
        .iter()
        .flat_map(|(_, held)| held[0].iter().map(|(x, _)| *x))
        .collect();
    assert_eq!(
        sessions.len(),
        1,
        "{name}: the joiner holds one session, ever"
    );
    let x = *sessions.iter().next().expect("one");
    assert_eq!(
        erased_at(&sim, A, x),
        [ms(seen.get("the session erased at the joiner at"))],
        "{name}: the joiner erases it at the record's instant"
    );
    assert_eq!(
        seen.get("at 181 s").list().len(),
        1,
        "{name}: the record's line"
    );
    let refused: Vec<(u64, bool, Option<u8>)> =
        sim.refused_out.iter().map(|r| (r.0, r.1, r.2)).collect();
    assert_eq!(
        refused,
        [(181_000, A, Some(0x11))],
        "{name}: the GET_ENTRIES of 181 s is not sent, and no other is refused"
    );
}

/// N66 (b) on the reference's record: no `J_DONE` at 100 s, so the joiner renews its
/// join session at 120 s with nothing to send, and the hub's `J_DONE` of 125 s comes on
/// the second. The joiner's `GET_ENTRIES` of 126 s and of 245 s are carried on the
/// second session, at the record's index; one that the joiner is made to send on the
/// first at 127 s (sealed under it, past its own table) is dropped and counted at the
/// hub; and the joiner starts no handshake when the second session is 120 s old.
/// **Not made here:** the joiner's own refused `GET_ENTRIES` on the first session at
/// 126 s. `send_control` sends on the session §5 picks, so nothing in this crate asks
/// the joiner's table about a session it would not choose.
#[cfg(feature = "test-hooks")]
#[test]
fn n66_b_on_the_references_record_a_j_done_after_the_renewal() {
    let name = "N66 (b) on the record";
    let record = promotion_record("n65-n66-join-sessions", "N66");
    let seen = record.get("observed").get("(b)");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(125_000), B, Do::SendControl(0x23)),
        (When::At(126_000), A, Do::SendControl(0x11)),
        (
            When::At(127_000),
            A,
            Do::SendControlOnHeldBefore(120_000, 0x11),
        ),
        (When::At(245_000), A, Do::SendControl(0x11)),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    join_pair(&mut sim);
    sim.free = Some(everything_arrives);
    sim.run(250_000);
    let at: Vec<u64> = seen
        .get("joiner's handshakes at")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(at, [0, 120_000], "{name}: the record's two handshakes");
    assert_eq!(
        sent_at(&sim, A, INIT),
        at,
        "{name}: the joiner's handshakes: none when the second session is 120 s old"
    );
    assert!(sent_at(&sim, B, INIT).is_empty(), "{name}: the hub's");
    let done = seen.get("J_DONE on").list();
    assert_eq!(done.len(), 1, "{name}: the record's J_DONE");
    assert!(
        matches!(done[0].list()[1], Json::Null),
        "{name}: not dropped"
    );
    let j2 = index(&done[0].list()[0]);
    let dones: Vec<(u64, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.1 == A && c.2 == 0x23)
        .map(|c| (c.0, c.3))
        .collect();
    assert_eq!(
        dones,
        [(125_000, j2)],
        "{name}: J_DONE on the second session"
    );
    assert_eq!(
        first_held(&sim, A, j2),
        Some(120_000),
        "{name}: which the joiner made at 120 s"
    );
    let carried: Vec<(u64, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.1 == B && c.2 == 0x11)
        .map(|c| (c.0, c.3))
        .collect();
    let recorded: Vec<(u64, u32)> = seen
        .get("GET_ENTRIES carried (t, receiver index)")
        .list()
        .iter()
        .map(|row| (ms(&row.list()[0]), index(&row.list()[1])))
        .collect();
    assert_eq!(
        carried, recorded,
        "{name}: the GET_ENTRIES the hub is handed, each on the record's session"
    );
    assert_eq!(recorded.len(), 2, "{name}: at 126 s and at 245 s");
    assert_eq!(
        seen.get("the injected one at the hub").list().len(),
        1,
        "{name}: the record's injected frame"
    );
    let counted: Vec<(u64, &str)> = sim
        .counted
        .iter()
        .filter(|c| c.1 == B)
        .map(|c| (c.0, c.2))
        .collect();
    assert_eq!(
        counted,
        [(127_000, "refused")],
        "{name}: the hub drops and counts the frame on the first session, and nothing else"
    );
}

// ---- N83 (K5P draft 78): this crate's own reading until the reference's record ----

/// The row's 0 s in the N83 runs: as N76's.
const N83_ZERO: u64 = N76_ZERO;

/// N83's world, which is N71 (c)'s with R's side: A is O and B is R; they hold a pair
/// key that O made 25 h 59 min before 0 s and that R holds as young; O starts a
/// handshake by hand at 0 s, and the normal session S1 is Established. `more` is the
/// case's own actions; the run ends `end` ms after 0 s.
fn n83(name: &str, latency: u64, more: Vec<(When, bool, Do)>, fate: Fate, end: u64) -> Sim {
    let mut hands = vec![(When::At(N83_ZERO), A, Do::Connect)];
    hands.extend(more);
    let mut sim = Sim::new(name, &Json::parse("[]"), latency, hands);
    let made = N83_ZERO - (26 * 3_600_000 - 60_000);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(made));
    sim.b = machine_with(
        false,
        &sim.shared,
        false,
        false,
        key_made(N83_ZERO - 3_600_000),
    );
    assert!(
        !sim.a
            .endpoint
            .pair_keys(&sim.a.peer)
            .expect("known")
            .refresher,
        "{name}: A is O"
    );
    sim.free = Some(fate);
    sim.run(N83_ZERO + end);
    sim
}

/// The indexes of S1 and of S2, each as (A's, B's): S1 is the one session each machine
/// holds at 1 s, S2 the one each first holds from 130 s to 131 s.
fn n83_sessions(sim: &Sim, name: &str) -> ([u32; 2], [u32; 2]) {
    let first = held_at(sim, N83_ZERO + 1_000);
    assert_eq!(
        (first[0].len(), first[1].len()),
        (1, 1),
        "{name}: S1 alone at 1 s"
    );
    let from = N83_ZERO + 130_000;
    (
        [first[0][0].0, first[1][0].0],
        [
            made_in(sim, A, from, from + 1_000, name).0,
            made_in(sim, B, from, from + 1_000, name).0,
        ],
    )
}

/// The transport packets sent from `from` to `to` (ms after 0 s, both included): when
/// (ms after 0 s), whether A sent it, and the receiver's index of the session it is
/// sealed under.
fn n83_transports(sim: &Sim, from: u64, to: u64) -> Vec<(u64, bool, u32)> {
    sim.wire
        .iter()
        .filter(|w| w.2 == TRANSPORT && w.0 >= N83_ZERO + from && w.0 <= N83_ZERO + to)
        .map(|w| (w.0 - N83_ZERO, w.1, w.3))
        .collect()
}

/// Both ends hold the same current pair key at the end, and it is not the one they
/// began with; `exchanges` began in the run.
fn n83_one_new_key(sim: &Sim, name: &str, exchanges: u32) {
    let old = StoredKey::loaded(&P, Zeroizing::new([0x77; 32])).id;
    let at = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").current;
    assert_eq!(at(&sim.a), at(&sim.b), "{name}: one current key at both");
    assert!(
        at(&sim.a).is_some_and(|id| id != old),
        "{name}: and it is a new one"
    );
    assert_eq!(
        sim.shared.borrow().exchanges,
        exchanges,
        "{name}: exchanges begun"
    );
}

/// Each end erased S1 at this instant (ms after 0 s), and at no other.
fn n83_s1_erased_at(sim: &Sim, name: &str, s1: [u32; 2], at: u64) {
    assert_eq!(
        erased_at(sim, A, s1[0]),
        [N83_ZERO + at],
        "{name}: O erased S1"
    );
    assert_eq!(
        erased_at(sim, B, s1[1]),
        [N83_ZERO + at],
        "{name}: R erased S1"
    );
}

/// N83 (a), and N71 (c) with R's side: no latency; O starts a handshake by hand at
/// 130 s. O's `PK_REQ` goes at 135 s on S2; R's `PK1` goes on S2, and `PK2`, `PK3` and
/// `PK_ACK` follow there. No pair-key frame is sent on S1, nothing at all after 130 s,
/// and each end erases it at 140 s.
#[test]
fn n83_a_the_pk_req_and_the_whole_exchange_go_on_the_newer_session() {
    let name = "N83 (a)";
    let more = vec![(When::At(N83_ZERO + 130_000), A, Do::Connect)];
    let sim = n83(name, 0, more, everything_arrives, 141_000);
    let (s1, s2) = n83_sessions(&sim, name);
    // Before 130 s O sends no PK_REQ: at S1's 5 s mark its key is not yet 26 hours old,
    // and the minute at which it turns so is no deadline. Nothing but the handshake.
    assert_eq!(
        sim.all
            .iter()
            .filter(|x| x.0 > N83_ZERO && x.0 < N83_ZERO + 130_000)
            .count(),
        0,
        "{name}: nothing is sent between the two handshakes"
    );
    // From 130 s every transport packet is sealed under S2.
    let later = n83_transports(&sim, 130_000, 141_000);
    for (t, by_a, index) in &later {
        assert_eq!(
            *index,
            if *by_a { s2[1] } else { s2[0] },
            "{name}: a transport packet at {t} ms on a session that is not S2 \
             (S1 is {s1:08x?})"
        );
    }
    // At 135 s: PK_REQ (O), PK1 (R), PK2 (O), PK3 (R), PK_ACK (O); and nothing else
    // after the handshake of 130 s.
    let at_135: Vec<bool> = later
        .iter()
        .filter(|x| x.0 == 135_000)
        .map(|x| x.1)
        .collect();
    assert_eq!(at_135, [A, B, A, B, A], "{name}: the five frames of 135 s");
    assert_eq!(
        sim.all
            .iter()
            .filter(|x| x.0 > N83_ZERO + 130_000 && x.0 != N83_ZERO + 135_000)
            .count(),
        0,
        "{name}: nothing else is sent after the handshake of 130 s"
    );
    n83_s1_erased_at(&sim, name, s1, 140_000);
    n83_one_new_key(&sim, name, 1);
}

/// N83 (b): no latency; at 129.8 s R is asked for a refresh by hand and the `PK1` it
/// sends, on S1, is lost; O starts a handshake by hand at 130 s. When S2 becomes
/// Established at R, R abandons that exchange and sends, after its ACK, a `PK1` with a
/// new `xid` on S2; the first is not sent again (its `T` would have fired at 130.3 s).
/// The second exchange commits on S2 at 130 s, and O sends no `PK_REQ` at 135 s.
#[test]
fn n83_b_r_abandons_its_exchange_for_the_newer_session_and_starts_again_there() {
    fn fate(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        (from_a || now != N83_ZERO + 129_800).then_some(0)
    }
    let name = "N83 (b)";
    let more = vec![
        (When::At(N83_ZERO + 129_800), B, Do::Refresh),
        (When::At(N83_ZERO + 130_000), A, Do::Connect),
    ];
    let sim = n83(name, 0, more, fate, 141_000);
    let (s1, s2) = n83_sessions(&sim, name);
    assert_eq!(
        n83_transports(&sim, 1, 129_999),
        [(129_800, B, s1[0])],
        "{name}: R's PK1 of 129.8 s, on S1"
    );
    // 130 s. R: its ACK, the new PK1, then PK3. O: PK2, PK_ACK. All on S2.
    let at_130 = n83_transports(&sim, 130_000, 130_000);
    assert_eq!(
        at_130,
        [
            (130_000, B, s2[0]),
            (130_000, B, s2[0]),
            (130_000, A, s2[1]),
            (130_000, B, s2[0]),
            (130_000, A, s2[1]),
        ],
        "{name}: the transport packets of 130 s (when, by A, on)"
    );
    let from_r: Vec<usize> = sim
        .all
        .iter()
        .filter(|x| x.0 == N83_ZERO + 130_000 && x.1 == B && x.2 == TRANSPORT)
        .map(|x| x.3)
        .collect();
    assert!(
        from_r.len() == 3 && from_r[0] < 200 && from_r[1] > 1_000 && from_r[2] < 200,
        "{name}: R's ACK comes before its PK1, which carries a ciphertext; then PK3 \
         (lengths: {from_r:?})"
    );
    // The first PK1 is never sent again, O asks for nothing at 135 s, and nothing at
    // all is sent until the 10 s are over.
    assert_eq!(
        sim.all
            .iter()
            .filter(|x| x.0 > N83_ZERO + 130_000 && x.0 < N83_ZERO + 140_000)
            .count(),
        0,
        "{name}: nothing is sent after 130 s"
    );
    assert!(
        !n83_transports(&sim, 130_000, 141_000)
            .iter()
            .any(|x| x.2 == s1[0] || x.2 == s1[1]),
        "{name}: no transport packet on S1 from 130 s"
    );
    n83_s1_erased_at(&sim, name, s1, 140_000);
    n83_one_new_key(&sim, name, 2);
}

/// N83 (c): 10 ms a packet. R starts a handshake by hand at 130 s, so O, its responder,
/// holds S2 from the CONF at 130.03 s and R from the ACK at 130.04 s. At 130.03 s R is
/// asked for a refresh by hand: its `PK1` goes on S1, still its current session, and
/// reaches O at 130.04 s, where S1 is a previous session: O drops it, counted, and
/// sends no `PK2`. At 130.04 s the ACK makes S2 current at R: R abandons that exchange
/// and sends a `PK1` with a new `xid` on S2; O answers on S2 and commits at 130.07 s.
/// Each end erases S1 at 140.04 s.
#[test]
fn n83_c_a_pk1_on_a_session_already_previous_at_o_is_dropped_and_r_starts_again() {
    let name = "N83 (c)";
    let more = vec![
        (When::At(N83_ZERO + 130_000), B, Do::Connect),
        (When::At(N83_ZERO + 130_030), B, Do::Refresh),
    ];
    let sim = n83(name, 10, more, everything_arrives, 141_000);
    let (s1, s2) = n83_sessions(&sim, name);
    assert_eq!(
        (first_held(&sim, A, s2[0]), first_held(&sim, B, s2[1])),
        (Some(N83_ZERO + 130_030), Some(N83_ZERO + 130_040)),
        "{name}: O holds S2 from the CONF, R from the ACK"
    );
    assert_eq!(
        n83_transports(&sim, 130_000, 140_039),
        [
            // O's ACK; R's PK1, on S1.
            (130_030, A, s2[1]),
            (130_030, B, s1[0]),
            // The ACK arrives: R's PK1 with a new xid, on S2. O sends nothing: no PK2
            // for the PK1 that came on S1.
            (130_040, B, s2[0]),
            // PK2, PK3, PK_ACK.
            (130_050, A, s2[1]),
            (130_060, B, s2[0]),
            (130_070, A, s2[1]),
        ],
        "{name}: every transport packet from 130 s to the end of S1 (when, by A, on)"
    );
    assert_eq!(
        sim.a.endpoint.counters().pair_key_ignored,
        1,
        "{name}: O counted the PK1 it dropped"
    );
    assert!(
        !n83_transports(&sim, 130_031, 141_000)
            .iter()
            .any(|x| x.2 == s1[0] || x.2 == s1[1]),
        "{name}: no transport packet on S1 after R's PK1 of 130.03 s"
    );
    // O erases S1 10 s after it became previous there. At R it is a session the peer
    // initiated, replaced by R's own S2: its 10 s begin with O's `PK2` on S2, the first
    // non-empty packet from O on a newer session (draft 94).
    assert_eq!(
        erased_at(&sim, A, s1[0]),
        [N83_ZERO + 140_040],
        "{name}: O erased S1"
    );
    assert_eq!(
        erased_at(&sim, B, s1[1]),
        [N83_ZERO + 140_060],
        "{name}: R erased S1"
    );
    n83_one_new_key(&sim, name, 2);
}

/// §8.4 with §5's order (draft 78), in N80's world: B is R; with its lease out, its
/// control-only session of 20 s was made after its normal session of 0 s, which is
/// still its current one and which A erased at 30 s. Asked for a refresh at 40 s, R
/// runs the exchange in the session of 20 s, the one made last, and it commits there.
#[test]
fn n83_an_exchange_runs_in_the_control_only_session_made_after_the_normal_one() {
    let name = "draft 78, N80's world";
    let hands = vec![
        (When::At(0), B, Do::Connect),
        (When::At(10_000), B, Do::Lease(true)),
        (When::At(20_000), B, Do::Connect),
        (When::At(40_000), B, Do::Refresh),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, false, false, key_made(0));
    sim.free = Some(everything_arrives);
    sim.run(41_000);
    assert!(
        sim.b
            .endpoint
            .pair_keys(&sim.b.peer)
            .expect("known")
            .refresher,
        "{name}: B is R"
    );
    let (of_0, _) = sim
        .b
        .endpoint
        .session(&sim.b.peer, Slot::Current)
        .expect("B's normal session of 0 s");
    let (of_20_b, of_20_kind) = sim
        .b
        .endpoint
        .session(&sim.b.peer, Slot::ControlOnly)
        .expect("B's session of 20 s");
    assert_eq!(of_20_kind, Kind::ControlOnly, "{name}");
    assert_eq!(first_held(&sim, B, of_0), Some(0), "{name}");
    assert_eq!(first_held(&sim, B, of_20_b), Some(20_000), "{name}");
    let (of_20_a, _) = sim
        .a
        .endpoint
        .session(&sim.a.peer, Slot::Current)
        .expect("A's session of 20 s");
    assert_eq!(first_held(&sim, A, of_20_a), Some(20_000), "{name}");
    let at_40: Vec<(bool, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 40_000)
        .map(|w| {
            assert_eq!(w.2, TRANSPORT, "{name}: only transport packets at 40 s");
            (w.1, w.3)
        })
        .collect();
    assert_eq!(
        at_40,
        [(B, of_20_a), (A, of_20_b), (B, of_20_a), (A, of_20_b)],
        "{name}: PK1, PK2, PK3 and PK_ACK, each on the session of 20 s (by A, on)"
    );
    let old = StoredKey::loaded(&P, Zeroizing::new([0x77; 32])).id;
    let at = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").current;
    assert_eq!(at(&sim.a), at(&sim.b), "{name}: one current key at both");
    assert!(at(&sim.a).is_some_and(|id| id != old), "{name}: a new one");
}

/// The session a machine held in a slot at the end of an instant: its local index.
fn placed_at(sim: &Sim, by_a: bool, at: u64, slot: Slot) -> Option<u32> {
    let (_, placed) = sim
        .placed
        .iter()
        .rev()
        .find(|(t, _)| *t <= at)
        .expect("an instant at or before it");
    placed[usize::from(!by_a)]
        .iter()
        .find(|(s, _)| *s == slot)
        .map(|(_, index)| *index)
}

/// §8.4, draft 78's rule read to its end: the session the rule picks was made with a
/// previous static key, and an older session in which an exchange may run is still held
/// beside it. The exchange WAITS for the next session made with current keys. It does
/// not fall back to the older session: nothing is sent there.
///
/// N80's world with a rotation. B, which is R, has rotated its static keys at 0 s and
/// A holds the entry; A's handshake of 1 s is to B's new key, a normal session at both,
/// and the exchange the new KEM key calls for runs in it. B's lease for A is out from
/// 10 s. At 20 s B handshakes by hand, and starts with its OLD key, as control §3.4 has
/// it toward a peer whose last handshake showed an epoch below the entry's (the
/// machines here show epoch 7; the entry's is 8). At B that session is a control-only
/// one, made last, and made with a previous key: the rule's pick, in which no exchange
/// runs. At 21 s R is asked for a refresh: nothing is sent, on either session, until A
/// handshakes by hand at 23 s, to B's new key. The exchange runs in that session.
#[test]
fn n83_the_pick_was_made_with_a_previous_key_and_the_exchange_waits_for_the_next_session() {
    let name = "draft 78, the pick made with a previous key";
    let hands = vec![
        (When::At(0), B, Do::Rotate),
        (When::At(0), A, Do::TakeRotation),
        (When::At(1_000), A, Do::Connect),
        (When::At(10_000), B, Do::Lease(true)),
        (When::At(20_000), B, Do::Connect),
        (When::At(21_000), B, Do::Refresh),
        (When::At(23_000), A, Do::Connect),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 0, hands);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, false, false, key_made(0));
    sim.free = Some(everything_arrives);
    sim.run(24_000);
    assert!(
        sim.b
            .endpoint
            .pair_keys(&sim.b.peer)
            .expect("known")
            .refresher,
        "{name}: B is R"
    );
    // Just before 23 s. At B: the normal session of 1 s is still its current one, and
    // the control-only session of 20 s was made after it. At A the session of 20 s
    // replaced the one of 1 s.
    let held = |by_a: bool, slot: Slot| placed_at(&sim, by_a, 22_999, slot);
    let s1_b = held(B, Slot::Current).expect("B's session of 1 s");
    let s2_b = held(B, Slot::ControlOnly).expect("B's session of 20 s");
    let s1_a = held(A, Slot::Previous).expect("A's session of 1 s");
    let s2_a = held(A, Slot::Current).expect("A's session of 20 s");
    assert_eq!(first_held(&sim, B, s1_b), Some(1_000), "{name}");
    assert_eq!(first_held(&sim, A, s1_a), Some(1_000), "{name}");
    assert_eq!(first_held(&sim, B, s2_b), Some(20_000), "{name}");
    assert_eq!(first_held(&sim, A, s2_a), Some(20_000), "{name}");
    // The exchange of 1 s ran in the session of 1 s: an exchange may run in it.
    let at_1: Vec<(bool, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 1_000 && w.2 == TRANSPORT)
        .map(|w| (w.1, w.3))
        .collect();
    assert_eq!(
        at_1,
        [(B, s1_a), (B, s1_a), (A, s1_b), (B, s1_a), (A, s1_b)],
        "{name}: the ACK, then PK1, PK2, PK3 and PK_ACK on the session of 1 s (by A, on)"
    );
    // From the request at 21 s to the handshake of 23 s nothing is sent at all: no
    // `PK1` on the session of 20 s, and none on the older one.
    let waiting: Vec<_> = sim
        .wire
        .iter()
        .filter(|w| (21_000..23_000).contains(&w.0))
        .collect();
    assert!(
        waiting.is_empty(),
        "{name}: nothing is sent while the exchange waits: {waiting:02x?}"
    );
    // After 20 s nothing at all goes on the session of 1 s, and no pair-key frame was
    // dropped at O: none arrived on a previous session or on one made with a previous
    // key.
    let on_the_older: Vec<_> = sim
        .wire
        .iter()
        .filter(|w| w.0 > 20_000 && w.2 == TRANSPORT && (w.3 == s1_a || w.3 == s1_b))
        .collect();
    assert!(
        on_the_older.is_empty(),
        "{name}: nothing on the session of 1 s: {on_the_older:02x?}"
    );
    assert_eq!(
        sim.a.endpoint.counters().pair_key_ignored,
        0,
        "{name}: pair-key frames dropped at O"
    );
    assert_eq!(
        sim.b.endpoint.counters().pair_key_ignored,
        0,
        "{name}: pair-key frames dropped at R"
    );
    // 23 s: the next session, made with current keys. The exchange that waited runs
    // in it.
    let s3_a = placed_at(&sim, A, 23_000, Slot::Current).expect("A's session of 23 s");
    let s3_b = placed_at(&sim, B, 23_000, Slot::ControlOnly).expect("B's session of 23 s");
    assert_eq!(first_held(&sim, A, s3_a), Some(23_000), "{name}");
    assert_eq!(first_held(&sim, B, s3_b), Some(23_000), "{name}");
    let at_23: Vec<(bool, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 23_000 && w.2 == TRANSPORT)
        .map(|w| (w.1, w.3))
        .collect();
    assert_eq!(
        at_23,
        [(B, s3_a), (B, s3_a), (A, s3_b), (B, s3_a), (A, s3_b)],
        "{name}: the ACK, then PK1, PK2, PK3 and PK_ACK on the session of 23 s (by A, on)"
    );
    assert_eq!(
        sim.shared.borrow().exchanges,
        2,
        "{name}: exchanges begun: the one of 1 s and the one that waited"
    );
    let at = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").current;
    assert_eq!(at(&sim.a), at(&sim.b), "{name}: one current key at both");
}

// ---- Relay §4 peer step 4 on the reference's record (`relay-step4`) ----

/// Relay §9's fixed inputs: the hub's `peer_id` and C's.
const HUB_ID: [u8; 16] = [0x41; 16];
const C_ID: [u8; 16] = [0x4C; 16];

/// The name a relayed path has for K5P (relay §5): `FF`, 7 bytes for the pair (the hub,
/// the peer the path set names), 8 bytes for the id the packet came under; port 0.
fn relay_name(named: &[u8; 16], path_id: [u8; 8]) -> Source {
    let pair = P.hash(&[b"k5p relay pair".as_slice(), &HUB_ID, named]);
    let from = P.hash(&[b"k5p relay source".as_slice(), &HUB_ID, &path_id]);
    let mut addr = [0u8; 16];
    addr[0] = RELAY_NAME_FIRST;
    addr[1..8].copy_from_slice(&pair[..7]);
    addr[8..].copy_from_slice(&from[..8]);
    Source { addr, port: 0 }
}

/// A machine is given `bytes` as the inner packet of an envelope: under `name`, on a path
/// whose set names `named`.
fn enveloped(m: &mut Machine, bytes: &[u8], name: Source, named: &[u8; 16], now: u64) -> Output {
    m.endpoint
        .relayed_datagram_in(&P, bytes, name, named, now, &mut m.entropy)
}

fn silent(out: &Output) -> bool {
    out.send.is_empty() && out.ip.is_empty() && out.control.is_empty() && out.events.is_empty()
}

fn dropped_at_step_4(row: &Json) -> bool {
    row.get("verdict")
        .text()
        .starts_with("dropped at relay 4/4")
}

fn sessions_with(m: &Machine) -> usize {
    Slot::ALL
        .iter()
        .filter(|slot| m.endpoint.session(&m.peer, **slot).is_some())
        .count()
}

/// The record's transport row: B's `PK1` (exchange 2, on the normal session, the packet
/// of V16 and V17) reaches A in an envelope under `4E…`, the `recv_id` of A's set naming
/// C, and then under `43…`, its `recv_id` from B.
///
/// The envelope is the relay's (8 bytes of header and id, then the inner packet); what is
/// compared here is that the inner packet is this endpoint's own `PK1`, byte for byte,
/// and what K5P does with it when it is told each peer.
#[test]
fn relay_step4_a_transport_packet_on_the_reference_bytes() {
    // B's PK1 at 10 s does not reach A by itself.
    fn held(from_a: bool, now: u64, bytes: &[u8]) -> bool {
        now == 10_000 && !from_a && bytes[0] == 0x06
    }
    let file = vector("relay-step4");
    let row = file.get("transport packet");
    let mut run = Stepped::new(held);
    run.step(0, A, Do::Connect);
    run.step(10_000, B, Do::Refresh);
    let (at, from_a, pk1) = run.all.last().expect("packets were sent").clone();
    assert_eq!((at, from_a), (10_000, false), "the last packet is B's PK1");
    let b_id = run.a.peer;

    let under_c = row.get("under C's id");
    let under_b = row.get("under B's id");
    for (r, id) in [(under_c, 0x4Eu8), (under_b, 0x43)] {
        let envelope = r.get("envelope").bytes();
        let mut head = vec![0x08, 0x00];
        head.extend_from_slice(&[id; 8]);
        assert_eq!(
            hex(&envelope[..10]),
            hex(&head),
            "the envelope's type and id"
        );
        assert_eq!(
            hex(&envelope[10..]),
            hex(&pk1),
            "the inner packet is B's PK1"
        );
    }

    // Under C's id: dropped before it is opened.
    assert!(dropped_at_step_4(under_c));
    let before = (run.a.endpoint.pair_keys(&b_id), sessions_with(&run.a));
    let out = enveloped(
        &mut run.a,
        &pk1,
        relay_name(&C_ID, [0x4E; 8]),
        &C_ID,
        10_000,
    );
    assert!(silent(&out), "nothing is answered or handed over");
    assert_eq!(run.a.endpoint.counters().relay_wrong_principal, 1);
    assert!(matches!(
        under_c.get("A's pair-key machine unchanged"),
        Json::Bool(true)
    ));
    assert_eq!(under_c.get("A's pair-key machine after it").text(), "Idle");
    let after = run.a.endpoint.pair_keys(&b_id);
    assert_eq!(after, before.0, "A's pair-key machine did not move");
    assert_eq!(after.expect("A has pair keys with B").pending, None, "Idle");
    assert_eq!(sessions_with(&run.a), before.1);

    // Under B's id: the same bytes are taken, so no replay window moved; A answers PK2.
    assert_eq!(under_b.get("verdict").text(), "taken");
    let answered: Vec<&str> = under_b
        .get("answered")
        .list()
        .iter()
        .map(Json::text)
        .collect();
    assert_eq!(answered, ["PK2"]);
    assert_eq!(under_b.get("A's pair-key machine after").text(), "AwaitPK3");
    let out = enveloped(
        &mut run.a,
        &pk1,
        relay_name(&b_id, [0x43; 8]),
        &b_id,
        10_000,
    );
    assert_eq!(out.send.len(), 1, "PK2 and nothing else");
    assert_eq!(out.send[0].bytes[0], 0x06);
    assert!(
        run.a
            .endpoint
            .pair_keys(&b_id)
            .expect("A has pair keys with B")
            .pending
            .is_some(),
        "AwaitPK3: A holds the pending key"
    );
    assert_eq!(
        run.a.endpoint.counters().relay_wrong_principal,
        row.get("A's relay step-4 drops counted").number()
    );
}

/// The record's INIT, RESP and CONF rows: V1's handshake, each message given first under
/// the name of a path whose set names C and then under the sender's own. The CONF and
/// the ACK are compared with the record's bytes.
///
/// **What is not as the record says:** its INIT carries `mac2` "under the cookie for the
/// name". B is not under load here, so it opens an INIT with no `mac2`; the row's
/// verdict does not depend on it (the drop is after the INIT is opened).
#[test]
fn relay_step4_the_handshake_rows_on_the_reference_bytes() {
    let file = vector("relay-step4");
    let shared = Rc::new(RefCell::new(Numbering::default()));
    let mut a = machine(true, &shared);
    let mut b = machine(false, &shared);
    let (a_id, b_id) = (b.peer, a.peer);
    let at_b_from_c = relay_name(&C_ID, [0x4E; 8]);
    let at_b_from_a = relay_name(&a_id, [0x42; 8]);
    let at_a_from_c = relay_name(&C_ID, [0x4E; 8]);
    let at_a_from_b = relay_name(&b_id, [0x43; 8]);

    let mut out = Output::default();
    let _ = a
        .endpoint
        .connect_by_hand(&P, &b_id, 0, &mut a.entropy, &mut out);
    assert_eq!(out.send.len(), 1, "A's INIT");
    let init = out.send.remove(0).bytes;
    b.entropy.answering = 1;

    // INIT: dropped after it is opened, nothing answered, no budget of A's charged: the
    // same INIT under A's name is then answered.
    let row = file.get("INIT").get("A's INIT under C's name");
    assert!(dropped_at_step_4(row));
    assert_eq!(row.get("answered").text(), "nothing");
    assert!(matches!(
        row.get("a principal budget charged"),
        Json::Bool(false)
    ));
    let out = enveloped(&mut b, &init, at_b_from_c, &C_ID, 0);
    assert!(silent(&out), "no RESP and no cookie reply");
    assert_eq!(b.endpoint.counters().relay_wrong_principal, 1);
    let mut out = enveloped(&mut b, &init, at_b_from_a, &a_id, 0);
    assert_eq!(out.send.len(), 1, "the RESP");
    let resp = out.send.remove(0).bytes;

    // RESP at the initiator: dropped, the handshake still waiting and nothing computed;
    // then taken, and the CONF is the record's.
    let rows = file.get("at the initiator: RESP and cookie reply");
    let row = rows.get("RESP under C's path");
    assert!(dropped_at_step_4(row));
    assert_eq!(row.get("handshake").text(), "AwaitResp, nothing computed");
    let out = enveloped(&mut a, &resp, at_a_from_c, &C_ID, 0);
    assert!(silent(&out), "no CONF");
    assert_eq!(a.endpoint.counters().relay_wrong_principal, 1);
    let row = rows.get("RESP under B's path");
    assert_eq!(row.get("verdict").text(), "taken");
    let mut out = enveloped(&mut a, &resp, at_a_from_b, &b_id, 0);
    assert_eq!(out.send.len(), 1, "the CONF");
    let conf = out.send.remove(0).bytes;
    same("CONF", &conf, row.get("CONF"));

    // CONF: no session and no ACK; then the session, and the ACK is the record's.
    let rows = file.get("CONF");
    let row = rows.get("under C's name");
    assert!(dropped_at_step_4(row));
    assert_eq!(row.get("ACK sent").text(), "none");
    let out = enveloped(&mut b, &conf, at_b_from_c, &C_ID, 0);
    assert!(silent(&out), "no ACK");
    assert_eq!(b.endpoint.counters().relay_wrong_principal, 2);
    assert_eq!(sessions_with(&b) as u64, row.get("sessions made").number());
    let row = rows.get("under A's name");
    assert_eq!(row.get("verdict").text(), "taken");
    let out = enveloped(&mut b, &conf, at_b_from_a, &a_id, 0);
    assert!(!out.send.is_empty(), "the ACK");
    same("ACK", &out.send[0].bytes, row.get("ACK"));
    assert_eq!(sessions_with(&b) as u64, row.get("sessions made").number());
    assert_eq!(b.endpoint.counters().relay_wrong_principal, 2);
}

/// The record's cookie rows. At the initiator: V4's cookie reply answers A's handshake
/// toward B; from an envelope of a path naming C it is dropped and counted, from B's it
/// is taken, and the cookie A then holds is the record's (shown by the next INIT A
/// sends: V4's INIT with `mac2`). At B: V5's cookie request under the name of a path
/// naming C names no principal and is answered; the reply is the record's, byte for
/// byte, which binds the cookie to that name (the 16 bytes and port 0).
#[test]
fn relay_step4_the_cookie_rows_on_the_reference_bytes() {
    let file = vector("relay-step4");
    let cookies = vector("v04-v05-cookie");
    let v = cookies.get("suite 2");
    let shared = Rc::new(RefCell::new(Numbering::default()));
    let mut a = machine(true, &shared);
    let mut b = machine(false, &shared);
    let b_id = a.peer;

    let mut out = Output::default();
    let _ = a
        .endpoint
        .connect_by_hand(&P, &b_id, 0, &mut a.entropy, &mut out);
    assert_eq!(out.send.len(), 1, "A's INIT");
    same(
        "INIT without mac2",
        &out.send[0].bytes,
        v.get("INIT without mac2"),
    );
    let rows = file.get("at the initiator: RESP and cookie reply");
    same(
        "the cookie of V4 is the record's",
        &v.get("cookie").bytes(),
        rows.get("cookie reply under B's path").get("cookie"),
    );
    let reply = v.get("cookie reply").bytes();
    assert!(dropped_at_step_4(rows.get("cookie reply under C's path")));
    let out = enveloped(&mut a, &reply, relay_name(&C_ID, [0x4E; 8]), &C_ID, 0);
    assert!(silent(&out));
    assert_eq!(a.endpoint.counters().relay_wrong_principal, 1);
    assert_eq!(
        rows.get("cookie reply under B's path")
            .get("verdict")
            .text(),
        "taken"
    );
    let dropped = a.endpoint.counters().dropped;
    let out = enveloped(&mut a, &reply, relay_name(&b_id, [0x43; 8]), &b_id, 0);
    assert_eq!(a.endpoint.counters().dropped, dropped, "taken, not dropped");
    assert_eq!(a.endpoint.counters().relay_wrong_principal, 1);
    // The cookie is held: the INIT A sends next carries V4's mac2.
    let mut sent = out.send;
    if sent.is_empty() {
        let due = a.endpoint.next_deadline().expect("the INIT is sent again");
        sent = a.endpoint.tick(&P, due, &mut a.entropy).send;
    }
    assert_eq!(sent.len(), 1, "one INIT");
    same(
        "INIT with mac2",
        &sent[0].bytes,
        v.get("V4 handshake with mac2").get("INIT").get("bytes"),
    );

    // The cookie request at B.
    let row = file.get("cookie request");
    assert_eq!(row.get("verdict").text(), "answered");
    let request = v.get("V5 cookie request").bytes();
    let out = enveloped(&mut b, &request, relay_name(&C_ID, [0x4E; 8]), &C_ID, 0);
    assert_eq!(out.send.len(), 1, "a cookie reply");
    same("cookie reply", &out.send[0].bytes, row.get("cookie reply"));
    assert_eq!(b.endpoint.counters().relay_wrong_principal, 0);
}

// ---- N58: a responder that restarts while the initiator holds its cookie ----

/// The cookie §10's `rk` (13…) gives A's address: what A holds in N58 from B's first
/// process.
#[cfg(feature = "test-hooks")]
const N58_COOKIE: [u8; 16] = [
    0xfc, 0x28, 0x7f, 0x67, 0x0a, 0xa2, 0xdf, 0xcb, 0xf1, 0x06, 0xf8, 0x68, 0xd2, 0xab, 0x9f, 0x08,
];

/// N58 (a), every packet of the reference's clocked record to 60 s (K5P §4.6, draft 48):
/// V1, V8 and V2 at 0; at 10 s A holds a cookie of B's first process and its path is
/// marked small; at 40 s B restarts, a new process with the pair key it had on disk; at
/// 41 s A sends §10's IP packet. At 56 s (`DEAD_AFTER`) A forgets the cookie and sends a
/// cookie request and no fragment; the reply, the INIT as fragments under the new
/// cookie, the RESP, the session.
#[cfg(feature = "test-hooks")]
#[test]
fn n58_a_a_responder_restarts_and_the_dead_session_begins_with_a_cookie_request() {
    let file = vector("n58-cookie-after-restart");
    let v = file.get("N58 (a)");
    assert_eq!(same_cookie(v.get("provisional")), hex(&N58_COOKIE));
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(10_000), A, Do::HoldCookie(10_000 + 120_000)),
        (When::At(40_000), B, Do::Restart),
        (When::At(41_000), A, Do::SendIp),
    ];
    let mut sim = Sim::new("N58 (a)", v.get("trace"), 0, hands);
    sim.run(60_000);
    sim.check_end(v);
    // The cookie A holds at the end is the new process's, received at 56 s.
    let want = v.get("A's cookie for B at the end");
    let (cookie, until) = sim
        .a
        .endpoint
        .held_cookie(&sim.a.peer)
        .expect("A holds a cookie");
    assert_eq!(hex(&cookie), want.get("cookie").text());
    assert_eq!(until, ms(want.get("received at")) + 120_000);
}

/// N58 (b), every packet of the record to 8 s: no session; B is the process after its
/// restart; A holds the old process's cookie, 30 s old, on a path marked small, and is
/// given §10's IP packet. Fragments under the old cookie at 0, 1 and 3 s, unanswered; the
/// give-up at 5 s forgets the cookie; at 6 s a cookie request, and first contact runs.
#[cfg(feature = "test-hooks")]
#[test]
fn n58_b_a_fragmented_attempt_is_given_up_and_the_next_begins_with_a_cookie_request() {
    let file = vector("n58-cookie-after-restart");
    let v = file.get("N58 (b)");
    assert!(
        v.get("fixed inputs")
            .get("A's old cookie")
            .text()
            .starts_with(&hex(&N58_COOKIE))
    );
    let hands = vec![
        // Received at -30 s: it stops being used at 90 s.
        (When::At(0), A, Do::HoldCookie(90_000)),
        (When::At(0), A, Do::TrySendIp),
    ];
    let mut sim = Sim::new("N58 (b)", v.get("trace"), 0, hands);
    // B restarted before the record begins: a new process, with no pair key.
    sim.b = machine_with(false, &sim.shared, false, true, KeyStore::default());
    sim.run(8_000);
    sim.check_end(v);
    assert_eq!(
        sim.a
            .endpoint
            .held_cookie(&sim.a.peer)
            .map(|(_, until)| until),
        Some(6_000 + 120_000),
        "the cookie A holds is the one it was given at 6 s"
    );
}

/// The cookie the record says A is given by hand.
#[cfg(feature = "test-hooks")]
fn same_cookie(provisional: &Json) -> String {
    let text = provisional.get("A's cookie and mark at 10 s").text();
    let at = text.find('(').expect("the cookie in brackets") + 1;
    text[at..at + 32].to_string()
}

/// N68 on the reference's record (`spec/vectors/n68-previous-limit.json`; K5P draft 68,
/// §5 `KEEP_PREVIOUS`): a previous session's limit holds from its instant, timer or no
/// timer. The run is the record's: V1, V8 and V2 at 0 s; A seals §10's IP packet on
/// V2's session at 0.5 s, once or twice, and each is held back until the record's
/// instant; at 1 s A starts a handshake by hand, so V2's session is previous at B from
/// 1 s. A machine takes what is delivered to it at an instant BEFORE it is asked what
/// is due there, which is the row's point.
///
/// **What is compared with the record, and what is not.** The record gives what the
/// reference observed, not bytes. Compared, for each of its three runs: B's index for
/// the session (§10's numbering gives both implementations the same one); how many of
/// the late packets B dropped, against the record's count of packets "counted at B as
/// for no session"; the instant B no longer holds the session, against its
/// `KEEP_PREVIOUS` firing (none in run (b)); and whether a datagram is sent at the
/// instant the record has B's keepalive on that session (run (b), 20.999 s) and none
/// at a limit's instant (runs (a) and (c)). NOT compared: the record's count of
/// packets delivered at B, which this driver does not keep; and WHO sent the datagram
/// at 20.999 s (the driver keeps its instant and its first byte).
#[test]
fn n68_the_references_three_runs_at_a_previous_sessions_limit() {
    thread_local! {
        /// The instants at which A's held packets arrive, in the order A seals them.
        static ARRIVE: RefCell<VecDeque<u64>> = const { RefCell::new(VecDeque::new()) };
    }
    fn fate(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
        if from_a && now == 500 {
            let at = ARRIVE.with(|a| a.borrow_mut().pop_front().expect("an instant"));
            Some(at - 500)
        } else {
            Some(0)
        }
    }
    let file = vector("n68-previous-limit");
    let record = file.get("records").list()[0].clone();
    assert_eq!(record.get("id").text(), "N68");
    let observed = record.get("observed");
    let secs = |value: &Json| -> u64 {
        let s: f64 = match value {
            Json::Number(n) => n.parse().expect("a time"),
            other => other.text().parse().expect("a time"),
        };
        (s * 1000.0).round() as u64
    };
    for (run, arrive) in [
        ("(a) one at t + 10 s", vec![11_000u64]),
        ("(b) t + 9.999 s, then t + 19.998 s", vec![10_999, 20_998]),
        ("(c) t + 9.999 s, then t + 19.999 s", vec![10_999, 20_999]),
    ] {
        let theirs = observed.get(run);
        ARRIVE.with(|a| *a.borrow_mut() = arrive.iter().copied().collect());
        let mut hands = vec![(When::At(0), A, Do::Connect)];
        hands.extend(arrive.iter().map(|_| (When::At(500), A, Do::SendIp)));
        hands.push((When::At(1_000), A, Do::Connect));
        let mut sim = Sim::new(run, &Json::List(Vec::new()), 0, hands);
        sim.free = Some(fate);
        sim.kinds = Some(Vec::new());
        sim.run(22_000);
        assert!(
            ARRIVE.with(|a| a.borrow().is_empty()),
            "{run}: every held packet was sealed"
        );
        // B's index for the session, and that it is the previous one from 1 s.
        let index_bytes: [u8; 4] = unhex(theirs.get("B's session (previous from 1 s)").text())
            .try_into()
            .expect("four bytes");
        let index = u32::from_le_bytes(index_bytes);
        assert_eq!(secs(theirs.get("previous at B from")), 1_000, "{run}");
        let holds = |held: &[Held; 2]| held[1].iter().any(|(i, _)| *i == index);
        let at_1s = sim
            .held
            .iter()
            .rev()
            .find(|(t, _)| *t <= 1_000)
            .expect("an instant");
        assert!(holds(&at_1s.1), "{run}: B holds that session at 1 s");
        // The packets B dropped: the record's count of those for no session.
        assert_eq!(
            sim.b.endpoint.counters().dropped as usize,
            theirs
                .get("counted at B as for no session (t, index)")
                .list()
                .len(),
            "{run}: B's drops"
        );
        // When B no longer holds it: the record's KEEP_PREVIOUS firing, or never.
        let gone = sim
            .held
            .iter()
            .find(|(t, held)| *t > 1_000 && !holds(held))
            .map(|(t, _)| *t);
        let firings: Vec<u64> = theirs
            .get("B's KEEP_PREVIOUS firings for it")
            .list()
            .iter()
            .map(secs)
            .collect();
        assert_eq!(
            gone,
            firings.first().copied(),
            "{run}: when it is gone at B"
        );
        assert_eq!(
            gone.is_some(),
            matches!(theirs.get("erased at B"), Json::Bool(true)),
            "{run}: erased at B"
        );
        // What is sent on it after 1 s: the record's keepalive in (b), nothing at or
        // after a limit in (a) and (c).
        let kinds = sim.kinds.as_ref().expect("kept");
        let packets: Vec<u64> = theirs
            .get("B's packets on it after 1 s (t, what)")
            .list()
            .iter()
            .map(|pair| secs(&pair.list()[0]))
            .collect();
        for at in &packets {
            assert!(
                kinds.iter().any(|(t, first)| t == at && *first == 0x06),
                "{run}: a transport packet at {at} ms"
            );
        }
        if let Some(limit) = gone {
            assert!(
                !kinds.iter().any(|(t, _)| *t == limit),
                "{run}: nothing is sent at the limit's instant"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// N67 on the reference's record: an index in use is drawn again
// ---------------------------------------------------------------------------

/// A third member (N67 (c)): its own fixed values, outside §10's numbering.
struct Third;

impl Entropy for Third {
    fn init(&mut self) -> InitRandom {
        InitRandom {
            sender_index: u32::from_le_bytes([0xC1; 4]),
            e_i: Zeroizing::new([0xC2; 32]),
            kem_seed: Zeroizing::new([0xC3; 64]),
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        ResponderRandom {
            resp: RespRandom {
                sender_index: u32::from_le_bytes([0xC4; 4]),
                e_r: Zeroizing::new([0xC5; 32]),
                kem_randomness: Zeroizing::new([0xC6; 32]),
            },
            cookie_nonce: [0xC7; 24],
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        ExchangeRandom {
            xid: [0xC8; 8],
            kem_randomness: Zeroizing::new([0xC9; 32]),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0xCA; 32]), Zeroizing::new([0xCB; 32]))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

const WA: usize = 0;
const WB: usize = 1;
const WC: usize = 2;

/// The number under which B's entropy answers C's handshake: its RESP's index is given
/// by hand, and its other values must be no handshake's of A and B.
const C_ANSWERED_AS: u32 = 90;

/// What becomes of a datagram in an N67 run: by the instant, who sent it, and its
/// bytes. `None` is lost; otherwise how long it is held on the path.
type Path = fn(u64, usize, &[u8]) -> Option<u64>;

/// A hand action of an N67 run: what is done, at the instant it is done at.
type ByHand = fn(&mut Trio, u64);

/// A datagram on its way in an N67 run.
struct Flight {
    arrives: u64,
    sent_at: u64,
    from: usize,
    to: usize,
    bytes: Vec<u8>,
}

/// N67's runs (`n67-index-in-use`): A and B, and in (c) a third member C, on one clock
/// with no latency but what the run's path gives, the draws given by hand. The record
/// holds no packet: what it observed is compared with what these machines do.
struct Trio {
    a: Machine,
    b: Machine,
    c: Option<Endpoint<OpenGate>>,
    shared: Rc<RefCell<Numbering>>,
    path: Path,
    flying: Vec<Flight>,
    /// Everything sent: the instant, who sent it, to whom, the bytes.
    sent: Vec<(u64, usize, usize, Vec<u8>)>,
    /// Each CONF of A's as B took it: the instant it was sent, and whether it made a
    /// session at B.
    confs: Vec<(u64, bool)>,
    now: u64,
    /// What a hand action notes for the checks after the run: a session's index, the
    /// sessions held before it, logs of draws set aside, a counter.
    x: Vec<u32>,
    before: Vec<u32>,
    kept: Vec<Vec<[u8; 4]>>,
    count: u64,
    /// A value given by hand that must never be reached (N67 (d)).
    spare: [u8; 4],
}

fn held(m: &Machine) -> Vec<u32> {
    Slot::ALL
        .into_iter()
        .filter_map(|slot| m.endpoint.session(&m.peer, slot))
        .map(|s| s.0)
        .collect()
}

fn current(m: &Machine) -> u32 {
    m.endpoint
        .session(&m.peer, Slot::Current)
        .expect("a current session")
        .0
}

fn wire(index: u32) -> String {
    hex(&index.to_le_bytes())
}

fn texts(list: &Json) -> Vec<String> {
    list.list().iter().map(|j| j.text().to_string()).collect()
}

fn hexes(indexes: &[[u8; 4]]) -> Vec<String> {
    indexes.iter().map(|i| hex(i)).collect()
}

impl Trio {
    fn new(path: Path, with_c: bool) -> Self {
        let shared = Rc::new(RefCell::new(Numbering::default()));
        let a = machine(true, &shared);
        let mut b = machine(false, &shared);
        let c = with_c.then(|| {
            let me = Identity {
                peer_id: C_ID,
                network_id: NETWORK,
                static_secret: Zeroizing::new([0x0C; 32]),
                kem: P.kem_keygen(&[0x0D; 64]),
                hub: false,
            };
            let mut c = Endpoint::new(&P, me, Config::default(), OpenGate, &mut Third, 0);
            c.set_roster(7, [0x1A; 8]);
            // B is V1's responder: the secrets `machine_with` gives it.
            c.set_member(
                Member::new(
                    a.peer,
                    P.dh_public(&[0x02; 32]),
                    Box::new(P.kem_keygen(&[0x07; 64]).ek),
                ),
                KeyStore::default(),
            );
            b.endpoint.set_member(
                Member::new(
                    C_ID,
                    P.dh_public(&[0x0C; 32]),
                    Box::new(P.kem_keygen(&[0x0D; 64]).ek),
                ),
                KeyStore::default(),
            );
            c
        });
        Trio {
            a,
            b,
            c,
            shared,
            path,
            flying: Vec::new(),
            sent: Vec::new(),
            confs: Vec::new(),
            now: 0,
            x: Vec::new(),
            before: Vec::new(),
            kept: Vec::new(),
            count: 0,
            spare: [0; 4],
        }
    }

    fn who(&self, id: &[u8; 16]) -> usize {
        if *id == self.b.peer {
            WA
        } else if *id == self.a.peer {
            WB
        } else {
            assert_eq!(*id, C_ID, "a machine of this run");
            WC
        }
    }

    fn address(who: usize) -> Source {
        match who {
            WA => source_of(true),
            WB => source_of(false),
            _ => outside_source(),
        }
    }

    /// What `from` sends at `now`: noted, and put on the path. A handshake's answer
    /// goes back to whoever it answers.
    fn out(&mut self, from: usize, answers: Option<usize>, now: u64, datagrams: Vec<Datagram>) {
        for d in datagrams {
            let to = match d.to {
                To::Peer(id) => self.who(&id),
                To::Source(_) => answers.expect("an answer to a datagram"),
            };
            self.sent.push((now, from, to, d.bytes.clone()));
            if let Some(held) = (self.path)(now, from, &d.bytes) {
                self.flying.push(Flight {
                    arrives: now + held,
                    sent_at: now,
                    from,
                    to,
                    bytes: d.bytes,
                });
            }
        }
    }

    /// A machine starts a handshake by hand.
    fn connect(&mut self, who: usize, now: u64) {
        let mut out = Output::default();
        match who {
            WA | WB => {
                let m = if who == WA { &mut self.a } else { &mut self.b };
                let _ = m
                    .endpoint
                    .connect_by_hand(&P, &m.peer, now, &mut m.entropy, &mut out);
            }
            _ => {
                let b_id = self.a.peer;
                let c = self.c.as_mut().expect("a run with C");
                let _ = c.connect_by_hand(&P, &b_id, now, &mut Third, &mut out);
            }
        }
        self.out(who, None, now, out.send);
    }

    fn deliver(&mut self, f: Flight, now: u64) {
        let from = Self::address(f.from);
        let is_init = f.bytes[0] == 0x01;
        let answering = |shared: &Rc<RefCell<Numbering>>| -> u32 {
            let index: [u8; 4] = f.bytes[4..8].try_into().expect("4 bytes");
            if f.from == WC {
                C_ANSWERED_AS
            } else {
                *shared
                    .borrow()
                    .by_index
                    .get(&index)
                    .expect("a known handshake")
            }
        };
        let out = match f.to {
            WA => {
                if is_init {
                    self.a.entropy.answering = answering(&self.shared);
                }
                self.a
                    .endpoint
                    .datagram_in(&P, &f.bytes, from, now, &mut self.a.entropy)
            }
            WB => {
                if is_init {
                    self.b.entropy.answering = answering(&self.shared);
                }
                let had = held(&self.b);
                let out = self
                    .b
                    .endpoint
                    .datagram_in(&P, &f.bytes, from, now, &mut self.b.entropy);
                if f.from == WA && f.bytes[0] == 0x04 {
                    let index = u32::from_le_bytes(f.bytes[4..8].try_into().expect("4 bytes"));
                    let taken = !had.contains(&index) && held(&self.b).contains(&index);
                    self.confs.push((f.sent_at, taken));
                }
                out
            }
            _ => self
                .c
                .as_mut()
                .expect("a run with C")
                .datagram_in(&P, &f.bytes, from, now, &mut Third),
        };
        self.out(f.to, Some(f.from), now, out.send);
    }

    /// Everything that happens at one instant: the datagrams that arrive, and A's and
    /// B's timers, until nothing is left to do at it. (C runs no timer: after its
    /// handshake it is only answered.)
    fn settle(&mut self, now: u64) {
        let mut rounds = 0;
        loop {
            let mut acted = false;
            while let Some(at) = self.flying.iter().position(|f| f.arrives <= now) {
                let f = self.flying.remove(at);
                self.deliver(f, now);
                acted = true;
            }
            for who in [WA, WB] {
                let m = if who == WA { &mut self.a } else { &mut self.b };
                if m.endpoint.next_deadline().is_some_and(|due| due <= now) {
                    let out = m.endpoint.tick(&P, now, &mut m.entropy);
                    self.out(who, None, now, out.send);
                    acted = true;
                }
            }
            if !acted {
                break;
            }
            rounds += 1;
            assert!(rounds < 1_000, "the instant {now} ms never ends");
        }
    }

    /// Runs to `end`: at each instant the hand actions of that instant, in the order
    /// given, then everything they and the clock cause.
    fn run(&mut self, hands: &[(u64, ByHand)], end: u64) {
        loop {
            let now = self.now;
            for (at, hand) in hands {
                if *at == now {
                    hand(self, now);
                }
            }
            self.settle(now);
            let next = self
                .flying
                .iter()
                .map(|f| f.arrives)
                .chain(self.a.endpoint.next_deadline())
                .chain(self.b.endpoint.next_deadline())
                .chain(hands.iter().map(|h| h.0).filter(|at| *at > now))
                .min();
            match next {
                Some(next) if next <= end => {
                    assert!(next > now, "time does not move on from {now} ms");
                    self.now = next;
                }
                _ => break,
            }
        }
    }

    /// The `sender_index` of each message of this type that `from` sent, with its
    /// instant.
    fn indexes(&self, from: usize, to: Option<usize>, kind: u8) -> Vec<(u64, String)> {
        self.sent
            .iter()
            .filter(|s| s.1 == from && to.is_none_or(|to| s.2 == to) && s.3[0] == kind)
            .map(|s| (s.0, hex(&s.3[4..8])))
            .collect()
    }

    fn indexes_at(&self, from: usize, kind: u8, at: u64) -> Vec<String> {
        self.indexes(from, None, kind)
            .into_iter()
            .filter(|s| s.0 == at)
            .map(|s| s.1)
            .collect()
    }

    fn sent_at(&self, from: usize, at: u64) -> usize {
        self.sent
            .iter()
            .filter(|s| s.1 == from && s.0 == at)
            .count()
    }
}

fn n67_record(part: &str) -> Json {
    let file = vector("n67-index-in-use");
    let records = file.get("records").list();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].get("id").text(), "N67");
    records[0].get("observed").get(part).clone()
}

fn first_contact_by_a(t: &mut Trio, now: u64) {
    t.connect(WA, now);
}

fn open_path(_now: u64, _from: usize, _bytes: &[u8]) -> Option<u64> {
    Some(0)
}

/// N67 (a) on the reference's record: after V1, V8 and V2 at 0 s, A holds a session
/// whose index is X; at 1 s A starts a handshake by hand and draws X, then §10's value.
/// The INIT is sent at once under the second draw and the session is made under it.
#[test]
fn n67_a_the_references_record_an_initiator_draws_an_index_in_use() {
    fn at_1s(t: &mut Trio, now: u64) {
        let x = current(&t.a);
        t.x.push(x);
        t.before = held(&t.a);
        t.a.entropy.drew.clear();
        t.a.entropy.given_init.push_back(x.to_le_bytes());
        t.connect(WA, now);
    }
    let v = n67_record("(a)");
    let mut t = Trio::new(open_path, false);
    t.run(
        &[(0, first_contact_by_a as ByHand), (1_000, at_1s as ByHand)],
        2_000,
    );
    assert_eq!(wire(t.x[0]), v.get("A's session X").text());
    assert!(matches!(v.get("X live at A at 1 s"), Json::Bool(true)));
    assert_eq!(hexes(&t.a.entropy.drew), texts(v.get("A's draws at 1 s")));
    assert_eq!(
        t.indexes_at(WA, 0x01, 1_000),
        texts(v.get("INITs A sent at 1 s (sender_index)")),
        "the INIT at once, under the second draw"
    );
    assert_eq!(
        t.a.entropy.again_after,
        [t.x[0].to_le_bytes()],
        "drawn again once, after X"
    );
    let made: Vec<String> = held(&t.a)
        .into_iter()
        .filter(|index| !t.before.contains(index))
        .map(wire)
        .collect();
    assert_eq!(
        made,
        texts(v.get("sessions at A made after 1 s (local index)"))
    );
    assert_eq!(t.a.endpoint.counters().randomness_broken, 0);
    assert_eq!(t.a.endpoint.counters().randomness_broken_last_ms, None);
}

/// N67 (b) on the reference's record: B holds a session whose index is X; A starts a
/// handshake at 1 s and B draws X, then §10's value, for the RESP. Then B starts a
/// handshake at 2 s (its INIT is lost, so it waits for a RESP under its own index X'),
/// and A starts one at 2.001 s, for whose RESP B draws X', then §10's value. No RESP
/// carries an index in use, a live session's or the machine's own handshake's.
#[test]
fn n67_b_the_references_record_a_responder_draws_an_index_in_use() {
    fn bs_init_is_lost(_now: u64, from: usize, bytes: &[u8]) -> Option<u64> {
        (from != WB || bytes[0] != 0x01).then_some(0)
    }
    fn at_1s(t: &mut Trio, now: u64) {
        let x = current(&t.b);
        t.x.push(x);
        t.before = held(&t.b);
        t.b.entropy.drew.clear();
        t.b.entropy.given_resp.push_back(x.to_le_bytes());
        t.connect(WA, now);
    }
    fn at_2s(t: &mut Trio, now: u64) {
        let draws = std::mem::take(&mut t.b.entropy.drew);
        t.kept.push(draws);
        t.connect(WB, now);
    }
    fn at_2001(t: &mut Trio, now: u64) {
        // B's own handshake: the one index it drew for its INIT.
        let own = std::mem::take(&mut t.b.entropy.drew);
        assert_eq!(own.len(), 1, "B's INIT of 2 s");
        t.b.entropy.given_resp.push_back(own[0]);
        t.kept.push(own);
        t.connect(WA, now);
    }
    let v = n67_record("(b)");
    let mut t = Trio::new(bs_init_is_lost, false);
    t.run(
        &[
            (0, first_contact_by_a as ByHand),
            (1_000, at_1s as ByHand),
            (2_000, at_2s as ByHand),
            (2_001, at_2001 as ByHand),
        ],
        2_500,
    );
    assert_eq!(wire(t.x[0]), v.get("B's session X").text());
    assert_eq!(hexes(&t.kept[0]), texts(v.get("B's draws at 1 s")));
    assert_eq!(
        t.indexes_at(WB, 0x02, 1_000),
        texts(v.get("RESPs B sent at 1 s (sender_index)"))
    );
    assert_eq!(
        t.indexes_at(WB, 0x01, 2_000),
        texts(v.get("B's own INIT at 2 s (sender_index, lost)"))
    );
    assert_eq!(hexes(&t.kept[1]), t.indexes_at(WB, 0x01, 2_000));
    assert_eq!(
        hexes(&t.b.entropy.drew),
        texts(v.get("B's draws at 2.001 s"))
    );
    assert_eq!(
        t.indexes_at(WB, 0x02, 2_001),
        texts(v.get("RESPs B sent at 2.001 s (sender_index)"))
    );
    assert_eq!(
        hexes(&t.b.entropy.again_after),
        texts(v.get("drawn again at B's responder"))
    );
    let mut made: Vec<String> = held(&t.b)
        .into_iter()
        .filter(|index| !t.before.contains(index))
        .map(wire)
        .collect();
    made.sort();
    let mut theirs = texts(v.get("sessions at B made after 1 s (local index)"));
    theirs.sort();
    assert_eq!(made, theirs);
    // No RESP of the whole run carries an index that was in use when it was drawn.
    let in_use = hexes(&t.b.entropy.again_after);
    assert!(
        t.indexes(WB, None, 0x02)
            .iter()
            .filter(|resp| resp.0 >= 1_000)
            .all(|resp| !in_use.contains(&resp.1)),
        "{:?}",
        t.indexes(WB, None, 0x02)
    );
}

/// N67 (c) on the reference's record: a second roster member, C, sends an INIT at 0 s
/// and A one at 10 ms; B draws Z for both RESPs, holding no session Z. C's CONF reaches
/// B at 20 ms and makes a session with index Z; A's, held on the path until 50 ms, is
/// dropped at §4.5 step 5, and so is each CONF A sends again. At 0.5 s A is given §10's
/// IP packet to send (a standing want). A's handshake gives up, and A starts again with
/// a new INIT, for whose RESP B draws Z (in use now) and then §10's value. To 8 s.
///
/// What this run adds to the record's words, each a choice of this harness that the
/// record does not show: C's own values (it is outside §10's numbering); C sends
/// nothing after its CONF; and B is given Z by hand for C's RESP and for the RESP of A's
/// second handshake, while the RESP of A's first has Z as §10's own value.
#[test]
fn n67_c_the_references_record_two_resps_under_one_index() {
    fn path(now: u64, from: usize, bytes: &[u8]) -> Option<u64> {
        match (from, bytes[0]) {
            (WC, 0x01) => Some(0),
            // C's CONF reaches B at 20 ms.
            (WC, 0x04) => Some(20 - now),
            (WC, _) => None,
            // A's first CONF is held on the path until 50 ms.
            (WA, 0x04) if now == 10 => Some(40),
            _ => Some(0),
        }
    }
    fn z() -> [u8; 4] {
        handshake_inputs(1).1.2
    }
    fn at_0(t: &mut Trio, now: u64) {
        t.b.entropy.given_resp.push_back(z());
        t.connect(WC, now);
    }
    fn at_10(t: &mut Trio, now: u64) {
        assert!(t.b.entropy.given_resp.is_empty(), "C's RESP took the first");
        t.connect(WA, now);
    }
    fn at_500(t: &mut Trio, now: u64) {
        let mut packet = [0u8; 32];
        packet[..10].copy_from_slice(&[0x45, 0, 0, 0x14, 0, 0, 0x40, 0, 0x40, 0x06]);
        packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
        let ip = IpOut {
            class: Class::Ip,
            lane: 0,
            packet: &packet,
        };
        let mut out = Output::default();
        let m = &mut t.a;
        let _ = m
            .endpoint
            .send_ip(&P, &m.peer, &ip, now, &mut m.entropy, &mut out);
        t.out(WA, None, now, out.send);
    }
    fn at_1s(t: &mut Trio, _now: u64) {
        // For the RESP of A's next handshake.
        t.b.entropy.given_resp.push_back(z());
    }
    let v = n67_record("(c)");
    let mut t = Trio::new(path, true);
    t.run(
        &[
            (0, at_0 as ByHand),
            (10, at_10 as ByHand),
            (500, at_500 as ByHand),
            (1_000, at_1s as ByHand),
        ],
        8_000,
    );
    let timed = |list: &Json| -> Vec<(u64, String)> {
        list.list()
            .iter()
            .map(|pair| (ms(&pair.list()[0]), pair.list()[1].text().to_string()))
            .collect()
    };
    // C's handshake.
    let to_c = t.indexes(WB, Some(WC), 0x02);
    assert_eq!(to_c.len(), 1, "one RESP to C");
    assert_eq!(to_c[0].1, v.get("C's RESP (sender_index)").text());
    assert_eq!(to_c[0].1, hex(&z()));
    let with_c: Vec<String> = Slot::ALL
        .into_iter()
        .filter_map(|slot| t.b.endpoint.session(&C_ID, slot))
        .map(|s| wire(s.0))
        .collect();
    assert_eq!(
        with_c,
        texts(v.get("sessions B's responder made on C's CONF"))
    );
    // A's handshakes with B.
    assert_eq!(
        t.indexes(WB, Some(WA), 0x02),
        timed(v.get("RESPs B sent to A (t, sender_index)"))
    );
    assert_eq!(
        t.indexes(WA, None, 0x01),
        timed(v.get("A's INITs (t, sender_index)"))
    );
    let theirs = timed(v.get("A's CONFs (t, what happened at B)"));
    assert_eq!(t.confs.len(), theirs.len(), "{:?}", t.confs);
    for (mine, theirs) in t.confs.iter().zip(&theirs) {
        assert_eq!(mine.0, theirs.0, "a CONF of A's: {:?}", t.confs);
        let taken = theirs.1 == "taken";
        assert!(
            taken || theirs.1.starts_with("4.5/5 "),
            "the record's word: {}",
            theirs.1
        );
        assert_eq!(mine.1, taken, "the CONF sent at {} ms", mine.0);
    }
    assert_eq!(
        hexes(&t.b.entropy.again_after),
        texts(v.get("drawn again at B's responder"))
    );
    // The session A ends with, and its index at B.
    let ends: Vec<(String, String)> = held(&t.a)
        .into_iter()
        .map(|local| {
            let resp = t
                .sent
                .iter()
                .find(|s| s.1 == WB && s.3[0] == 0x02 && s.3[8..12] == local.to_le_bytes())
                .expect("the RESP that answered it");
            (wire(local), hex(&resp.3[4..8]))
        })
        .collect();
    let theirs: Vec<(String, String)> = v
        .get("sessions at A at the end (local index, remote index)")
        .list()
        .iter()
        .map(|pair| {
            (
                pair.list()[0].text().to_string(),
                pair.list()[1].text().to_string(),
            )
        })
        .collect();
    assert_eq!(ends, theirs);
    assert_eq!(
        hexes(&Vec::from(t.b.entropy.given_resp.clone())),
        texts(v.get("index_r draws left unused"))
    );
    assert_eq!(t.b.endpoint.counters().randomness_broken, 0);
}

/// N67 (d) on the reference's record (K5P draft 66): A holds a session with index X and
/// starts a handshake by hand at 1 s, given X for the first draw and for 32 further
/// ones (then an unused value): it sends no INIT and nothing else, and counts one
/// broken-source event. At 1.5 s A starts another, and B, holding a session with index
/// X', is given X' for its first draw and 32 further ones (then an unused value): B
/// drops the INIT with no answer and counts one. Neither reaches the 34th draw; the
/// sessions X and X' are untouched. To 2 s.
#[test]
fn n67_d_the_references_record_33_draws_all_in_use() {
    fn at_1s(t: &mut Trio, now: u64) {
        let x = current(&t.a);
        t.x.push(x);
        t.a.entropy.drew.clear();
        t.a.entropy
            .given_init
            .extend(std::iter::repeat_n(x.to_le_bytes(), 33));
        t.a.entropy.given_init.push_back([0x7C; 4]);
        t.connect(WA, now);
    }
    fn at_1500(t: &mut Trio, now: u64) {
        // What A was given and did not reach is taken away: its next handshake draws
        // §10's own value.
        let left = Vec::from(std::mem::take(&mut t.a.entropy.given_init));
        let drew = std::mem::take(&mut t.a.entropy.drew);
        t.kept.push(left);
        t.kept.push(drew);
        let x = current(&t.b);
        t.x.push(x);
        t.count = t.b.endpoint.counters().dropped;
        t.b.entropy.drew.clear();
        t.b.entropy
            .given_resp
            .extend(std::iter::repeat_n(x.to_le_bytes(), 33));
        t.b.entropy.given_resp.push_back(t.spare);
        t.connect(WA, now);
    }
    let v = n67_record("(d)");
    let never = texts(v.get("B's draws left (never reached)"));
    assert_eq!(
        never.len(),
        1,
        "the record's one value that is never reached"
    );
    let mut t = Trio::new(open_path, false);
    t.spare = unhex(&never[0]).try_into().expect("4 bytes");
    t.run(
        &[
            (0, first_contact_by_a as ByHand),
            (1_000, at_1s as ByHand),
            (1_500, at_1500 as ByHand),
        ],
        2_000,
    );
    let (x, x2) = (t.x[0], t.x[1]);
    // The initiator.
    assert_eq!(wire(x), v.get("A's session X").text());
    assert!(v.get("datagrams A sent at 1 s").list().is_empty());
    assert_eq!(t.sent_at(WA, 1_000), 0, "A sends nothing at 1 s");
    assert_eq!(t.kept[1], [x.to_le_bytes(); 33], "33 draws, each X");
    assert_eq!(t.kept[0], [[0x7C; 4]], "the 34th is never reached");
    assert_eq!(v.get("A's alarms").list().len(), 1);
    assert_eq!(t.a.endpoint.counters().randomness_broken, 1);
    assert_eq!(
        t.a.endpoint.counters().randomness_broken_last_ms,
        Some(1_000),
        "when: the attempt of 1 s"
    );
    assert_eq!(
        t.indexes_at(WA, 0x01, 1_500),
        texts(v.get("A's INIT at 1.5 s (sender_index)"))
    );
    assert_eq!(
        t.indexes_at(WA, 0x01, 1_500),
        [v.get("A's handshake after 1 s").text()]
    );
    // The responder.
    assert_eq!(wire(x2), v.get("B's session X'").text());
    assert!(v.get("datagrams B sent at 1.5 s").list().is_empty());
    assert_eq!(t.sent_at(WB, 1_500), 0, "B sends nothing at 1.5 s");
    assert_eq!(v.get("B's responder alarms").list().len(), 1);
    assert_eq!(t.b.endpoint.counters().randomness_broken, 1);
    assert_eq!(
        t.b.endpoint.counters().randomness_broken_last_ms,
        Some(1_500),
        "when: the INIT of 1.5 s"
    );
    assert!(
        t.b.endpoint.counters().dropped > t.count,
        "the INIT is dropped and counted"
    );
    assert_eq!(
        hexes(&Vec::from(t.b.entropy.given_resp.clone())),
        never,
        "B's 34th is never reached, to the end of the run"
    );
    assert_eq!(
        t.b.entropy.drew[..33],
        [x2.to_le_bytes(); 33],
        "33 draws, each X'"
    );
    // The sessions X and X' are untouched.
    assert_eq!(current(&t.a), x);
    assert_eq!(current(&t.b), x2);
}

// ---- `DEAD_AFTER` fires once for a run, `REKEY_AFTER` renews a session once (draft 82) ----

const SUSPENSION: u8 = 0x15;
const GET_HELD: u8 = 0x25;
const INIT: u8 = 0x01;
const RESP: u8 = 0x02;

/// In these runs every packet takes 1 ms, so a session is its initiator's 2 ms after
/// the INIT that made it, and its age counts from then.
const UP: u64 = 2;

/// And its initiator holds it from the first packet that authenticates on it, 4 ms
/// after the INIT (the responder holds it from the CONF, at 3 ms): until then the
/// initiator's handshake is not done.
const HELD: u64 = 4;

/// Row N85's world to `end`: a member M (A) and a hub H (B) hold a pair key and a normal
/// session M initiated at 0 s; no notice against M is in force at H. At 5 s M learns of
/// the notice against it and starts a handshake with H. With `notice_on_the_session`
/// M first sends H a `SUSPENSION` on the session of 0 s, and H acts on it the moment it
/// is delivered, before it answers the handshake (the row); without, H learns of the
/// notice by itself at 5 s and M sends nothing on the session of 0 s.
fn n85_world(name: &str, notice_on_the_session: bool, more: &[(When, bool, Do)], end: u64) -> Sim {
    n85_world_with(name, notice_on_the_session, more, everything_arrives, end)
}

/// The same, with what becomes of each datagram given.
fn n85_world_with(
    name: &str,
    notice_on_the_session: bool,
    more: &[(When, bool, Do)],
    fate: Fate,
    end: u64,
) -> Sim {
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), A, Do::Suspended(true)),
    ];
    if notice_on_the_session {
        hands.push((When::At(5_000), A, Do::SendControl(SUSPENSION)));
    } else {
        hands.push((When::At(5_000), B, Do::Suspend));
    }
    hands.push((When::At(5_000), A, Do::Connect));
    hands.extend(more.iter().copied());
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_with(
        true,
        &sim.shared,
        true,
        false,
        key_made_of(start_key("n85-dead-once"), 0),
    );
    sim.b = machine_with(
        false,
        &sim.shared,
        true,
        false,
        key_made_of(start_key("n85-dead-once"), 0),
    );
    sim.acts_on = Some((B, SUSPENSION));
    sim.free = Some(fate);
    sim.run(end);
    sim
}

/// Runs a world to the end of each stage, each a run of its own from 0, and compares
/// every INIT that A has sent by then. Returns the last run. (A machine that starts a
/// handshake as each one completes fails the first stage after a few hundred
/// handshakes; in one whole run it would make tens of thousands before the comparison.)
fn staged(name: &str, world: impl Fn(u64) -> Sim, stages: &[(u64, &[u64])]) -> Sim {
    let mut last = None;
    for (end, inits) in stages {
        let sim = world(*end);
        assert_eq!(
            sent_at(&sim, A, INIT),
            *inits,
            "{name}: the instants of A's INITs in a run to {end} ms"
        );
        last = Some(sim);
    }
    last.expect("a stage")
}

/// The one control-only session a machine holds at `t`.
fn control_only_at(sim: &Sim, by_a: bool, t: u64, name: &str) -> u32 {
    let held = &held_at(sim, t)[usize::from(!by_a)];
    let found: Vec<u32> = held
        .iter()
        .filter(|(_, kind)| *kind == Kind::ControlOnly)
        .map(|(x, _)| *x)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "{name}: one control-only session at {t} ms: {held:x?}"
    );
    found[0]
}

/// One run of N85's record (`spec/vectors/n85-dead-once.json`), as this driver's world
/// with or without the `GET_HELD` of 60 s gives it: M's INITs at every stage, every
/// datagram M sent, H's RESPs, each end's sessions (index, kind, the instant
/// Established there), each erasure the record's lines name, and the record's own
/// looks at what each end holds. Returns the last stage's run. NOT compared: what H
/// sent beside its RESPs, which the record does not list.
fn n85_on_the_record(name: &str, run: &Json, more: &[(When, bool, Do)]) -> Sim {
    let inits: Vec<u64> = run
        .get("M's INITs to H (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    let sim = staged(
        name,
        |end| n85_world(name, true, more, end),
        &[
            (21_000, by(&inits, 21_000)),
            (51_000, by(&inits, 51_000)),
            (121_000, by(&inits, 121_000)),
            (249_500, &inits[..]),
        ],
    );
    assert_eq!(
        all_sent_at(&sim, A, 0, 0),
        rows_at(run.get("what M sent H (t, what)"), |_| true),
        "{name}: every datagram M sent"
    );
    let answers: Vec<u64> = run
        .get("H's answers (RESP, t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(sent_at(&sim, B, RESP), answers, "{name}: H's RESPs");
    for (who, by_a) in [("M", A), ("H", B)] {
        check_sessions(
            &sim,
            name,
            by_a,
            0,
            (
                run.get(&format!(
                    "{who}'s sessions (index, kind, Established at, erased by the end, role, \
                     keys derived at)"
                )),
                2,
            ),
            None,
        );
        // The record's lines name some erasures, not all (a control-only session that
        // the next one replaces has no line): each one named is at its instant.
        let mut named = 0;
        for line in run.get(&format!("{who}'s lines")).list() {
            let line = line.text();
            if line.contains("erased") {
                named += 1;
                assert_eq!(
                    erased_at(&sim, by_a, erased_session(line)),
                    [line_at(line)],
                    "{name}: {who}'s erasure: {line}"
                );
            }
        }
        assert_eq!(named, 1, "{name}: the erasure {who}'s lines name");
    }
    let Json::Object(looks) =
        run.get("the sessions each end holds (live: index, kind, Established at)")
    else {
        panic!("{name}: the record's looks");
    };
    assert!(!looks.is_empty(), "{name}: the record's looks");
    for (t, look) in looks {
        let t = ms(&Json::Number(t.clone()));
        for (who, at) in [("M", 0), ("H", 1)] {
            let mut recorded: Vec<(u32, Kind)> = look
                .get(who)
                .list()
                .iter()
                .map(Json::list)
                .map(|row| (index(&row[0]), kind(&row[1])))
                .collect();
            let mut held = held_at(&sim, t)[at].clone();
            recorded.sort_by_key(|(x, _)| *x);
            held.sort_by_key(|(x, _)| *x);
            assert_eq!(held, recorded, "{name}: what {who} holds at {t} ms");
        }
        let current = match look.get("M's current") {
            Json::Null => None,
            j => Some(index(j)),
        };
        assert_eq!(
            placed_at(&sim, A, t, Slot::Current),
            current,
            "{name}: M's current session at {t} ms"
        );
    }
    sim
}

/// N85 (draft 82), on the reference's record, its run (b): `DEAD_AFTER` fires once for a
/// run of unanswered sends. M's notice went on its session of 0 s at 5 s and H erased
/// its end, so the session is dead at 20 s and M handshakes; H answers with the door, a
/// control-only session, which replaces none: the session of 0 s is still current and
/// still dead. M starts no further handshake for it (none at 35 s, none at 50 s, and
/// none as each completes), the `GET_HELD` of 60 s goes on the control-only session and
/// starts no 15 s, and `REKEY_AFTER` has M renew the session of 0 s once, when it is
/// 120 s old (120.002 s: its age counts from its keys, draft 84). It is erased when it
/// is 180 s old, and the control-only session that renewal made is renewed when it is
/// itself 120 s old (240.004 s). Each of those instants is the record's.
/// Mutations caught: "DEAD_AFTER fires again after a handshake that gave a control-only
/// session", "the run is over at any control-only session, dead or not", "the deadline
/// of a run that is over is still given", "REKEY_AFTER renews a session at every
/// instant", "the deadline of a session renewed once is still given".
#[test]
fn n85_dead_after_fires_once_for_a_dead_session_behind_the_door() {
    let name = "N85";
    let run = recorded_run("n85-dead-once", "N85", "(b) a GET_HELD at 60 s");
    let sim = n85_on_the_record(
        name,
        &run,
        &[(When::At(60_000), A, Do::SendControl(GET_HELD))],
    );
    let first = held_at(&sim, 4_999);
    assert_eq!(
        first[0].len(),
        1,
        "{name}: M's session of 0 s: {:x?}",
        first[0]
    );
    assert_eq!(
        first[1].len(),
        1,
        "{name}: H's session of 0 s: {:x?}",
        first[1]
    );
    let (m0, h0) = (first[0][0].0, first[1][0].0);
    assert_eq!(first[0][0].1, Kind::Normal, "{name}: M's session of 0 s");
    // M's session of 0 s is its current session until it is 180 s old, and is erased
    // then; every other session M holds from 5 s is control-only, one at a time.
    let erased = erased_at(&sim, A, m0);
    assert_eq!(
        erased.len(),
        1,
        "{name}: M's session of 0 s is erased once, by REJECT_AFTER (the record's line)"
    );
    for (t, placed) in &sim.placed {
        if *t >= HELD && *t < erased[0] {
            assert!(
                placed[0].contains(&(Slot::Current, m0)),
                "{name}: at {t} ms M's current session is the one of 0 s: {:x?}",
                placed[0]
            );
        }
    }
    for (t, held) in &sim.held {
        if *t >= 5_000 + HELD {
            let others: Vec<&(u32, Kind)> = held[0].iter().filter(|(x, _)| *x != m0).collect();
            assert!(
                others.len() == 1 && others[0].1 == Kind::ControlOnly,
                "{name}: at {t} ms M holds one control-only session beside: {:x?}",
                held[0]
            );
            assert!(
                held[1].len() == 1 && held[1][0].1 == Kind::ControlOnly,
                "{name}: at {t} ms H holds the door and nothing else: {:x?}",
                held[1]
            );
        }
    }
    // The control-only session of 20 s takes the place of the one of 5 s.
    let of_5 = control_only_at(&sim, A, 19_999, name);
    let of_20 = control_only_at(&sim, A, 20_000 + HELD, name);
    assert_ne!(of_5, of_20, "{name}: the session of 20 s is a new one");
    assert_eq!(
        control_only_at(&sim, A, 119_999, name),
        of_20,
        "{name}: M holds the control-only session of 20 s until the renewal"
    );
    // M sends nothing more on the session of 0 s: the notice of 5 s is the last.
    let on_the_dead_one: Vec<u64> = sim
        .wire
        .iter()
        .filter(|w| w.1 == A && w.2 == TRANSPORT && w.3 == h0 && w.0 >= 5_000)
        .map(|w| w.0)
        .collect();
    assert_eq!(
        on_the_dead_one,
        [5_000],
        "{name}: M's packets on the session of 0 s from 5 s"
    );
    // (b) the GET_HELD goes on the control-only session and H's door delivers it, at
    // the record's instant and on the session the record names.
    let hubs_door = control_only_at(&sim, B, 60_000, name);
    let taken: Vec<(u64, bool, u8, u32)> = run
        .get("GET_HELD taken at H (t, on)")
        .list()
        .iter()
        .map(Json::list)
        .map(|row| (ms(&row[0]), B, GET_HELD, index(&row[1])))
        .collect();
    assert_eq!(
        taken.len(),
        1,
        "{name}: the record's GET_HELD is taken once"
    );
    assert_eq!(
        taken[0].3, hubs_door,
        "{name}: on the session of 20 s, H's door"
    );
    let got: Vec<(u64, bool, u8, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.2 == GET_HELD)
        .copied()
        .collect();
    assert_eq!(
        got, taken,
        "{name}: the GET_HELD of 60 s is delivered at H on the session of 20 s"
    );
}

/// N85 on the reference's record, its run (a): the same world with no `GET_HELD`. M's
/// INITs, every datagram it sent, H's RESPs, the sessions and the record's looks are
/// the record's, and nothing is delivered at H's door.
#[test]
fn n85_a_the_references_run_with_no_get_held() {
    let name = "N85 (a)";
    let run = recorded_run("n85-dead-once", "N85", "(a)");
    assert!(
        run.get("GET_HELD taken at H (t, on)").list().is_empty(),
        "{name}: the record's run has no GET_HELD"
    );
    let sim = n85_on_the_record(name, &run, &[]);
    assert!(
        sim.control_on.iter().all(|c| c.2 != GET_HELD),
        "{name}: no GET_HELD is delivered"
    );
}

/// §5 (draft 82): `REKEY_AFTER` asks for one handshake for a session. N85's world, but H
/// learns of the notice by itself and M sends nothing on its session of 0 s, so that
/// `DEAD_AFTER` plays no part: when the session of 0 s is 120 s old M renews it once; the
/// hub answers with the door, the session of 0 s stays current, and M starts no other
/// handshake for it; it is erased when it is 180 s old.
/// Mutations caught: "REKEY_AFTER renews a session at every instant", "the deadline of
/// a session renewed once is still given".
#[test]
fn rekey_after_renews_a_session_once_when_the_renewal_gives_a_control_only_session() {
    let name = "REKEY_AFTER behind the door";
    let rekey = 120_000 + UP;
    let again = rekey + UP + 120_000;
    let sim = staged(
        name,
        |end| n85_world(name, false, &[], end),
        &[
            (121_000, &[0, 5_000, rekey]),
            (241_000, &[0, 5_000, rekey, again]),
        ],
    );
    let m0 = held_at(&sim, 4_999)[0][0].0;
    assert_eq!(
        erased_at(&sim, A, m0),
        [UP + 180_000],
        "{name}: the session of 0 s ends at its REJECT_AFTER"
    );
    let answers = sent_at(&sim, B, RESP);
    assert_eq!(
        answers,
        [1, 5_001, rekey + 1, again + 1],
        "{name}: every handshake H answers"
    );
}

/// Nothing M sends from 120 s until 125.5 s arrives: the handshake `REKEY_AFTER` starts
/// when the session of 0 s is 120 s old is given up.
fn m_is_unheard_from_120_to_125_5_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (!(from_a && (120_000..125_500).contains(&now))).then_some(0)
}

/// Nothing M sends from 40 s until 45.5 s arrives: a handshake started at 40 s is given
/// up.
fn m_is_unheard_from_40_to_45_5_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (!(from_a && (40_000..45_500).contains(&now))).then_some(0)
}

/// §9.1: a give-up owes a `DEAD_AFTER` attempt only while the run
/// is not over. N85's world, where the run of M's dead session of 0 s ended with the
/// control-only session of 20 s. **(a)** The handshake `REKEY_AFTER` starts when that
/// session is 120 s old is lost and given up 5 s later. One handshake starts when the
/// back-off's first wait is over, `REKEY_AFTER`'s own, and no second for `DEAD_AFTER`;
/// it is answered with the door and M starts no other for that session. **(b)** A
/// handshake M starts by hand at 40 s is lost and given up at 45 s. No handshake
/// follows it: the session is current and dead, but nothing is owed for `DEAD_AFTER`,
/// and M's next INIT is `REKEY_AFTER`'s.
///
/// This is (a). In this crate (a) alone cannot tell the rule from its opposite: the
/// handshake that follows the give-up completes with a control-only session, which
/// marks the session renewed whatever started the handshake, so one INIT follows under
/// either. (b) can, and the mutation is caught there.
#[test]
fn n88_a_rekey_afters_handshake_given_up_after_the_run_is_over_is_tried_once_more() {
    let name = "N88 (a)";
    let rekey = 120_000 + UP;
    let world = |end| n85_world_with(name, true, &[], m_is_unheard_from_120_to_125_5_s, end);
    let lost = [0, 5_000, 20_000, rekey, rekey + 1_000, rekey + 3_000];
    let before = world(rekey + 5_999);
    assert_eq!(
        sent_at(&before, A, INIT),
        lost,
        "{name}: M's INITs before the wait is over"
    );
    let sim = world(181_000);
    let inits = sent_at(&sim, A, INIT);
    assert_eq!(inits[..inits.len().min(6)], lost, "{name}: {inits:?}");
    assert_eq!(
        inits.len(),
        7,
        "{name}: one handshake more, not two: {inits:?}"
    );
    let next = inits[6];
    assert!(
        (rekey + 6_000..=rekey + 6_250).contains(&next),
        "{name}: 1 s to 1.25 s after the give-up: {next}"
    );
    assert_eq!(
        sent_at(&sim, B, RESP),
        [1, 5_001, 20_001, next + 1],
        "{name}: every handshake H answers"
    );
    let m0 = held_at(&sim, 4_999)[0][0].0;
    assert_eq!(
        erased_at(&sim, A, m0),
        [UP + 180_000],
        "{name}: the session of 0 s ends at its REJECT_AFTER"
    );
}

/// N88 (b), see (a)'s words: a handshake by hand at 40 s is lost and given up at 45 s,
/// after the run is over. No handshake follows it.
/// Mutation caught: "a give-up owes a DEAD_AFTER attempt though the run is over".
#[test]
fn n88_b_a_handshake_by_hand_given_up_after_the_run_is_over_is_followed_by_none() {
    let name = "N88 (b)";
    let rekey = 120_000 + UP;
    let more = [(When::At(40_000), A, Do::Connect)];
    let world = |end| n85_world_with(name, true, &more, m_is_unheard_from_40_to_45_5_s, end);
    let by_hand = [0, 5_000, 20_000, 40_000, 41_000, 43_000];
    let mut renewed = by_hand.to_vec();
    renewed.push(rekey);
    let sim = staged(
        name,
        world,
        &[(60_000, &by_hand), (119_000, &by_hand), (121_000, &renewed)],
    );
    assert_eq!(
        sent_at(&sim, B, RESP),
        [1, 5_001, 20_001, rekey + 1],
        "{name}: every handshake H answers"
    );
}

/// What becomes of each datagram in the two-member runs below: B's are lost from 6 s
/// until 21 s, so A's frame of 6 s is never answered on the session of 0 s.
fn b_is_silent_from_6_to_21_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || !(6_000..21_000).contains(&now)).then_some(0)
}

/// Two members A and B with a pair key and a normal session A initiated at 0 s. At 5 s
/// A's OWN lease for B goes out, so any session a handshake gives A from then is
/// control-only at A (a session's kind is per end; it is normal at B, whose lease
/// holds).
fn lease_out_world(name: &str, more: &[(When, bool, Do)], fate: Fate, end: u64) -> Sim {
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(5_000), A, Do::Lease(true)),
    ];
    hands.extend(more.iter().copied());
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, false, false, key_made(0));
    sim.free = Some(fate);
    sim.run(end);
    sim
}

/// §5 (draft 82), between two members: A's own lease for B is out, and a `HEAD` A sends
/// at 6 s on its session of 0 s is never answered. At 21 s `DEAD_AFTER` has A handshake;
/// the session is control-only at A and replaces none, and A starts no other: its INITs
/// are those of 0 s and 21 s. The `HEAD`s A is given at 30 s and 31 s go on the
/// control-only session (made last, §5), so nothing more is sent on the dead session
/// and no new run begins.
/// Mutation caught: "DEAD_AFTER fires again after a handshake that gave a control-only
/// session".
#[test]
fn dead_after_fires_once_at_a_machine_whose_own_lease_for_the_peer_is_out() {
    let name = "DEAD_AFTER with this machine's lease out";
    let more = [
        (When::At(6_000), A, Do::SendControl(0x10)),
        (When::At(30_000), A, Do::SendControl(0x10)),
        (When::At(31_000), A, Do::SendControl(0x10)),
    ];
    let sim = staged(
        name,
        |end| lease_out_world(name, &more, b_is_silent_from_6_to_21_s, end),
        &[(21_100, &[0, 21_000]), (100_000, &[0, 21_000])],
    );
    assert_eq!(
        sent_at(&sim, B, RESP),
        [1, 21_001],
        "{name}: every handshake B answers"
    );
    let a0 = held_at(&sim, 4_999)[0][0].0;
    let a21 = control_only_at(&sim, A, 21_000 + HELD, name);
    let at_end = &held_at(&sim, 100_000)[0];
    assert!(
        at_end.contains(&(a0, Kind::Normal)) && at_end.contains(&(a21, Kind::ControlOnly)),
        "{name}: A holds the session of 0 s and the control-only session of 21 s: {at_end:x?}"
    );
    // B's session of 21 s is the one A's later frames arrive on.
    let b21 = sim
        .placed
        .iter()
        .rev()
        .find(|(t, _)| *t <= 30_000)
        .and_then(|(_, placed)| placed[1].iter().find(|(slot, _)| *slot == Slot::Current))
        .expect("B's current session at 30 s")
        .1;
    let later: Vec<(u64, bool, u8, u32)> = sim
        .control_on
        .iter()
        .filter(|c| c.0 >= 30_000)
        .copied()
        .collect();
    assert_eq!(
        later,
        [(30_001, B, 0x10, b21), (31_001, B, 0x10, b21)],
        "{name}: A's frames of 30 s and 31 s go on the session of 21 s"
    );
}

/// What becomes of each datagram in the run below: B's are lost from 6 s until 21 s (so
/// A's frame of 6 s is never answered), and A's from 21 s until 25 s (so the handshake
/// `DEAD_AFTER` starts at 21 s is given up at 26 s).
fn then_a_is_unheard_from_21_to_25_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    let lost = if from_a {
        (21_000..25_000).contains(&now)
    } else {
        (6_000..21_000).contains(&now)
    };
    (!lost).then_some(0)
}

/// N86 (a) (draft 83): the world of the test below with no handshake of B's. A's own
/// lease for B is out and its `HEAD` of 6 s is never answered, so at 21 s `DEAD_AFTER`
/// has A send an INIT; it and its resends of 22 s and 24 s are lost and the attempt is
/// given up at 26 s (§9.1). So A sends no INIT from then until the back-off's first
/// wait is over, and its next is between 27 s and 27.25 s; it is answered, the session
/// is control-only at A and normal at B, and A starts no other: the run is over.
/// Mutations caught: "N86 (a): the next attempt does not wait after a give-up",
/// "DEAD_AFTER fires again after a handshake that gave a control-only session".
#[test]
fn n86_a_after_a_give_up_dead_after_s_handshake_comes_after_the_back_offs_first_wait() {
    let name = "N86 (a)";
    let more = [(When::At(6_000), A, Do::SendControl(0x10))];
    let world = |end| lease_out_world(name, &more, then_a_is_unheard_from_21_to_25_s, end);
    // The give-up: one attempt and its two resends, and nothing more before 27 s.
    let before = world(26_999);
    assert_eq!(
        sent_at(&before, A, INIT),
        [0, 21_000, 22_000, 24_000],
        "{name}: A's INITs in a run to 26999 ms"
    );
    let sim = world(60_000);
    let inits = sent_at(&sim, A, INIT);
    assert_eq!(
        inits[..inits.len().min(4)],
        [0, 21_000, 22_000, 24_000],
        "{name}: A's INITs: {inits:?}"
    );
    assert_eq!(
        inits.len(),
        5,
        "{name}: A starts one more and no other: {inits:?}"
    );
    let next = inits[4];
    assert!(
        (27_000..=27_250).contains(&next),
        "{name}: the next INIT comes 1 s to 1.25 s after the give-up of 26 s: {next}"
    );
    assert_eq!(sent_at(&sim, B, INIT), [0u64; 0], "{name}: B's INITs");
    assert_eq!(
        sent_at(&sim, B, RESP),
        [1, next + 1],
        "{name}: every handshake B answers"
    );
    let a0 = held_at(&sim, 4_999)[0][0].0;
    let own = control_only_at(&sim, A, next + HELD, name);
    let at_end = &held_at(&sim, 60_000)[0];
    assert!(
        at_end.contains(&(a0, Kind::Normal)) && at_end.contains(&(own, Kind::ControlOnly)),
        "{name}: A holds the session of 0 s and its control-only session: {at_end:x?}"
    );
    // At B, whose lease for A holds, the session that handshake made is normal.
    let b_before = &held_at(&sim, 20_000)[1];
    let b_new: Vec<&(u32, Kind)> = held_at(&sim, next + HELD)[1]
        .iter()
        .filter(|h| !b_before.contains(h))
        .collect();
    assert!(
        b_new.len() == 1 && b_new[0].1 == Kind::Normal,
        "{name}: B's new session is one, and normal: {b_new:x?}"
    );
}

/// N86 (b) (draft 83): the handshake `DEAD_AFTER` starts is over when IT gives a normal
/// or a control-only session (§5, draft 82); a control-only session that the PEER's
/// handshake gives leaves it owed. A's own lease for B is out and its `HEAD` of 6 s is never answered, so at
/// 21 s A handshakes; its INIT and the resends of 22 s and 24 s are lost, and it gives
/// up at 26 s and waits (§9.1). At 26.2 s B starts a handshake and it completes: a
/// control-only session at A, at 26.203 s. The peer is there, so the back-off starts
/// from nothing and A's own handshake, still owed, starts in that instant; it gives A a
/// control-only session in its turn, and that ends the run: A starts no other.
/// Mutations caught: "N86 (b): a control-only session the peer's handshake gave ends
/// the run",
/// "DEAD_AFTER fires again after a handshake that gave a control-only session".
#[test]
fn a_control_only_session_the_peers_handshake_gave_leaves_this_machines_own_owed() {
    let name = "DEAD_AFTER and a control-only session the peer's handshake gave";
    let more = [
        (When::At(6_000), A, Do::SendControl(0x10)),
        (When::At(26_200), B, Do::Connect),
    ];
    // B's INIT of 26.2 s reaches A at 26.201 s, A's RESP reaches B at 26.202 s, and
    // B's CONF makes the session A's at 26.203 s.
    let theirs = 26_200 + 3;
    let inits: [u64; 5] = [0, 21_000, 22_000, 24_000, theirs];
    let sim = staged(
        name,
        |end| lease_out_world(name, &more, then_a_is_unheard_from_21_to_25_s, end),
        &[(27_000, &inits), (60_000, &inits)],
    );
    assert_eq!(sent_at(&sim, B, INIT), [26_200], "{name}: B's INITs");
    // The session B's handshake gave is control-only at A, and the one A's own
    // handshake gave took its place.
    let from_b = control_only_at(&sim, A, theirs, name);
    let own = control_only_at(&sim, A, theirs + HELD, name);
    assert_ne!(
        from_b, own,
        "{name}: A's own handshake made a new control-only session"
    );
    let a0 = held_at(&sim, 4_999)[0][0].0;
    let at_end = &held_at(&sim, 60_000)[0];
    assert!(
        at_end.contains(&(a0, Kind::Normal)) && at_end.contains(&(own, Kind::ControlOnly)),
        "{name}: A holds the session of 0 s and its own control-only session: {at_end:x?}"
    );
    // Draft 94 (§5 `KEEP_PREVIOUS`): at B the session of 0 s is one the peer initiated,
    // replaced as current by B's own of 26.2 s, and A, whose sessions with B are
    // control-only from 5 s, sends nothing non-empty on a normal session newer than it.
    // B holds it to the end. (Before draft 94 B erased it 10 s after it became previous.)
    let b0 = held_at(&sim, 4_999)[1][0].0;
    let at_end = &held_at(&sim, 60_000)[1];
    assert!(
        at_end.contains(&(b0, Kind::Normal)),
        "{name}: B still holds the session of 0 s at 60 s: {at_end:x?}"
    );
}

/// The control beside the test above: the same two members, A's lease out at 5 s, and
/// nothing given to A to send. A starts no handshake: its only INIT is the one of 0 s.
/// (This held before draft 82 too: with nothing sent no session is dead.)
#[test]
fn with_its_lease_out_and_nothing_to_send_a_machine_starts_no_handshake() {
    let name = "a lease out and nothing sent";
    let sim = lease_out_world(name, &[], everything_arrives, 119_000);
    assert_eq!(sent_at(&sim, A, INIT), [0], "{name}: A's INITs to 119 s");
    assert_eq!(sent_at(&sim, B, INIT), [] as [u64; 0], "{name}: B's INITs");
}

/// §5 (draft 82), the clause "until a new run, which only a non-empty packet sent on it
/// after that handshake was over begins: 15 s from that packet". No rule of K5P sends
/// on the dead session once a control-only session was made after it, so the frame is
/// put there by hand: N85's world, and at 40 s a `GET_HELD` on each session M holds.
/// The one on the session of 0 s begins a new run: one more handshake at 55 s, and no
/// other after it.
/// Mutations caught: "DEAD_AFTER fires again after a handshake that gave a control-only
/// session", "a run that is over never begins again".
#[cfg(feature = "test-hooks")]
#[test]
fn a_frame_put_on_the_dead_session_after_the_handshake_was_over_begins_one_new_run() {
    let name = "a new run on the dead session";
    let more = [(
        When::At(40_000),
        A,
        Do::SendControlOnHeldBefore(40_000, GET_HELD),
    )];
    let sim = staged(
        name,
        |end| n85_world(name, true, &more, end),
        &[
            (21_000, &[0, 5_000, 20_000]),
            (54_999, &[0, 5_000, 20_000]),
            (100_000, &[0, 5_000, 20_000, 55_000]),
        ],
    );
    let h0 = held_at(&sim, 4_999)[1][0].0;
    let on_the_dead_one: Vec<u64> = sim
        .wire
        .iter()
        .filter(|w| w.1 == A && w.2 == TRANSPORT && w.3 == h0 && w.0 >= 5_000)
        .map(|w| w.0)
        .collect();
    assert_eq!(
        on_the_dead_one,
        [5_000, 40_000],
        "{name}: M's packets on the session of 0 s from 5 s"
    );
}

// ---- N93 (K5P draft 91): a handshake that a normal session has overtaken. Each case by
// ---- this crate's own reading of the row, then all four on the reference's record ----

/// What R (B) sends before 100 ms is lost.
fn r_is_unheard_before_100_ms(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || now >= 100).then_some(0)
}

/// What O (A) sends before 100 ms is lost.
fn o_is_unheard_before_100_ms(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (!from_a || now >= 100).then_some(0)
}

/// O's RESP of 1 ms is 5 ms late.
fn os_resp_of_1_ms_is_5_ms_late(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    Some(if from_a && now == 1 { 5 } else { 0 })
}

/// O's ACK of 3 ms is 20 ms late.
fn os_ack_of_3_ms_is_20_ms_late(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    Some(if from_a && now == 3 { 20 } else { 0 })
}

/// R's INIT of 0 s and its resends at 1 s and 3 s are lost; everything else arrives.
fn rs_init_never_arrives(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || ![0, 1_000, 3_000].contains(&now)).then_some(0)
}

/// N93's world to `end`: O (A) and R (B, the smaller `peer_id`), 1 ms each way, with no
/// session; with the pair key `keys`, young at both, or with none.
fn n93_world(
    name: &str,
    keys: Option<[u8; 32]>,
    hands: Vec<(When, bool, Do)>,
    fate: Fate,
    end: u64,
) -> Sim {
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    let store = || match keys {
        Some(key) => key_made_of(key, 0),
        None => KeyStore::default(),
    };
    sim.a = machine_with(true, &sim.shared, false, false, store());
    sim.b = machine_with(false, &sim.shared, false, false, store());
    let refresher = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").refresher;
    assert!(
        refresher(&sim.b) && !refresher(&sim.a),
        "{name}: B is R and A is O"
    );
    sim.free = Some(fate);
    sim.run(end);
    sim
}

/// The kinds of the sessions a machine held at the end of the last instant at or
/// before `t`.
fn kinds_at(sim: &Sim, by_a: bool, t: u64) -> Vec<Kind> {
    held_at(sim, t)[usize::from(!by_a)]
        .iter()
        .map(|(_, kind)| *kind)
        .collect()
}

/// That neither machine sends anything from `from` on, and that each holds one normal
/// session and nothing else at every instant from then.
fn quiet_on_one_normal_session(sim: &Sim, name: &str, from: u64) {
    for by_a in [A, B] {
        assert_eq!(
            all_sent_at(sim, by_a, from, 0),
            [0u64; 0],
            "{name}: nothing is sent from {from} ms on (A? {by_a}): no INIT, no cookie \
             request, no PK_PING"
        );
        for (t, held) in sim.held.iter().filter(|(t, _)| *t >= from) {
            let kinds: Vec<Kind> = held[usize::from(!by_a)].iter().map(|h| h.1).collect();
            assert_eq!(
                kinds,
                [Kind::Normal],
                "{name}: at {t} ms the one normal session and no restricted one (A? {by_a})"
            );
        }
    }
}

/// N93 (a): R's first attempt (its INIT of 0 s names no key, and is lost) is overtaken:
/// O's INIT of 100 ms makes the restricted session, the exchange commits on it, and O's
/// handshake of 106 ms gives a normal session, Established at R at 109 ms and at O at
/// 110 ms. At 109 ms R erases its handshake of 0 s though its `peer_id` is the smaller:
/// no INIT and no cookie request at 1 s, nothing at 3 s, no restricted session after
/// 110 ms, no `PK_PING`, and one index in use at each end.
/// Mutations caught: "a handshake a normal session overtook is kept by the smaller
/// peer_id", "the index of the erased handshake stays in use".
#[test]
fn n93_a_the_refreshers_lost_first_attempt_is_erased_when_the_normal_session_comes() {
    let name = "N93 (a)";
    let hands = vec![(When::At(0), B, Do::Want), (When::At(100), A, Do::Want)];
    let sim = n93_world(name, None, hands, r_is_unheard_before_100_ms, 10_000);
    assert_eq!(
        sent_at(&sim, B, INIT),
        [0],
        "{name}: R's INITs: none at 1 s or 3 s"
    );
    assert!(
        sent_at(&sim, B, COOKIE_REQUEST).is_empty(),
        "{name}: no cookie request"
    );
    assert_eq!(sent_at(&sim, A, INIT), [100, 106], "{name}: O's INITs");
    assert_eq!(
        kinds_at(&sim, B, 108),
        [Kind::Restricted],
        "{name}: R at 108 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 109),
        [Kind::Normal],
        "{name}: R at 109 ms"
    );
    assert_eq!(
        kinds_at(&sim, A, 109),
        [Kind::Restricted],
        "{name}: O at 109 ms"
    );
    assert_eq!(
        kinds_at(&sim, A, 110),
        [Kind::Normal],
        "{name}: O at 110 ms"
    );
    quiet_on_one_normal_session(&sim, name, 110);
    assert_eq!(
        (sim.a.endpoint.indexes(), sim.b.endpoint.indexes()),
        (1, 1),
        "{name}: one session each, one index in use each"
    );
    assert_eq!(
        sim.b.endpoint.wants(&sim.b.peer),
        Some(false),
        "{name}: R's want is met"
    );
}

/// N93 (b): as (a), and R is made to start a handshake by hand at 500 ms. It is taken
/// (R's handshake of 0 s is gone): R's INIT of 500 ms names the new key, O answers it
/// with a normal session, Established at O at 503 ms and at R at 504 ms.
/// Mutation caught: "a handshake a normal session overtook is kept by the smaller
/// peer_id" (the start by hand is refused, and the INIT of 0 s is resent at 1 s).
#[test]
fn n93_b_a_start_by_hand_after_the_erasure_is_taken_and_names_the_new_key() {
    let name = "N93 (b)";
    let hands = vec![
        (When::At(0), B, Do::Want),
        (When::At(100), A, Do::Want),
        (When::At(500), B, Do::Connect),
    ];
    let sim = n93_world(name, None, hands, r_is_unheard_before_100_ms, 10_000);
    assert_eq!(sent_at(&sim, B, INIT), [0, 500], "{name}: R's INITs");
    assert_eq!(
        sent_at(&sim, A, RESP),
        [501],
        "{name}: O answers the INIT of 500 ms"
    );
    assert_eq!(
        kinds_at(&sim, A, 502),
        [Kind::Normal],
        "{name}: O at 502 ms"
    );
    assert_eq!(
        kinds_at(&sim, A, 503),
        [Kind::Normal, Kind::Normal],
        "{name}: the second normal session at O at 503 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 503),
        [Kind::Normal],
        "{name}: R at 503 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 504),
        [Kind::Normal, Kind::Normal],
        "{name}: and at R at 504 ms"
    );
    for (t, held) in sim.held.iter().filter(|(t, _)| *t >= 110) {
        assert!(
            held.iter().flatten().all(|h| h.1 == Kind::Normal),
            "{name}: no restricted session at {t} ms: {held:x?}"
        );
    }
}

/// N93 (c): the roles the other way. O's first attempt is lost and R's of 100 ms runs
/// the exchange and the normal handshake; O's handshake of 0 s is erased when that
/// session is Established at O at 109 ms. Here the tie-break's row says the same (O's
/// `peer_id` is the greater), so this passes with or without draft 91's row.
#[test]
fn n93_c_with_the_roles_exchanged_the_two_rows_agree() {
    let name = "N93 (c)";
    let hands = vec![(When::At(0), A, Do::Want), (When::At(100), B, Do::Want)];
    let sim = n93_world(name, None, hands, o_is_unheard_before_100_ms, 10_000);
    assert_eq!(
        sent_at(&sim, A, INIT),
        [0],
        "{name}: O's INITs: none at 1 s"
    );
    assert!(
        sent_at(&sim, A, COOKIE_REQUEST).is_empty(),
        "{name}: no cookie request"
    );
    assert_eq!(sent_at(&sim, B, INIT), [100, 106], "{name}: R's INITs");
    assert_eq!(
        kinds_at(&sim, A, 108),
        [Kind::Restricted],
        "{name}: O at 108 ms"
    );
    assert_eq!(
        kinds_at(&sim, A, 109),
        [Kind::Normal],
        "{name}: O at 109 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 109),
        [Kind::Restricted],
        "{name}: R at 109 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 110),
        [Kind::Normal],
        "{name}: R at 110 ms"
    );
    quiet_on_one_normal_session(&sim, name, 110);
}

/// N93 (d), the handshake that is KEPT: R and O hold a pair key and each starts at 0 s;
/// O's RESP is 5 ms late, so R's handshake is in AwaitResp when O's CONF makes a normal
/// session at R at 3 ms. R's INIT names the key R would still name, and R's `peer_id`
/// is the smaller: R keeps it, takes the RESP at 7 ms and sends its CONF, and both
/// sessions stand, the newer current and the older previous.
/// Mutation caught: "it is erased whatever its INIT names".
#[test]
fn n93_d_a_handshake_that_names_the_key_it_would_still_name_is_kept() {
    let name = "N93 (d)";
    let hands = vec![(When::At(0), A, Do::Want), (When::At(0), B, Do::Want)];
    let sim = n93_world(
        name,
        Some([0x77; 32]),
        hands,
        os_resp_of_1_ms_is_5_ms_late,
        10_000,
    );
    assert_eq!(sent_at(&sim, B, INIT), [0], "{name}: R's one INIT");
    assert_eq!(sent_at(&sim, A, CONF), [2], "{name}: O's CONF");
    assert_eq!(kinds_at(&sim, B, 3), [Kind::Normal], "{name}: R at 3 ms");
    assert_eq!(
        sent_at(&sim, B, CONF),
        [7],
        "{name}: R takes the late RESP and sends its CONF: its handshake was kept"
    );
    assert_eq!(
        kinds_at(&sim, A, 8),
        [Kind::Normal, Kind::Normal],
        "{name}: both sessions at O at 8 ms"
    );
    assert_eq!(
        kinds_at(&sim, B, 9),
        [Kind::Normal, Kind::Normal],
        "{name}: both sessions at R at 9 ms"
    );
    let first = held_at(&sim, 3)[1][0].0;
    assert_eq!(
        placed_at(&sim, B, 9, Slot::Previous),
        Some(first),
        "{name}: the older is previous at R"
    );
    assert!(
        placed_at(&sim, B, 9, Slot::Current).is_some_and(|x| x != first),
        "{name}: and the newer current"
    );
}

/// The other half of draft 91's row, which N93 has no case for: an INIT that names a key
/// the machine would no longer name. R and O hold a pair key. R's INIT of 0 s names it
/// and never arrives (nor would its resends). O's handshake of 100 ms makes a normal
/// session (R keeps its own: it names the key R would name). R refreshes the pair key at
/// 200 ms, and the exchange commits on that session. O starts a handshake by hand at
/// 300 ms, which names the new key: when its normal session is Established at R, R's
/// handshake of 0 s names a key R would no longer name, and is erased. R sends no INIT
/// at 1 s or at 3 s.
/// Mutation caught: "only an INIT that names no key is erased".
#[test]
fn a_handshake_whose_init_names_a_key_the_pair_has_left_is_erased() {
    let name = "draft 91, a key left behind";
    let hands = vec![
        (When::At(0), B, Do::Want),
        (When::At(100), A, Do::Want),
        (When::At(200), B, Do::Refresh),
        (When::At(300), A, Do::Connect),
    ];
    let sim = n93_world(name, Some([0x77; 32]), hands, rs_init_never_arrives, 10_000);
    // The id of the key both began with ([`key_made`]'s).
    let old = StoredKey::loaded(&P, Zeroizing::new([0x77; 32])).id;
    let now = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").current;
    assert!(
        now(&sim.a) == now(&sim.b) && now(&sim.b).is_some_and(|id| id != old),
        "{name}: the exchange of 200 ms gave both a new current key"
    );
    assert_eq!(
        sent_at(&sim, A, INIT),
        [100, 300],
        "{name}: O's two handshakes"
    );
    assert_eq!(
        sent_at(&sim, B, INIT),
        [0],
        "{name}: R's handshake of 0 s is erased: no INIT at 1 s or 3 s"
    );
}

/// What draft 91 does NOT change: a handshake that has sent its CONF is finished. Two
/// first contacts cross at 0 s; O's ACK of 3 ms is 20 ms late, so R's own handshake is
/// in AwaitAck when the exchange has committed on the other restricted session and
/// O's handshake has made a normal session at R. R does not erase it: when the ACK
/// arrives the restricted session R initiated is Established beside the normal one.
/// Mutation caught: "a handshake that has sent its CONF is erased too".
#[test]
fn a_handshake_that_has_sent_its_conf_is_finished_as_before() {
    let name = "draft 91, AwaitAck";
    let hands = vec![(When::At(0), A, Do::Want), (When::At(0), B, Do::Want)];
    let sim = n93_world(name, None, hands, os_ack_of_3_ms_is_20_ms_late, 5_000);
    assert_eq!(sent_at(&sim, B, INIT), [0], "{name}: R's one INIT");
    assert_eq!(
        sent_at(&sim, B, CONF),
        [2],
        "{name}: R's CONF: it is in AwaitAck"
    );
    let normal_at = sim
        .held
        .iter()
        .find(|(_, held)| held[1].iter().any(|h| h.1 == Kind::Normal))
        .map(|(t, _)| *t)
        .expect("a normal session at R");
    // The ACK of 3 ms arrives at 24 ms: 1 ms on its way and 20 ms late.
    assert!(
        normal_at < 24,
        "{name}: the normal session is Established at R ({normal_at} ms) before the late ACK"
    );
    assert_eq!(
        kinds_at(&sim, B, 23),
        [Kind::Normal],
        "{name}: at 23 ms R holds the normal session alone"
    );
    let mut kinds = kinds_at(&sim, B, 24);
    kinds.sort_by_key(|k| *k == Kind::Restricted);
    assert_eq!(
        kinds,
        [Kind::Normal, Kind::Restricted],
        "{name}: at 24 ms R holds the restricted session it initiated beside the normal one"
    );
}

/// N93 on the reference's record (`n93-overtaken-handshake`), its four cases, each run
/// to the record's end with the losses and the delay the record marks. Of each machine:
/// every datagram it sends, at the record's instant, with the record's first byte and
/// length (so no INIT at 1 s from a machine whose handshake was erased, and R's CONF of
/// 7 ms in (d), where it is kept); every normal session with the record's index, at the
/// instant the record has it Established, erased by the end or not as the record says,
/// and no other; the restricted sessions alive at the record's probe; the sessions it
/// holds at the end, by index, kind and slot, and one index in use for each; and the
/// pair key it holds at the end, by the record's id. **(d) starts with the pair key the
/// record states** ("input: values made by hand"): the run is given that key, its id by
/// this crate is the id the record states, and each machine holds it at the end.
#[test]
fn n93_on_the_references_record() {
    let cases = the_vector("n93-overtaken-handshake", "N93")
        .get("cases")
        .clone();
    type Run = (&'static str, bool, Vec<(When, bool, Do)>, Fate, u64);
    let runs: Vec<Run> = vec![
        (
            "(a)",
            false,
            vec![(When::At(0), B, Do::Want), (When::At(100), A, Do::Want)],
            r_is_unheard_before_100_ms,
            10_000,
        ),
        (
            "(b)",
            false,
            vec![
                (When::At(0), B, Do::Want),
                (When::At(100), A, Do::Want),
                (When::At(500), B, Do::Connect),
            ],
            r_is_unheard_before_100_ms,
            10_000,
        ),
        (
            "(c)",
            false,
            vec![(When::At(0), A, Do::Want), (When::At(100), B, Do::Want)],
            o_is_unheard_before_100_ms,
            10_000,
        ),
        (
            "(d)",
            true,
            vec![(When::At(0), A, Do::Want), (When::At(0), B, Do::Want)],
            os_resp_of_1_ms_is_5_ms_late,
            1_000,
        ),
    ];
    for (case, keys, hands, fate, end) in runs {
        let run = cases.get(case);
        let name = format!("N93 {case} on the record");
        // (d) starts with a pair key, which the record states with its id: the run
        // starts with that key and no other.
        let start: Option<[u8; 32]> = keys.then(|| {
            stated(
                run,
                "the pair key the two machines hold at the start: current and Idle, made at 0 s (32 bytes)",
            )
        });
        let sim = n93_world(&name, start, hands, fate, end);
        let trace = run.get("trace").list();
        for row in trace {
            let lost = matches!(row.get("lost"), Json::Bool(true));
            assert_eq!(
                fate(row.get("from").text() == "A", ms(row.get("t")), 0).is_none(),
                lost,
                "{name}: whether the record's datagram of {} s is lost",
                row.get("t").text()
            );
        }
        let probe = run.get("probe");
        let probed = ms(probe.get("t"));
        let alive = probe.get("restricted sessions alive (O, R)").list();
        let keys_end = run.get("pair key at the end (O, R)").list();
        // O is A and R is B: the record's lists "(O, R)" are in that order.
        for (n, (by_a, who, role)) in [(A, "A", "O"), (B, "B", "R")].into_iter().enumerate() {
            let m = if by_a { &sim.a } else { &sim.b };
            let want: Vec<(u64, u8, usize)> = trace
                .iter()
                .filter(|row| row.get("from").text() == who)
                .map(|row| {
                    let packet = row.get("packet").bytes();
                    (ms(row.get("t")), packet[0], packet.len())
                })
                .collect();
            let got: Vec<(u64, u8, usize)> = sim
                .all
                .iter()
                .filter(|sent| sent.1 == by_a)
                .map(|sent| (sent.0, sent.2, sent.3))
                .collect();
            assert_eq!(
                got, want,
                "{name}: every datagram {who} sends: its instant, first byte and length"
            );
            let inits = run.get(&format!("handshake datagrams {role} sent (t, what, lost)"));
            assert!(
                inits
                    .list()
                    .iter()
                    .all(|row| row.list()[1].text().starts_with("INIT (handshake ")),
                "{name}: the record lists {role}'s INITs"
            );
            assert_eq!(
                sent_at(&sim, by_a, INIT),
                rows_at(inits, |_| true),
                "{name}: {role}'s INITs, one for each handshake it starts"
            );
            let sessions = run.get(&format!(
                "normal sessions, in the order Established (index, t, erased by the end): {role}"
            ));
            let mut listed = Vec::new();
            for row in sessions.list().iter().map(Json::list) {
                let (x, at) = (index(&row[0]), ms(&row[1]));
                let named = row[0].text();
                listed.push(x);
                assert_eq!(
                    first_held(&sim, by_a, x),
                    Some(at),
                    "{name}: {role}'s session {named} is Established at the record's instant"
                );
                assert!(
                    held_at(&sim, at)[usize::from(!by_a)].contains(&(x, Kind::Normal)),
                    "{name}: {role}'s session {named} is a normal one"
                );
                assert_eq!(
                    !erased_at(&sim, by_a, x).is_empty(),
                    matches!(row[2], Json::Bool(true)),
                    "{name}: whether {role}'s session {named} is erased by the end"
                );
            }
            let mut normal: Vec<u32> = Vec::new();
            for (_, held) in &sim.held {
                for (x, kind) in &held[usize::from(!by_a)] {
                    if *kind == Kind::Normal && !normal.contains(x) {
                        normal.push(*x);
                    }
                }
            }
            assert_eq!(
                normal, listed,
                "{name}: {role}'s normal sessions, in the order Established, and no other"
            );
            let restricted: Vec<u32> = held_at(&sim, probed)[usize::from(!by_a)]
                .iter()
                .filter(|held| held.1 == Kind::Restricted)
                .map(|held| held.0)
                .collect();
            let want: Vec<u32> = alive[n].list().iter().map(index).collect();
            assert_eq!(
                restricted, want,
                "{name}: {role}'s restricted sessions alive at the record's probe"
            );
            let at_end = run.get("sessions at the end").get(who);
            let mut live: Vec<(u32, Kind)> = at_end
                .get("live")
                .list()
                .iter()
                .map(|row| (index(&row.list()[0]), kind(&row.list()[1])))
                .collect();
            let mut held = held_at(&sim, end)[usize::from(!by_a)].clone();
            live.sort_unstable_by_key(|h| h.0);
            held.sort_unstable_by_key(|h| h.0);
            assert_eq!(held, live, "{name}: the sessions {role} holds at the end");
            assert_eq!(
                m.endpoint.indexes(),
                live.len(),
                "{name}: {role} has one index in use for each session and no other"
            );
            assert_eq!(
                placed_at(&sim, by_a, end, Slot::Current),
                Some(index(at_end.get("current"))),
                "{name}: {role}'s current session at the end"
            );
            let previous: Vec<u32> = at_end.get("previous").list().iter().map(index).collect();
            assert!(previous.len() <= 1, "{name}: at most one previous session");
            assert_eq!(
                placed_at(&sim, by_a, end, Slot::Previous),
                previous.first().copied(),
                "{name}: {role}'s previous session at the end"
            );
            for slot in [
                "restricted slot, initiated here",
                "restricted slot, initiated by the peer",
                "control-only slot",
            ] {
                assert!(
                    matches!(at_end.get(slot), Json::Null),
                    "{name}: the record's {slot} is empty at the end"
                );
            }
            let key = m.endpoint.pair_keys(&m.peer).expect("known").current;
            if let Some(start) = start {
                // (d): the id the record states for its starting key is the id this
                // crate gives that key; the record has both ends hold one key at the
                // end, the one their INITs named at 0 s; and it is the starting key.
                let id: [u8; 8] = stated(run, "its pair_key_id (8 bytes)");
                assert_eq!(
                    StoredKey::loaded(&P, Zeroizing::new(start)).id,
                    id,
                    "{name}: the id of the record's starting pair key"
                );
                let named = run
                    .get("handshakes started (t, number, reason, the pair_key_id its INIT names)")
                    .get(role)
                    .list();
                assert_eq!(
                    (named[0].list()[3].text(), keys_end[n].text()),
                    (hex(&id).as_str(), hex(&id).as_str()),
                    "{name}: in the record {role}'s INIT names the starting key, and it holds it at the end"
                );
            }
            assert_eq!(
                key.map(|id| hex(&id)),
                Some(keys_end[n].text().to_string()),
                "{name}: the pair key {role} holds at the end"
            );
        }
    }
}

// ---- K5P draft 94: a crossed pair, an ordinary rekey, a hub's DEAD_AFTER ----

/// How many normal sessions a machine held at the end of the last instant at or
/// before `t`.
fn normal_at(sim: &Sim, by_a: bool, t: u64) -> usize {
    kinds_at(sim, by_a, t)
        .iter()
        .filter(|k| **k == Kind::Normal)
        .count()
}

/// N94 (draft 94, §5 `KEEP_PREVIOUS`): two handshakes that cross, then sparse traffic.
/// A and B hold a pair key and no session; each starts a handshake by hand at 0 s, every
/// packet 10 ms on its way, and sends one control frame at 1 s, at 60 s and at 100 s.
/// Both handshakes complete; each end keeps the session the peer sends on, though it is
/// previous there and quiet for a minute at a time: both ends hold two normal sessions
/// to the end, nothing is dropped, and neither starts a handshake after 0 s. (Without
/// the rule each erases the peer's session at 11.01 s and both start again at 16 s.)
#[test]
fn n94_two_handshakes_cross_and_sparse_traffic_keeps_both_directions() {
    let name = "N94";
    let mut hands = vec![(When::At(0), A, Do::Connect), (When::At(0), B, Do::Connect)];
    for at in [1_000, 60_000, 100_000] {
        hands.push((When::At(at), A, Do::SendControl(0x10)));
        hands.push((When::At(at), B, Do::SendControl(0x10)));
    }
    let mut sim = Sim::new(name, &Json::parse("[]"), 10, hands);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, false, false, key_made(0));
    sim.free = Some(everything_arrives);
    sim.run(115_000);
    for by_a in [A, B] {
        assert_eq!(
            sent_at(&sim, by_a, INIT),
            [0],
            "{name}: one handshake each (A? {by_a}), and none after it"
        );
        for t in [1_000, 11_500, 59_000, 61_000, 99_000, 115_000] {
            assert_eq!(
                normal_at(&sim, by_a, t),
                2,
                "{name}: at {t} ms it holds its own session and the one the peer sends on (A? {by_a})"
            );
        }
    }
    assert_eq!(
        (
            sim.a.endpoint.counters().dropped,
            sim.b.endpoint.counters().dropped
        ),
        (0, 0),
        "{name}: nothing arrives for a session that is gone"
    );
}

/// The rule of N95 (b) (draft 94), in a form that tells it from its absence: the
/// responder renews BY HAND, so that no packet of its own goes on the old session and
/// the peer owes no keepalive there. A initiated `S1` at 0 s, 1 ms a packet; A sends an
/// IP packet each second from 1 s to 119 s and again from 140 s; B starts a handshake by
/// hand at 136 s and sends an IP packet each second from 137 s. At B `S1` is a session
/// the peer initiated, replaced by B's own `S2`: it has no limit until A's packet of
/// 140 s on `S2` reaches B at 140.001 s, and B ends it 10 s after that, at 150.001 s.
/// (Without the rule: 10 s after it became previous, at about 146 s.) At A `S1` is A's
/// own: it ends 10 s after it became previous there, at 146.003 s.
///
/// The row N95 (b) itself, as the reference recorded it, starts B's renewal with an IP
/// packet on `S1`; A's keepalive for that packet reaches `S1` at 146.002 s and holds it
/// to 156.002 s with the rule or without, so that record does not show the rule.
#[test]
fn n95_b_by_hand_the_old_session_waits_for_the_peers_first_data_on_the_new_one() {
    let name = "N95 (b), by hand";
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    for s in (1..=119).chain(140..=155) {
        hands.push((When::At(s * 1_000), A, Do::SendIp));
    }
    hands.push((When::At(136_000), B, Do::Connect));
    for s in 137..=155 {
        hands.push((When::At(s * 1_000), B, Do::SendIp));
    }
    hands.sort_by_key(|(when, _, _)| match when {
        When::At(t) => *t,
        _ => 0,
    });
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_with(true, &sim.shared, false, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, false, false, key_made(0));
    sim.free = Some(everything_arrives);
    sim.run(155_500);
    // S1 by each end's own index for it.
    let (s1_at_a, s1_at_b) = (held_at(&sim, 1_000)[0][0].0, held_at(&sim, 1_000)[1][0].0);
    assert_eq!(sent_at(&sim, B, INIT), [136_000], "{name}: B's handshake");
    assert_eq!(sent_at(&sim, A, INIT), [0], "{name}: A does not renew");
    assert_eq!(
        (erased_at(&sim, A, s1_at_a), erased_at(&sim, B, s1_at_b)),
        (vec![146_003], vec![150_001]),
        "{name}: when each end erased S1"
    );
}

fn a_is_unheard_from_10_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (!from_a || now < 10_000).then_some(0)
}

/// N97, first run (draft 94, §5 `DEAD_AFTER`): at a hub it starts no handshake toward a
/// machine that is not a hub. B is a hub and A a member that initiated their session;
/// from 10 s nothing A sends arrives; B sends A a control frame at 20 s, which nothing
/// answers. B's session is dead at 35 s and B starts no handshake, then or in the 25 s
/// after. (The second run, two hubs, is not here: this harness has one hub.)
#[test]
fn n97_a_hubs_dead_after_starts_no_handshake_toward_a_member() {
    let name = "N97";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(20_000), B, Do::SendControl(0x10)),
    ];
    let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
    sim.a = machine_with(true, &sim.shared, true, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, true, false, key_made(0));
    sim.free = Some(a_is_unheard_from_10_s);
    sim.run(60_000);
    assert_eq!(
        sent_at(&sim, B, INIT),
        [0u64; 0],
        "{name}: the hub starts no handshake"
    );
    assert_eq!(
        normal_at(&sim, B, 60_000),
        1,
        "{name}: it keeps the session"
    );
    // §10 (draft 97): the instant is a timer all the same, once.
    assert_eq!(
        sim.ticks.iter().filter(|t| **t == (35_000, B)).count(),
        1,
        "{name}: the hub has something due at 35 s, once: {:?}",
        sim.ticks
    );
}

/// N97's world where the hub holds a cookie for the member's address, given by hand at
/// 5 s and good to 125 s (§9.1, draft 97; §4.6): when the hub's `DEAD_AFTER` fires at
/// 35 s the cookie is forgotten, though no handshake is started. Two runs of the same
/// world: to the millisecond before 35 s, and to 60 s.
#[cfg(feature = "test-hooks")]
#[test]
fn n97_a_hubs_dead_after_forgets_its_cookies_for_the_member() {
    let name = "N97, a cookie";
    let run = |end: u64| {
        let hands = vec![
            (When::At(0), A, Do::Connect),
            (When::At(5_000), B, Do::HoldCookie(125_000)),
            (When::At(20_000), B, Do::SendControl(0x10)),
        ];
        let mut sim = Sim::new(name, &Json::parse("[]"), 1, hands);
        sim.a = machine_with(true, &sim.shared, true, false, key_made(0));
        sim.b = machine_with(false, &sim.shared, true, false, key_made(0));
        sim.free = Some(a_is_unheard_from_10_s);
        sim.run(end);
        assert_eq!(sent_at(&sim, B, INIT), [0u64; 0], "{name}: no handshake");
        sim.b
            .endpoint
            .held_cookie(&sim.b.peer)
            .map(|(_, until)| until)
    };
    assert_eq!(
        run(34_999),
        Some(125_000),
        "{name}: held until the timer fires"
    );
    assert_eq!(run(60_000), None, "{name}: forgotten when it fires");
}

// ---- The reference's record of N94 to N97 (`n94-n97-keep-previous`) ----

/// One case of the reference's record `n94-n97-keep-previous`, compared with a run of
/// this implementation in the same world.
///
/// **What of the record is compared:** every INIT's instant and sender; at each end,
/// which sessions it ever held (by index), the instant each became Established there,
/// and the instant each was erased ("ends" lines that erase a session), with none
/// erased that the record keeps. **Not compared:** the other packets one by one, the
/// reference's own log lines, and its `DEAD_AFTER` and give-up lines.
fn keep_previous_case(case: &Json, sim: &Sim, name: &str) {
    let mut inits: Vec<(u64, &str)> = sent_at(sim, A, INIT)
        .into_iter()
        .map(|t| (t, "A"))
        .chain(sent_at(sim, B, INIT).into_iter().map(|t| (t, "B")))
        .collect();
    inits.sort_unstable();
    let want: Vec<(u64, &str)> = case
        .get("INITs (t, by)")
        .list()
        .iter()
        .map(|x| (ms(&x.list()[0]), x.list()[1].text()))
        .collect();
    assert_eq!(inits, want, "{name}: every INIT, when and by whom");
    for (by_a, who) in [(A, "A"), (B, "B")] {
        let index_of = |hex: &str| {
            u32::from_le_bytes(unhex(hex).try_into().expect("a session index of 4 bytes"))
        };
        // The record's erasures at this end: (session, when).
        let erased: Vec<(u32, u64)> = case
            .get(&format!("{who}'s ends and DEAD_AFTER (t, what)"))
            .list()
            .iter()
            .filter_map(|line| {
                let what = line.list()[1].text().strip_suffix(" erased")?;
                let index = what.rsplit(' ').next().expect("a session index");
                Some((index_of(index), ms(&line.list()[0])))
            })
            .collect();
        let sessions = case
            .get(&format!(
                "{who}'s sessions (index, kind, role, Established at, previous from, waits, the peer's use of a newer one, erased by the end)"
            ))
            .list();
        let mut theirs: Vec<u32> = Vec::new();
        for session in sessions {
            let row = session.list();
            let index = index_of(row[0].text());
            theirs.push(index);
            assert_eq!(row[1].text(), "normal");
            assert_eq!(
                first_held(sim, by_a, index),
                Some(ms(&row[3])),
                "{name}: when {who} first held session {}",
                row[0].text()
            );
            let want: Vec<u64> = erased
                .iter()
                .filter(|(x, _)| *x == index)
                .map(|(_, t)| *t)
                .collect();
            assert_eq!(
                erased_at(sim, by_a, index),
                want,
                "{name}: when {who} erased session {}",
                row[0].text()
            );
            assert_eq!(
                !want.is_empty(),
                matches!(row[7], Json::Bool(true)),
                "{name}: the record's own two statements of {}'s end agree",
                row[0].text()
            );
        }
        let mut mine: Vec<u32> = sim
            .held
            .iter()
            .flat_map(|(_, held)| held[usize::from(!by_a)].iter().map(|(x, _)| *x))
            .collect();
        mine.sort_unstable();
        mine.dedup();
        theirs.sort_unstable();
        assert_eq!(mine, theirs, "{name}: every session {who} ever held");
    }
}

/// The world of the record's rows: A and B hold a pair key made at 0 s and no session.
fn keep_previous_sim(
    name: &str,
    latency: u64,
    b_is_hub: bool,
    fate: Fate,
    mut hands: Vec<(When, bool, Do)>,
    end: u64,
) -> Sim {
    hands.sort_by_key(|(when, _, _)| match when {
        When::At(t) => *t,
        _ => 0,
    });
    let mut sim = Sim::new(name, &Json::parse("[]"), latency, hands);
    sim.a = machine_with(true, &sim.shared, b_is_hub, false, key_made(0));
    sim.b = machine_with(false, &sim.shared, b_is_hub, false, key_made(0));
    sim.free = Some(fate);
    sim.run(end);
    sim
}

fn keep_previous_vector(id: &str) -> Json {
    let record = vector("n94-n97-keep-previous");
    record
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == id)
        .unwrap_or_else(|| panic!("the record has no vector {id}"))
        .clone()
}

/// N94 on the reference's record: two handshakes that cross, then a control frame each
/// way at 1 s, 60 s and 100 s, every packet 10 ms on its way, to 115 s.
#[test]
fn n94_on_the_references_record() {
    let v = keep_previous_vector("N94");
    let mut hands = vec![(When::At(0), A, Do::Connect), (When::At(0), B, Do::Connect)];
    for at in [1_000, 60_000, 100_000] {
        hands.push((When::At(at), A, Do::SendControl(GET_HELD)));
        hands.push((When::At(at), B, Do::SendControl(GET_HELD)));
    }
    let sim = keep_previous_sim("N94", 10, false, everything_arrives, hands, 115_000);
    keep_previous_case(v.get("observed"), &sim, "N94");
}

/// N95 (a), (b) and (c) on the reference's record: an ordinary rekey still ends the old
/// session, every packet 1 ms on its way, to 170 s.
#[test]
fn n95_on_the_references_record() {
    let v = keep_previous_vector("N95");
    let ip = |by_a: bool, seconds: std::ops::RangeInclusive<u64>| {
        seconds
            .map(move |s| (When::At(s * 1_000), by_a, Do::SendIp))
            .collect::<Vec<_>>()
    };
    for case in ["(a)", "(b)", "(c)"] {
        let mut hands = vec![(When::At(0), A, Do::Connect)];
        match case {
            "(a)" => {
                hands.extend(ip(A, 1..=170));
                hands.extend(ip(B, 1..=170));
            }
            "(b)" => {
                hands.extend(ip(A, 1..=119));
                hands.extend(ip(A, 140..=170));
                hands.extend(ip(B, 136..=170));
            }
            _ => {
                hands.extend(ip(A, 1..=119));
                hands.extend(ip(A, 140..=170));
                hands.push((When::At(136_000), B, Do::Connect));
                hands.extend(ip(B, 137..=170));
            }
        }
        let name = format!("N95 {case}");
        let sim = keep_previous_sim(&name, 1, false, everything_arrives, hands, 170_000);
        keep_previous_case(v.get(case), &sim, &name);
    }
}

/// Every datagram B sends in the 5 s after A's CONF of 121.002 s is lost.
fn b_is_unheard_for_5_s_after_the_conf(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || !(121_003..=126_002).contains(&now)).then_some(0)
}

/// N96 on the reference's record: nothing from the responder arrives for the whole of
/// AwaitAck; A gives the new session up and its own retry restores the pair, to 160 s.
#[test]
fn n96_on_the_references_record() {
    let v = keep_previous_vector("N96");
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    for s in 1..=160 {
        hands.push((When::At(s * 1_000), A, Do::SendIp));
        hands.push((When::At(s * 1_000), B, Do::SendIp));
    }
    let sim = keep_previous_sim(
        "N96",
        1,
        false,
        b_is_unheard_for_5_s_after_the_conf,
        hands,
        160_000,
    );
    keep_previous_case(v.get("observed"), &sim, "N96");
}

/// N97 (a) on the reference's record: a hub's `DEAD_AFTER` toward a member starts
/// nothing, to 185 s. (Its second run, two hubs, is not replayed: this harness has one
/// hub.)
#[test]
fn n97_a_on_the_references_record() {
    let v = keep_previous_vector("N97");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(20_000), B, Do::SendControl(GET_HELD)),
    ];
    let sim = keep_previous_sim("N97 (a)", 1, true, a_is_unheard_from_10_s, hands, 185_000);
    keep_previous_case(v.get("(a) H and a member M"), &sim, "N97 (a)");
}

/// V1's initiator, A, as a machine of its own that knows B by these static keys alone
/// and has heard nothing: what it does with an INIT tells which key the INIT was made
/// with (an `S_i` no record names is dropped at §4.1 step 6).
fn a_that_knows_b_by(secret: [u8; 32], seed: [u8; 64]) -> Machine {
    let ids = vector("v01-restricted");
    let id = |name: &str| -> [u8; 16] { ids.get("identities").get(name).get("peer_id").array() };
    let me = Identity {
        peer_id: id("initiator"),
        network_id: NETWORK,
        static_secret: Zeroizing::new([0x01; 32]),
        kem: P.kem_keygen(&[0x06; 64]),
        hub: false,
    };
    let mut entropy = Numbered {
        shared: Rc::new(RefCell::new(Numbering::default())),
        refresher: id("initiator") < id("responder"),
        answering: 0,
        restarted: false,
        given_init: VecDeque::new(),
        given_resp: VecDeque::new(),
        by_hand: None,
        drew: Vec::new(),
        again_after: Vec::new(),
    };
    let mut endpoint = Endpoint::new(&P, me, Config::default(), OpenGate, &mut entropy, 0);
    endpoint.set_roster(8, [0x1A; 8]);
    endpoint.set_member(
        Member::new(
            id("responder"),
            P.dh_public(&secret),
            Box::new(P.kem_keygen(&seed).ek),
        ),
        KeyStore::default(),
    );
    Machine {
        endpoint,
        entropy,
        peer: id("responder"),
    }
}

/// Which of B's static keys an INIT of B's was made with, in N98's words: `previous`
/// (the fixture's, 02... and 07...) or `current` (V13's, 29... and 2A...).
fn n98_key_of(init: &[u8]) -> &'static str {
    for (name, secret, seed) in [
        ("previous", [0x02; 32], [0x07; 64]),
        ("current", [0x29; 32], [0x2A; 64]),
    ] {
        let mut m = a_that_knows_b_by(secret, seed);
        let out = m
            .endpoint
            .datagram_in(&P, init, source_of(B), 0, &mut m.entropy);
        if !out.send.is_empty() {
            return name;
        }
    }
    panic!("an INIT made with neither of B's static keys")
}

/// N98 (c): nothing B sends reaches A from 1 s on.
fn b_is_unheard_from_1_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || now < 1_000).then_some(0)
}

/// N98 (d): nothing B sends reaches A from 10 s on.
fn b_is_unheard_from_10_s(from_a: bool, now: u64, _nth: usize) -> Option<u64> {
    (from_a || now < 10_000).then_some(0)
}

/// One case of N98's record, replayed: every packet 1 ms on its way.
///
/// **Compared with the record, by instant:** every INIT each machine sends (its
/// instant, who, and whether the run loses it); the handshakes B began (the instant
/// of each one's first INIT, and which of its static keys the INIT was made with,
/// judged by a machine that knows B by one key alone); every transport packet each
/// machine sends, by its instant and the receiver's index, which must be the record's
/// pair-key frames, the ACK of each session at its responder, and each keepalive the
/// record's timers name, and no other; each session at each machine (the instant it
/// became Established there, its kind, whether it was ever held as one made with a
/// previous static key, and whether it is still held at the end); the instant of the
/// first normal session made with current keys at each; the pair key each holds at
/// the end, by id; and that this machine had something due at each instant the record
/// has a timer fire.
///
/// **Inputs taken from the record:** the instants at which B is made to start a
/// handshake by hand "again, its last handshake having given up" ((c), (d)): each is
/// given after B has been asked what is due at that instant, which is the give-up
/// (§10, draft 99).
/// **Not compared:** the words of a handshake's reason; a session's role; which frame
/// a transport packet carries (this driver does not see inside one); "B's draft 98
/// lines". The roster head at epoch 8 is the fixture's, unchanged: the record states
/// no other.
fn n98_case(case: &str, mut hands: Vec<(When, bool, Do)>, fate: Fate, end: u64) {
    let v = the_vector("n98-rotated-initiator", "N98");
    let run = v.get("observed").get(case);
    let name = format!("N98 {case} on the record");
    let began = run.get("handshakes B began (t, handshake, its key, why)");
    for row in began.list().iter().map(Json::list) {
        if row[3].text().starts_with("by hand: again") {
            // "In the instant of the give-up": after the timer that gives it up.
            hands.push((When::AtAfterDue(ms(&row[0])), B, Do::Connect));
        }
    }
    let mut sim = Sim::new(&name, &Json::List(Vec::new()), 1, hands);
    sim.free = Some(fate);
    sim.run(end);

    // Every INIT: its instant, who sent it, whether it is lost.
    let inits: Vec<(u64, &str, bool)> = sim
        .inits
        .iter()
        .map(|(t, by_a, _)| {
            (
                *t,
                if *by_a { "A" } else { "B" },
                fate(*by_a, *t, 0).is_none(),
            )
        })
        .collect();
    let want: Vec<(u64, &str, bool)> = run
        .get("INITs (t, by, lost)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (
                ms(&row[0]),
                row[1].text(),
                matches!(row[2], Json::Bool(true)),
            )
        })
        .collect();
    assert_eq!(inits, want, "{name}: every INIT, by instant");

    // The handshakes B began: the first sending of each INIT of B's, and its key.
    let mut mine: Vec<(u64, &str)> = Vec::new();
    let mut seen: Vec<&Vec<u8>> = Vec::new();
    for (t, by_a, bytes) in &sim.inits {
        if !*by_a && !seen.contains(&bytes) {
            seen.push(bytes);
            mine.push((*t, n98_key_of(bytes)));
        }
    }
    let want: Vec<(u64, &str)> = began
        .list()
        .iter()
        .map(|row| (ms(&row.list()[0]), row.list()[2].text()))
        .collect();
    assert_eq!(
        mine, want,
        "{name}: the handshakes B began, and each one's key"
    );

    // The sessions, machine by machine.
    let lists = [
        run.get("A's sessions (index, kind, role, Established at, made with a previous key, erased by the end)"),
        run.get("B's sessions (index, kind, role, Established at, made with a previous key, erased by the end)"),
    ];
    for (which, by_a) in [(0, A), (1, B)] {
        let who = if by_a { "A" } else { "B" };
        check_sessions(&sim, &name, by_a, 0, (lists[which], 3), None);
        let at_the_end = &held_at(&sim, end)[which];
        let listed: Vec<u32> = lists[which]
            .list()
            .iter()
            .map(|row| index(&row.list()[0]))
            .collect();
        for row in lists[which].list().iter().map(Json::list) {
            let x = index(&row[0]);
            let old = match &row[4] {
                Json::Null => false,
                words => {
                    assert_eq!(words.text(), "made with a previous static key");
                    true
                }
            };
            assert_eq!(
                sim.made_old[which].contains(&x),
                old,
                "{name}: whether {who}'s session {} was one made with a previous static key",
                row[0].text()
            );
            assert_eq!(
                !at_the_end.iter().any(|(held, _)| *held == x),
                matches!(row[5], Json::Bool(true)),
                "{name}: whether {who}'s session {} is erased by the end",
                row[0].text()
            );
        }
        // And no session the record does not list.
        let mut held: Vec<u32> = sim
            .held
            .iter()
            .flat_map(|(_, both)| both[which].iter().map(|(x, _)| *x))
            .collect();
        held.sort_unstable();
        held.dedup();
        let mut listed_sorted = listed.clone();
        listed_sorted.sort_unstable();
        assert_eq!(held, listed_sorted, "{name}: the sessions {who} ever held");
        // The first normal session made with current keys.
        let first: Option<u64> = sim
            .held
            .iter()
            .flat_map(|(_, both)| both[which].iter())
            .filter(|(x, kind)| *kind == Kind::Normal && !sim.made_old[which].contains(x))
            .filter_map(|(x, _)| first_held(&sim, by_a, *x))
            .min();
        let want = match &run
            .get("a normal session made with current keys, Established at (A, B)")
            .list()[which]
        {
            Json::Null => None,
            at => Some(ms(at)),
        };
        assert_eq!(
            first, want,
            "{name}: {who}'s first normal session made with current keys"
        );
        // The pair key at the end.
        let m = if by_a { &sim.a } else { &sim.b };
        let key = m.endpoint.pair_keys(&m.peer).expect("known").current;
        let want: Option<[u8; 8]> = match &run.get("pair key at the end (A, B)").list()[which] {
            Json::Null => None,
            id => Some(id.array()),
        };
        assert_eq!(
            key.map(|k| hex(&k)),
            want.map(|k| hex(&k)),
            "{name}: {who}'s pair key at the end"
        );
        // The record's timers: this machine had something due then.
        for row in run
            .get(&format!("timer firings, {who} (t, what)"))
            .list()
            .iter()
            .map(Json::list)
        {
            // §8.5's handshake after a commit is started in the step of the commit: it
            // is no timer here (the record's reading says the same of it).
            if row[1].text().starts_with("§8.5:") {
                continue;
            }
            assert!(
                sim.ticks.contains(&(ms(&row[0]), by_a)),
                "{name}: the record's timer of {who} at {} s ({}): nothing was due here",
                row[0].text(),
                row[1].text()
            );
        }
    }

    // Every transport packet, by instant, sender and the receiver's index: the record's
    // pair-key frames, each session's ACK at its responder, and the keepalives its
    // timers name.
    let pairs: Vec<(u32, u32)> = lists[0]
        .list()
        .iter()
        .zip(lists[1].list())
        .map(|(at_a, at_b)| {
            let (at_a, at_b) = (at_a.list(), at_b.list());
            assert_ne!(at_a[2].text(), at_b[2].text(), "{name}: one initiator");
            (index(&at_a[0]), index(&at_b[0]))
        })
        .collect();
    let peers_index = |by_a: bool, own: u32| -> u32 {
        pairs
            .iter()
            .find(|(a, b)| if by_a { *a == own } else { *b == own })
            .map(|(a, b)| if by_a { *b } else { *a })
            .expect("a session the record lists")
    };
    let mut want: Vec<(u64, bool, u32)> = run
        .get("pair-key frames (t, from, what, receiver's index)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (ms(&row[0]), row[1].text() == "A", index(&row[3]))
        })
        .collect();
    for (which, by_a) in [(0, A), (1, B)] {
        for row in lists[which].list().iter().map(Json::list) {
            if row[2].text() == "r" {
                let own = index(&row[0]);
                want.push((ms(&row[3]), by_a, peers_index(by_a, own)));
            }
        }
        let who = if by_a { "A" } else { "B" };
        for row in run
            .get(&format!("timer firings, {who} (t, what)"))
            .list()
            .iter()
            .map(Json::list)
        {
            if let Some(session) = row[1].text().strip_prefix("KEEPALIVE_AFTER on ") {
                let own = index(&Json::Text(session.to_string()));
                want.push((ms(&row[0]), by_a, peers_index(by_a, own)));
            }
        }
    }
    want.sort_unstable();
    let mut sent: Vec<(u64, bool, u32)> = sim
        .wire
        .iter()
        .filter(|w| w.2 == TRANSPORT)
        .map(|w| (w.0, w.1, w.3))
        .collect();
    sent.sort_unstable();
    assert_eq!(
        sent, want,
        "{name}: every transport packet (instant, from A, the receiver's index)"
    );
}

/// The entry of N98 applied at both machines at `at`: B's own rotation to V13's keys,
/// A's record of it, and epoch 8 in the payloads of both.
fn n98_entry(at: u64) -> Vec<(When, bool, Do)> {
    vec![
        (When::At(at), B, Do::RotateV13),
        (When::At(at), B, Do::Roster(8)),
        (When::At(at), A, Do::TakeRotationV13),
        (When::At(at), A, Do::Roster(8)),
    ]
}

/// N98 (a) on the reference's record: a first contact after a rotation. B's INIT of 1 s
/// is made with its old key; the session is Established at B at 1.004 s and B starts a
/// handshake with its new key in that step; a normal session made with current keys at
/// A at 1.013 s and at B at 1.014 s.
#[test]
fn n98_a_on_the_references_record() {
    let mut hands = n98_entry(0);
    hands.push((When::At(1_000), B, Do::TrySendIp));
    n98_case("(a)", hands, everything_arrives, 2_000);
}

/// N98 (b) on the reference's record: a pair that had a session and a pair key. The
/// exchange the rotation owes runs from 1.008 to 1.011 s.
#[test]
fn n98_b_on_the_references_record() {
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(n98_entry(500));
    hands.push((When::At(1_000), B, Do::Connect));
    n98_case("(b)", hands, everything_arrives, 2_000);
}

/// N98 (c) on the reference's record: A is behind (its last payload showed epoch 7) and
/// unreachable: B's handshakes are made with the old key and the new one in turn.
#[test]
fn n98_c_on_the_references_record() {
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(n98_entry(500));
    hands.push((When::At(1_000), B, Do::Connect));
    n98_case("(c)", hands, b_is_unheard_from_1_s, 30_000);
}

/// N98 (d) on the reference's record: A has the entry and is unreachable from 10 s:
/// every one of B's handshakes is made with the new key, however many give up.
#[test]
fn n98_d_on_the_references_record() {
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(n98_entry(500));
    hands.push((When::At(1_000), B, Do::Connect));
    hands.push((When::At(10_000), B, Do::Connect));
    n98_case("(d)", hands, b_is_unheard_from_10_s, 40_000);
}

/// N98 (e) on the reference's record: A has not applied the entry (its record of B is
/// the old one; its payloads show epoch 8) and starts the handshake: at B the session
/// is one made with a previous key, and B starts nothing.
#[test]
fn n98_e_on_the_references_record() {
    let hands = vec![
        (When::At(0), B, Do::RotateV13),
        (When::At(0), B, Do::Roster(8)),
        (When::At(0), A, Do::Roster(8)),
        (When::At(1_000), A, Do::Connect),
    ];
    n98_case("(e)", hands, everything_arrives, 2_000);
}

/// N99 (a) (K5P draft 100, §5 `KEEP_PREVIOUS`): what the peer sends on the newer session
/// in the crossing is no sight of it there. N94's crossing, 10 ms a packet; each end is
/// given one control frame at 30 ms, when the one session it holds is the peer's,
/// Established there in that instant. It reaches the peer at 40 ms on the peer's own
/// session, behind the ACK that makes that session current: a non-empty packet on the
/// newer session while the peer's session is 10 ms old. It does not count: both ends
/// hold both sessions to the end, the keepalives of 10.04 s are accepted, the frames
/// given at 20 s are delivered at 20.01 s and answered at 30.01 s, and no handshake
/// starts after 0 s. (Before draft 100 each end erased the peer's session at 10.04 s.)
#[test]
fn n99_a_a_frame_on_the_newer_session_in_the_crossing_ends_no_wait() {
    let name = "N99 (a)";
    let mut hands = vec![(When::At(0), A, Do::Connect), (When::At(0), B, Do::Connect)];
    for at in [30, 20_000] {
        hands.push((When::At(at), A, Do::SendControl(0x10)));
        hands.push((When::At(at), B, Do::SendControl(0x10)));
    }
    let sim = keep_previous_sim(name, 10, false, everything_arrives, hands, 40_000);
    for by_a in [A, B] {
        assert_eq!(
            sent_at(&sim, by_a, INIT),
            [0],
            "{name}: one handshake (A? {by_a}), and none after it"
        );
        for t in [40, 10_040, 10_050, 20_010, 35_000, 40_000] {
            assert_eq!(
                normal_at(&sim, by_a, t),
                2,
                "{name}: at {t} ms it holds its own session and the one the peer sends on (A? {by_a})"
            );
        }
        let delivered: Vec<u64> = sim
            .control_in
            .iter()
            .filter(|c| c.1 == by_a && c.2 == 0x10)
            .map(|c| c.0)
            .collect();
        assert_eq!(
            delivered,
            [40, 20_010],
            "{name}: the frames delivered to it (A? {by_a})"
        );
        // Its ACK and its frame at 30 ms, the keepalive for the frame it had at 40 ms,
        // its frame of 20 s, and the keepalive for the frame it had at 20.01 s.
        assert_eq!(
            sent_at(&sim, by_a, TRANSPORT),
            [30, 30, 10_040, 20_000, 30_010],
            "{name}: every transport packet it sent (A? {by_a})"
        );
    }
    assert_eq!(
        (
            sim.a.endpoint.counters().dropped,
            sim.b.endpoint.counters().dropped
        ),
        (0, 0),
        "{name}: nothing arrives for a session that is gone"
    );
}

/// N99 (b) (K5P draft 100): the 5 s themselves. A initiated `S1` at 0 s, 1 ms a packet;
/// B renews by hand at 1 s (`S2`); A sends an IP packet at 2 s and at 6 s. At B `S1`
/// became Established at 0.003 s and waits. A's packet of 2 s reaches B when `S1` is
/// 1.998 s old there and does not count; the one of 6 s counts, and B ends `S1` at
/// 16.001 s. (Before draft 100: at 12.001 s.) At A `S1` is A's own, replaced by the
/// peer's at 1.003 s: A ends it at 11.003 s.
#[test]
fn n99_b_a_packet_on_the_newer_session_counts_from_5_s_after_the_old_one() {
    let name = "N99 (b)";
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), B, Do::Connect),
        (When::At(2_000), A, Do::SendIp),
        (When::At(6_000), A, Do::SendIp),
    ];
    let sim = keep_previous_sim(name, 1, false, everything_arrives, hands, 20_000);
    let s1_at_b = held_at(&sim, 3)[1][0].0;
    let s1_at_a = held_at(&sim, 4)[0][0].0;
    assert_eq!(first_held(&sim, B, s1_at_b), Some(3), "{name}: S1 at B");
    assert_eq!(first_held(&sim, A, s1_at_a), Some(4), "{name}: S1 at A");
    assert_eq!(
        normal_at(&sim, B, 1_004),
        2,
        "{name}: B's own S2 replaces S1 at 1.004 s"
    );
    assert_eq!(
        erased_at(&sim, B, s1_at_b),
        [16_001],
        "{name}: B ends S1 10 s after A's packet of 6 s, the first that counts"
    );
    assert_eq!(
        erased_at(&sim, A, s1_at_a),
        [11_003],
        "{name}: A ends its own S1 10 s after it became previous"
    );
}

/// N99 (a) and (b) on the reference's record (`n99-five-seconds`, K5P draft 100), with
/// N94's observations: every packet but IP packets, the sessions at each end with what
/// each waits for, and each end's erasures and `DEAD_AFTER`. (a) is N94's crossing at
/// 10 ms a packet with a `GET_HELD` each way at 30 ms and at 20 s, to 40 s; (b) is at
/// 1 ms a packet, B's handshake by hand at 1 s and A's IP packets of 2 s and 6 s, to
/// 20 s.
#[test]
fn n99_on_the_references_record() {
    let file = vector("n99-five-seconds");
    let v = file
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N99")
        .expect("the record has N99")
        .clone();
    let mut hands = vec![(When::At(0), A, Do::Connect), (When::At(0), B, Do::Connect)];
    for at in [30, 20_000] {
        hands.push((When::At(at), A, Do::SendControl(GET_HELD)));
        hands.push((When::At(at), B, Do::SendControl(GET_HELD)));
    }
    let sim = keep_previous_sim("N99 (a)", 10, false, everything_arrives, hands, 40_000);
    keep_previous_case(v.get("(a)"), &sim, "N99 (a)");
    let hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(1_000), B, Do::Connect),
        (When::At(2_000), A, Do::SendIp),
        (When::At(6_000), A, Do::SendIp),
    ];
    let sim = keep_previous_sim("N99 (b)", 1, false, everything_arrives, hands, 20_000);
    keep_previous_case(v.get("(b)"), &sim, "N99 (b)");
}

// ---------------------------------------------------------------------------
// N100 (K5P draft 101): a rotation and a contact that cross. Each case is the row's, run
// on the clock with every packet 1 ms on its way, and compared with the row's own
// instants: no record of the reference's is read here yet.
// ---------------------------------------------------------------------------

/// One case of N100.
fn n100(name: &str, hands: Vec<(When, bool, Do)>, end: u64) -> Sim {
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 1, hands);
    sim.free = Some(everything_arrives);
    sim.run(end);
    sim
}

/// B's rotation to V13's keys, applied at `at` (its payloads show epoch 8 from then).
fn n100_b_rotated(at: u64) -> Vec<(When, bool, Do)> {
    vec![
        (When::At(at), B, Do::RotateV13),
        (When::At(at), B, Do::Roster(8)),
    ]
}

/// A applies the entry of B's rotation at `at`.
fn n100_a_takes(at: u64) -> Vec<(When, bool, Do)> {
    vec![
        (When::At(at), A, Do::TakeRotationV13),
        (When::At(at), A, Do::Roster(8)),
    ]
}

/// B, which submitted its rotation, applies it at `at`.
fn n100_b_applies(at: u64) -> Vec<(When, bool, Do)> {
    vec![
        (When::At(at), B, Do::ApplyRotation),
        (When::At(at), B, Do::Roster(8)),
    ]
}

/// The first instant at whose end a machine holds a session of this kind.
fn n100_first(sim: &Sim, by_a: bool, kind: Kind) -> Option<u64> {
    let which = usize::from(!by_a);
    sim.held
        .iter()
        .find(|(_, held)| held[which].iter().any(|(_, k)| *k == kind))
        .map(|(t, _)| *t)
}

/// Every INIT sent: the instant and who sent it.
fn n100_inits(sim: &Sim) -> Vec<(u64, &'static str)> {
    sim.inits
        .iter()
        .map(|(t, by_a, _)| (*t, if *by_a { "A" } else { "B" }))
        .collect()
}

/// The instants at which a machine sent a transport packet of this length. In these
/// runs a `PK1` is the only one of 1152 bytes and a `PK2` the only one of 1184.
fn n100_sized(sim: &Sim, by_a: bool, len: usize) -> Vec<u64> {
    sim.all
        .iter()
        .filter(|s| s.1 == by_a && s.2 == 0x06 && s.3 == len)
        .map(|s| s.0)
        .collect()
}

const N100_PK1: usize = 1152;
const N100_PK2: usize = 1184;

/// How many pair-key frames a machine dropped because no exchange runs in the session
/// they came on (§8.4): counted, no alarm.
fn n100_ignored(sim: &Sim, by_a: bool) -> u64 {
    let m = if by_a { &sim.a } else { &sim.b };
    m.endpoint.counters().pair_key_ignored + sim.ignored_gone[usize::from(!by_a)]
}

/// N100 (a): the behind machine begins the first contact, toward the old key, and then
/// applies the entry. In that step it starts a handshake toward the new key.
#[test]
fn n100_a_the_behind_machine_begins_and_then_applies() {
    let mut hands = n100_b_rotated(0);
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.extend(n100_a_takes(2_000));
    let sim = n100("N100 (a)", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "A"), (2_000, "A"), (2_006, "A")],
        "the contact, the rule's handshake at the apply, and the one after the commit"
    );
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![2_003],
        "no exchange on the first session; B's PK1 on the second"
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_009));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_010));
    assert_eq!(
        (sim.made_old[0].len(), sim.made_old[1].len()),
        (1, 1),
        "the first session, and no other, was made with a previous key"
    );
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    assert_eq!((n100_ignored(&sim, A), n100_ignored(&sim, B)), (0, 0));
}

/// N100 (b): the rotated machine begins, with its old key, toward a peer that is behind.
/// The peer's apply starts the handshake; each machine then holds two restricted
/// sessions, and R starts the exchange on the one made with current keys.
#[test]
fn n100_b_r_starts_on_the_session_made_with_current_keys() {
    let mut hands = n100_b_rotated(0);
    hands.push((When::At(1_000), B, Do::TrySendIp));
    hands.extend(n100_a_takes(2_000));
    let sim = n100("N100 (b)", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "B"), (2_000, "A"), (2_006, "A")]
    );
    assert_eq!(
        n98_key_of(&sim.inits[0].2),
        "previous",
        "B has never heard A"
    );
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    // The session A held before its apply, and the two it holds once its own handshake
    // has its ACK.
    let older: Vec<u32> = held_at(&sim, 1_999)[0].iter().map(|(x, _)| *x).collect();
    assert_eq!(older.len(), 1);
    let both: Vec<u32> = held_at(&sim, 2_004)[0].iter().map(|(x, _)| *x).collect();
    assert_eq!(both.len(), 2, "A holds two restricted sessions");
    assert_eq!(held_at(&sim, 2_003)[1].len(), 2, "and so does B");
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![2_003]);
    // B's PK1 carries A's index for the session it is sealed under: the newer one.
    let on: Vec<u32> = sim
        .wire
        .iter()
        .filter(|w| w.0 == 2_003 && !w.1 && w.2 == 0x06)
        .map(|w| w.3)
        .collect();
    let newer: Vec<u32> = both
        .iter()
        .copied()
        .filter(|x| !older.contains(x))
        .collect();
    assert_eq!(newer.len(), 1);
    assert!(
        on.contains(&newer[0]) && !on.contains(&older[0]),
        "B sends at 2.003 s on {on:?}; the session made with current keys is {newer:?}"
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_009));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_010));
    for (t, which) in [(2_009, 1), (2_010, 0)] {
        assert!(
            held_at(&sim, t)[which]
                .iter()
                .all(|(_, kind)| *kind == Kind::Normal),
            "both restricted sessions go as the normal one becomes Established"
        );
    }
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
}

// ---------------------------------------------------------------------------
// N103 (K5P drafts 105 and 106): a machine that is behind the peer on the roster takes
// no part in a pair-key exchange. The cases with no device key in them, (d) to (h), run
// on the clock with every packet 1 ms on its way and are compared with the row's own
// instants: no record of the reference's is read here yet. B is R (§8.2), so where the
// row has A as R the two machines' parts are exchanged here.
// ---------------------------------------------------------------------------

/// Both machines hold a normal session before `by`.
fn n103_normal_before(sim: &Sim, by: u64) {
    for (machine, who) in [(A, "A"), (B, "B")] {
        assert!(
            n100_first(sim, machine, Kind::Normal).is_some_and(|t| t < by),
            "{}: {who} holds a normal session before {by} ms",
            sim.name
        );
    }
}

/// N103 (d): the initiator is behind by an entry that touches neither machine, and is O.
/// RESP's payload 2 told it so. It drops R's `PK1` until it applies the entry; the one R
/// sends again after that is answered in the same session.
/// Mutations caught: "a machine behind on the roster answers a pair-key frame"; "the
/// initiator reads no epoch from payload 2"; "the session never opens".
#[test]
fn n103_d_the_initiator_behind_as_o_drops_pk1_until_it_is_level() {
    let hands = vec![
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), A, Do::TrySendIp),
        (When::At(2_000), A, Do::Roster(8)),
    ];
    let sim = n100("N103 (d)", hands, 5_000);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![1_003, 1_503, 2_503]);
    assert_eq!(n100_ignored(&sim, A), 2, "A drops the first two: counted");
    assert_eq!(n100_sized(&sim, A, N100_PK2), vec![2_504], "one PK2");
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    n103_normal_before(&sim, 2_600);
}

/// N103 (e): the same with the initiator as R (here B). It starts no exchange before it
/// applies the entry, and sends its `PK1` on the session of 1 s in that step.
/// Mutations caught: "R behind on the roster starts an exchange"; "R is not started in
/// the step that brings it level".
#[test]
fn n103_e_the_initiator_behind_as_r_starts_at_its_apply() {
    let hands = vec![
        (When::At(0), A, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(2_000), B, Do::Roster(8)),
    ];
    let sim = n100("N103 (e)", hands, 5_000);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![2_000]);
    assert_eq!(n100_ignored(&sim, A) + n100_ignored(&sim, B), 0);
    assert_eq!(n100_inits(&sim).first(), Some(&(1_000, "B")));
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    n103_normal_before(&sim, 2_100);
}

/// N103 (f): the responder is behind, and is O. It keeps nothing of the INIT but the
/// biscuit, whose `flags` bit 3 says it answered while behind (§4.4, draft 106). It
/// drops R's `PK1` until it applies the entry, and answers the next.
/// Mutations caught: "bit 3 is not set"; "bit 3 is not written into the biscuit"; "a
/// machine behind on the roster answers a pair-key frame".
#[test]
fn n103_f_the_responder_behind_as_o_drops_pk1_until_it_is_level() {
    let hands = vec![
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(2_000), A, Do::Roster(8)),
    ];
    let sim = n100("N103 (f)", hands, 5_000);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![1_004, 1_504, 2_504]);
    assert_eq!(n100_ignored(&sim, A), 2, "A drops the first two: counted");
    assert_eq!(n100_sized(&sim, A, N100_PK2), vec![2_505], "one PK2");
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    n103_normal_before(&sim, 2_600);
}

/// N103 (g): the responder is behind, and is R (here B). It starts no exchange when the
/// session becomes Established at it, and sends `PK1` in the step that applies the entry.
/// Mutations caught: "bit 3 is not set"; "R behind on the roster starts an exchange".
#[test]
fn n103_g_the_responder_behind_as_r_starts_at_its_apply() {
    let hands = vec![
        (When::At(0), A, Do::Roster(8)),
        (When::At(1_000), A, Do::TrySendIp),
        (When::At(2_000), B, Do::Roster(8)),
    ];
    let sim = n100("N103 (g)", hands, 5_000);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![2_000]);
    assert_eq!(n100_ignored(&sim, A) + n100_ignored(&sim, B), 0);
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    n103_normal_before(&sim, 2_100);
}

/// N103 (h): both machines are level at epoch 8. Between B's INIT and its CONF an
/// outsider that holds B's X25519 key alone gets an INIT to A whose payload shows epoch
/// 99. A now keeps 99 for B, and that shuts nothing: the biscuit B's CONF brings back
/// has no bit 3, so the session is one A answered level, and A answers B's `PK1`.
/// Mutation caught: "the responder reads the epoch kept for the peer without bit 3".
#[test]
fn n103_h_a_false_epoch_from_outside_shuts_no_session_answered_level() {
    let hands = vec![
        (When::At(0), A, Do::Roster(8)),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(1_002), A, Do::OutsideInit(99)),
    ];
    let sim = n100("N103 (h)", hands, 5_000);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![1_004]);
    assert_eq!(n100_sized(&sim, A, N100_PK2), vec![1_005], "A answers it");
    assert_eq!(n100_ignored(&sim, A), 0, "A drops nothing");
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    n103_normal_before(&sim, 1_100);
}

/// One case of N103 (d) to (h) set against the reference's record
/// (`n103-behind-on-the-roster`): every INIT and RESP of the two machines, every pair-key
/// frame, how many each dropped while behind, that no alarm was raised, and when each
/// first held a normal session. Instants, not bytes: the run is this harness's own.
///
/// In the record's (e) and (g) the clock's A is R. This harness's R is B, so those two
/// run with the machines' parts exchanged (`exchanged`), and the record's "A" is read
/// as this run's B. Cases (a), (b) and (c), in which a `peer_id` changes, are run by
/// [`n103_replaced_case`].
fn n103_record_case(case: &str, hands: Vec<(When, bool, Do)>, exchanged: bool) {
    let name = format!("N103 {case} on the record");
    let ips = n103_ips(&hands);
    let sim = n100(&name, hands, 5_000);
    n103_check(case, &name, &sim, ips, exchanged);
}

/// The IP packets a run's hands give: the instant, and whether to A.
fn n103_ips(hands: &[(When, bool, Do)]) -> Vec<(u64, bool)> {
    hands
        .iter()
        .filter_map(|(when, by, what)| match (when, what) {
            (When::At(t), Do::TrySendIp) => Some((*t, *by)),
            _ => None,
        })
        .collect()
}

/// A run of one case of N103 against the facts of the reference's record: every INIT
/// and RESP, every pair-key frame, the frames dropped while behind, no alarm, and when
/// each machine first held a normal session. `exchanged`: the harness's B stands for
/// the record's A.
fn n103_check(case: &str, name: &str, sim: &Sim, ips: Vec<(u64, bool)>, exchanged: bool) {
    let file = vector("n103-behind-on-the-roster");
    let facts = file.get(&format!("N103 {case}")).get("facts").clone();
    let who = |by_a: bool| if by_a != exchanged { "A" } else { "B" };

    // Every INIT and RESP between the two (the outsider's of (h) is given by hand).
    let want: Vec<(u64, &str, &str)> = facts
        .get("INITs and RESPs (t, from, to, what)")
        .list()
        .iter()
        .map(Json::list)
        .filter(|row| row[1].text() != "outsider" && row[2].text() != "outsider")
        .map(|row| {
            let what = if row[3].text().starts_with("INIT") {
                "INIT"
            } else {
                "RESP"
            };
            (ms(&row[0]), row[1].text(), what)
        })
        .collect();
    let got: Vec<(u64, &str, &str)> = sim
        .all
        .iter()
        .filter(|d| d.2 == 0x01 || d.2 == 0x02)
        .map(|d| (d.0, who(d.1), if d.2 == 0x01 { "INIT" } else { "RESP" }))
        .collect();
    assert_eq!(got, want, "{name}: every INIT and RESP");

    // Every pair-key frame.
    let mut sent_ips: Vec<(u64, bool)> = ips
        .into_iter()
        .filter(|(t, by)| {
            !sim.refused_out
                .iter()
                .any(|r| r.0 == *t && r.1 == *by && r.2.is_none())
        })
        .collect();
    let mut got: Vec<(u64, &str, &str)> = Vec::new();
    for d in sim.all.iter().filter(|d| d.2 == 0x06 && d.3 > 32) {
        if d.3 == 64
            && let Some(at) = sent_ips.iter().position(|ip| *ip == (d.0, d.1))
        {
            sent_ips.remove(at);
            continue;
        }
        let what = match d.3 {
            N100_PK1 => "PK1",
            N100_PK2 => "PK2",
            96 => "PK3",
            64 => "PK_ACK",
            other => panic!("{name}: a transport packet of {other} bytes at {} ms", d.0),
        };
        got.push((d.0, who(d.1), what));
    }
    assert!(sent_ips.is_empty(), "{name}: a hand's IP packet not seen");
    let want: Vec<(u64, &str, &str)> = facts
        .get("pair-key frames (t, from, what)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            // A fourth word says that the frame, which was sent, found no session at
            // the machine it was for (N103 (c): H's process has started again).
            let unread = row.len() == 4 && row[3].text().starts_with("dropped: ");
            assert!(
                row.len() == 3 || unread,
                "{name}: a pair-key frame's row has its three words, or a fourth for one \
                 dropped unread"
            );
            (ms(&row[0]), row[1].text(), row[2].text())
        })
        .collect();
    assert_eq!(got, want, "{name}: every pair-key frame");

    for by_a in [A, B] {
        let which = usize::from(who(by_a) == "B");
        assert_eq!(
            n100_ignored(sim, by_a),
            facts
                .get("pair-key frames dropped while behind (A, B)")
                .list()[which]
                .number(),
            "{name}: pair-key frames {} dropped while behind",
            who(by_a)
        );
        assert!(
            facts.get("alarms (A, B)").list()[which].list().is_empty(),
            "{name}: the record has no alarm"
        );
        let want: Vec<u64> = facts
            .get("normal sessions made with current keys, Established at (A, B)")
            .list()[which]
            .list()
            .iter()
            .map(ms)
            .collect();
        assert_eq!(
            n100_first(sim, by_a, Kind::Normal)
                .into_iter()
                .collect::<Vec<u64>>(),
            want,
            "{name}: when {} first held a normal session",
            who(by_a)
        );
    }
    assert!(sim.alarms.is_empty(), "{name}: no alarm: {:?}", sim.alarms);
}

/// P': the `peer_id` of H's new device keys, made as K5P §2 makes one from the two keys
/// the record states. It lies between the two identities' `peer_id`s, as the record
/// says, so that each of (a), (b) and (c) has the order its row gives.
fn n103_new_id() -> [u8; 16] {
    let file = vector("n103-behind-on-the-roster");
    let ed: [u8; 32] = stated(
        &file,
        "H' (H's new device keys, the entry at epoch 8)'s Ed25519 device key (32 bytes)",
    );
    let ml: [u8; 1952] = stated(
        &file,
        "H' (H's new device keys, the entry at epoch 8)'s ML-DSA device key (1952 bytes)",
    );
    let hash = P.hash(&[b"k5p id".as_slice(), &ed, &ml]);
    let id: [u8; 16] = hash[..16].try_into().expect("16 bytes");
    let (low, high) = n103_two_ids();
    assert!(
        low < id && id < high,
        "P' lies between the two identities' peer_ids"
    );
    id
}

/// The two identities' `peer_id`s, the lower first.
fn n103_two_ids() -> ([u8; 16], [u8; 16]) {
    let ids = vector("v01-restricted");
    let of = |name: &str| -> [u8; 16] { ids.get("identities").get(name).get("peer_id").array() };
    let (i, r) = (of("initiator"), of("responder"));
    (i.min(r), i.max(r))
}

/// Whether the harness's A is the identity with the lower `peer_id`.
fn n103_a_is_low() -> bool {
    let ids = vector("v01-restricted");
    let of = |name: &str| -> [u8; 16] { ids.get("identities").get(name).get("peer_id").array() };
    of("initiator") < of("responder")
}

/// One of N103 (a) to (c) on the reference's record. `first`: the harness's machine
/// that stands for the record's A (true: its A). `keyed`: that machine holds, at the
/// start, the pair key the record states for it and H's old `peer_id`. Beside what
/// [`n103_check`] compares: when each machine first held each of its sessions, by
/// kind; which of them it holds at the end; each erasure the record lists; and that
/// both ends hold one current pair key at the end.
fn n103_replaced_case(
    case: &str,
    first: bool,
    keyed: bool,
    hands: Vec<(When, bool, Do)>,
    end: u64,
) {
    let name = format!("N103 {case} on the record");
    let ips = n103_ips(&hands);
    let mut sim = Sim::new(&name, &Json::List(Vec::new()), 1, hands);
    if keyed {
        let keys = key_made_of(start_key("n103-behind-on-the-roster"), 0);
        let m = machine_with(first, &sim.shared, false, false, keys);
        if first {
            sim.a = m;
        } else {
            sim.b = m;
        }
    }
    sim.free = Some(everything_arrives);
    sim.run(end);
    n103_check(case, &name, &sim, ips, !first);

    let file = vector("n103-behind-on-the-roster");
    let facts = file.get(&format!("N103 {case}")).get("facts").clone();
    for (who, by_a) in [("A", first), ("B", !first)] {
        let which = usize::from(!by_a);
        // Each session of this machine, at the first instant at whose end it holds it.
        let mut seen: Vec<u32> = Vec::new();
        let mut got: Vec<(u64, &str)> = Vec::new();
        for (t, held) in &sim.held {
            for (index, kind) in &held[which] {
                if !seen.contains(index) {
                    seen.push(*index);
                    got.push((*t, n103_kind(&name, who, kind)));
                }
            }
        }
        let key = format!(
            "{who}'s sessions (index, kind, role, Established at, epoch its RESP showed, \
             biscuit bit 3, erased by the end)"
        );
        let rows = facts.get(&key).list();
        let want: Vec<(u64, &str)> = rows
            .iter()
            .map(|row| {
                let row = row.list();
                assert!(matches!(row[6], Json::Bool(_)), "{name}: the record");
                (ms(&row[3]), row[1].text())
            })
            .collect();
        assert_eq!(
            got, want,
            "{name}: each session of {who}, when it was first held and its kind"
        );
        // What it holds at the end: the record's sessions not erased by then.
        let want: Vec<&str> = rows
            .iter()
            .filter(|row| matches!(row.list()[6], Json::Bool(false)))
            .map(|row| row.list()[1].text())
            .collect();
        let got: Vec<&str> = held_at(&sim, end)[which]
            .iter()
            .map(|(_, kind)| n103_kind(&name, who, kind))
            .collect();
        assert_eq!(got, want, "{name}: what {who} holds at the end");
    }
    assert!(
        matches!(
            facts.get("pair key at the end, the same at both ends"),
            Json::Bool(true)
        ),
        "{name}: the record"
    );
    let at = |m: &Machine| m.endpoint.pair_keys(&m.peer).expect("known").current;
    assert!(
        at(&sim.a).is_some() && at(&sim.a) == at(&sim.b),
        "{name}: one current pair key at both ends"
    );
    for row in facts.get("erasures (t, who, what)").list() {
        let row = row.list();
        let (t, by_a) = (ms(&row[0]), (row[1].text() == "A") == first);
        let which = usize::from(!by_a);
        assert!(
            !held_at(&sim, t - 1)[which].is_empty() && held_at(&sim, t)[which].is_empty(),
            "{name}: the record's erasure at {t} ms: {}",
            row[2].text()
        );
    }
}

/// The record's word for a session's kind.
fn n103_kind(name: &str, who: &str, kind: &Kind) -> &'static str {
    match kind {
        Kind::Restricted => "restricted",
        Kind::Normal => "normal",
        _ => panic!("{name}: a session of another kind at {who}"),
    }
}

/// N103 (a) to (c) on the reference's record: a device-key replacement and a contact
/// that cross. H keeps its static keys and is another `peer_id`; the machine that has
/// not applied the entry takes no part in a pair-key exchange until it has.
#[test]
fn n103_a_to_c_on_the_references_record() {
    let new = n103_new_id();
    let low = n103_a_is_low();
    // (a): the record's A is the identity with the lower peer_id and is behind; H, the
    // other identity, runs as P'. A holds a pair key with P.
    let (a, h) = (low, !low);
    n103_replaced_case(
        "(a)",
        a,
        true,
        vec![
            (When::At(0), h, Do::RunsAs(new)),
            (When::At(0), h, Do::Roster(8)),
            (When::At(1_000), a, Do::TrySendIp),
            (When::At(2_000), a, Do::PeerIs(new)),
            (When::At(2_000), a, Do::Roster(8)),
            (When::At(2_000), a, Do::TrySendIp),
        ],
        5_000,
    );
    // (b): as (a), but the record's A is the identity with the higher peer_id: H is R.
    let (a, h) = (!low, low);
    n103_replaced_case(
        "(b)",
        a,
        true,
        vec![
            (When::At(0), h, Do::RunsAs(new)),
            (When::At(0), h, Do::Roster(8)),
            (When::At(1_000), a, Do::TrySendIp),
            (When::At(2_000), a, Do::PeerIs(new)),
            (When::At(2_000), a, Do::Roster(8)),
            (When::At(2_000), a, Do::TrySendIp),
        ],
        5_000,
    );
    // (c): the replaced machine is the one behind. S, the record's A and the lower
    // identity, has applied the entry and holds H as P'; H runs as P until 2 s.
    let (s, h) = (low, !low);
    n103_replaced_case(
        "(c)",
        s,
        false,
        vec![
            (When::At(0), s, Do::PeerIs(new)),
            (When::At(0), s, Do::Roster(8)),
            (When::At(1_000), s, Do::TrySendIp),
            (When::At(2_000), h, Do::RunsAs(new)),
            (When::At(2_000), h, Do::Roster(8)),
            (When::At(17_000), s, Do::TrySendIp),
        ],
        18_000,
    );
}

/// N103 (d) to (h) on the reference's record.
#[test]
fn n103_d_to_h_on_the_references_record() {
    // (d): the initiator behind, as O.
    n103_record_case(
        "(d)",
        vec![
            (When::At(0), B, Do::Roster(8)),
            (When::At(1_000), A, Do::TrySendIp),
            (When::At(2_000), A, Do::Roster(8)),
        ],
        false,
    );
    // (e): the initiator behind, as R: the parts exchanged.
    n103_record_case(
        "(e)",
        vec![
            (When::At(0), A, Do::Roster(8)),
            (When::At(1_000), B, Do::TrySendIp),
            (When::At(2_000), B, Do::Roster(8)),
        ],
        true,
    );
    // (f): the responder behind, as O.
    n103_record_case(
        "(f)",
        vec![
            (When::At(0), B, Do::Roster(8)),
            (When::At(1_000), B, Do::TrySendIp),
            (When::At(2_000), A, Do::Roster(8)),
        ],
        false,
    );
    // (g): the responder behind, as R: the parts exchanged.
    n103_record_case(
        "(g)",
        vec![
            (When::At(0), A, Do::Roster(8)),
            (When::At(1_000), A, Do::TrySendIp),
            (When::At(2_000), B, Do::Roster(8)),
        ],
        true,
    );
    // (h): both level; an outsider's INIT showing epoch 99 between B's INIT and its CONF.
    n103_record_case(
        "(h)",
        vec![
            (When::At(0), A, Do::Roster(8)),
            (When::At(0), B, Do::Roster(8)),
            (When::At(1_000), B, Do::TrySendIp),
            (When::At(1_002), A, Do::OutsideInit(99)),
        ],
        false,
    );
}

/// N100 (c): the peer has the entry before the rotated machine applies it, and the
/// rotated machine begins the contact with its old key. Its own apply starts the
/// handshake.
#[test]
fn n100_c_the_rotated_machine_begins_before_its_own_apply() {
    let mut hands = vec![(When::At(0), B, Do::SubmitV13)];
    hands.extend(n100_a_takes(0));
    hands.push((When::At(1_000), B, Do::TrySendIp));
    hands.extend(n100_b_applies(2_000));
    let sim = n100("N100 (c)", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "B"), (2_000, "B"), (2_006, "B")]
    );
    let keys: Vec<&str> = sim.inits.iter().map(|i| n98_key_of(&i.2)).collect();
    assert_eq!(keys, vec!["previous", "current", "current"]);
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![2_004],
        "none before its apply (draft 105: A's RESP showed epoch 8 and B's own was 7); \
         one on the new session"
    );
    assert_eq!(n100_ignored(&sim, A), 0, "nothing reaches A to drop");
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_009));
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_010));
}

/// N100 (d): the peer has the entry and begins the contact toward the NEW key, which
/// the rotated machine answers before it has applied. No exchange runs until the
/// apply; in that step B sends its PK1. No alarm (before draft 101: the alarm at B at
/// 1.005 s).
#[test]
fn n100_d_no_exchange_under_a_submitted_key_until_the_apply() {
    let mut hands = vec![(When::At(0), B, Do::SubmitV13)];
    hands.extend(n100_a_takes(0));
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.extend(n100_b_applies(2_000));
    let sim = n100("N100 (d)", hands, 5_000);
    assert!(sim.alarms.is_empty(), "an honest race: {:?}", sim.alarms);
    assert_eq!(n100_inits(&sim), vec![(1_000, "A"), (2_003, "A")]);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![2_000],
        "in the step of the apply, and not before"
    );
    assert_eq!(n100_sized(&sim, A, N100_PK2), vec![2_001]);
    assert_eq!(sim.keys_changed, vec![(2_002, B), (2_003, A)]);
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_006));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_007));
    assert!(
        sim.made_old[0].is_empty() && sim.made_old[1].is_empty(),
        "no session is ever one made with a previous key: {:?}",
        sim.made_old
    );
    assert_eq!((n100_ignored(&sim, A), n100_ignored(&sim, B)), (0, 0));
    assert!(sim.counted.is_empty(), "{:?}", sim.counted);
}

/// N100 (e): as (d) with the parts exchanged, so that the rotated machine is O. R's
/// PK1s before the apply are dropped at it: counted, no alarm. The one sent again
/// after the apply is answered.
#[test]
fn n100_e_the_rotated_machine_as_o_drops_pk1_until_its_apply() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(2_000), A, Do::ApplyRotation),
        (When::At(2_000), A, Do::Roster(8)),
    ];
    let sim = n100("N100 (e)", hands, 5_000);
    assert!(sim.alarms.is_empty(), "an honest race: {:?}", sim.alarms);
    assert_eq!(n100_inits(&sim), vec![(1_000, "B"), (2_506, "B")]);
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![1_004, 1_504, 2_504]);
    assert_eq!(n100_ignored(&sim, A), 2, "A drops the two before its apply");
    assert_eq!(
        n100_sized(&sim, A, N100_PK2),
        vec![2_505],
        "A answers the first PK1 after its apply, and none before"
    );
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_509));
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_510));
}

/// N100 (f): a pair that holds a pair key. The peer's handshake to the new key is
/// answered under the submitted key; at the apply that session is not one made with a
/// previous key, and the exchange the rotation owes runs on it in that step.
#[test]
fn n100_f_a_session_answered_under_the_submitted_key_is_current_from_the_apply() {
    let mut hands = vec![
        (When::At(0), A, Do::Connect),
        (When::At(500), B, Do::SubmitV13),
    ];
    hands.extend(n100_a_takes(500));
    hands.push((When::At(1_000), A, Do::Connect));
    hands.extend(n100_b_applies(2_000));
    let sim = n100("N100 (f)", hands, 5_000);
    assert_eq!(n100_inits(&sim), vec![(0, "A"), (6, "A"), (1_000, "A")]);
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![3, 2_000],
        "the first contact's, and the one the rotation owes: in the step of the apply"
    );
    assert_eq!(
        sim.keys_changed,
        vec![(5, B), (6, A), (2_002, B), (2_003, A)]
    );
    // The session of 0 s is one made with a previous key at each end; the one of 1 s is
    // not, at either.
    let of_1s = |which: usize| -> Vec<u32> {
        let before: Vec<u32> = held_at(&sim, 999)[which].iter().map(|(x, _)| *x).collect();
        held_at(&sim, 1_004)[which]
            .iter()
            .map(|(x, _)| *x)
            .filter(|x| !before.contains(x))
            .collect()
    };
    for which in [0, 1] {
        let new = of_1s(which);
        assert_eq!(new.len(), 1);
        assert_eq!(sim.made_old[which].len(), 1, "{:?}", sim.made_old);
        assert!(
            !sim.made_old[which].contains(&new[0]),
            "the session of 1 s is not one made with a previous key"
        );
    }
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
}

/// N100 (g): a pair with a normal session, both machines having applied the entry:
/// nothing starts a handshake until the session's rekey, and the exchange the rotation
/// owes runs on the session that handshake makes.
#[test]
fn n100_g_a_pair_with_a_session_waits_for_its_rekey() {
    let mut hands = vec![(When::At(0), A, Do::Connect)];
    hands.extend(n100_b_rotated(500));
    hands.extend(n100_a_takes(500));
    hands.push((When::At(130_000), A, Do::TrySendIp));
    let sim = n100("N100 (g)", hands, 131_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(0, "A"), (6, "A"), (130_000, "A")],
        "no handshake between 0.5 s and 130 s"
    );
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![3, 130_003],
        "no pair-key frame between 0.5 s and 130 s"
    );
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
}

/// N100 (h): the INIT is out and no RESP has come when the entry is applied. The
/// handshake is given up, the packet's want starts another at once toward the new key,
/// and the RESP for the first is dropped as one for no handshake: counted.
#[test]
fn n100_h_a_handshake_with_no_resp_is_given_up_at_the_apply() {
    let mut hands = n100_b_rotated(0);
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.extend(n100_a_takes(1_001));
    let sim = n100("N100 (h)", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "A"), (1_001, "A"), (1_007, "A")]
    );
    assert_eq!(sim.counted, vec![(1_002, A, "dropped")], "the first RESP");
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_005));
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(1_010));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(1_011));
    assert!(
        sim.made_old[0].is_empty() && sim.made_old[1].is_empty(),
        "{:?}",
        sim.made_old
    );
}

/// N100 (i): the CONF is out when the entry is applied. The handshake goes on; its
/// session is one made with a previous key, and in the step it becomes Established the
/// rule's handshake starts.
#[test]
fn n100_i_a_handshake_whose_conf_is_out_goes_on() {
    let mut hands = n100_b_rotated(0);
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.extend(n100_a_takes(1_003));
    let sim = n100("N100 (i)", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "A"), (1_004, "A"), (1_010, "A")]
    );
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert!(
        sim.counted.is_empty(),
        "nothing is dropped: {:?}",
        sim.counted
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(1_013));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(1_014));
    assert_eq!((sim.made_old[0].len(), sim.made_old[1].len()), (1, 1));
}

/// §2 (draft 101), the rule's second clause: toward a peer that is BEHIND, the rotated
/// machine starts nothing at its own apply (it would initiate with the old key again);
/// the peer's own apply starts the handshake. B submitted, and A has not the entry. B
/// begins the contact at 1 s and applies its entry at 1.004 s, in the instant its
/// session becomes Established, with its exchange just begun. A applies at 2 s.
#[test]
fn n100_the_rotated_machine_starts_nothing_toward_a_peer_that_is_behind() {
    let mut hands = vec![
        (When::At(0), B, Do::SubmitV13),
        (When::At(1_000), B, Do::TrySendIp),
    ];
    hands.extend(n100_b_applies(1_004));
    hands.extend(n100_a_takes(2_000));
    let sim = n100("N100, a peer that is behind", hands, 5_000);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "B"), (2_000, "A"), (2_006, "A")],
        "nothing from B at its apply; A's apply starts the handshake"
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_009));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_010));
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
}

/// N100 (d) with a refresh asked for by hand at 1.5 s, while the only session is the one
/// B answered under its submitted key: R's rule for the session an exchange runs in
/// picks none, so nothing starts. The trigger stays, and the exchange begins in the step
/// of the apply as in (d).
#[test]
fn n100_d_a_refresh_asked_before_the_apply_starts_nothing() {
    let mut hands = vec![(When::At(0), B, Do::SubmitV13)];
    hands.extend(n100_a_takes(0));
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.push((When::At(1_500), B, Do::Refresh));
    hands.extend(n100_b_applies(2_000));
    let sim = n100("N100 (d), a refresh asked", hands, 5_000);
    assert!(sim.alarms.is_empty(), "an honest race: {:?}", sim.alarms);
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![2_000],
        "no PK1 at 1.5 s: no exchange runs in that session before the apply"
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), Some(2_006));
    assert_eq!(n100_first(&sim, A, Kind::Normal), Some(2_007));
}

/// §8.4 (draft 101), at O: in a restricted session it answered under its submitted key,
/// the rotated machine begins nothing of an exchange, its own `PK_REQ` included. A is O
/// and has restarted with a pair key on its disk, so that the 5 s mark of a session
/// would have it ask R for a refresh (§8.4, O's table); B has lost its keys, so the
/// session is restricted. A has submitted and does not apply within the run. B's `PK1`s
/// are dropped at A, counted, and A sends nothing of its own before its keepalive.
#[test]
fn n100_o_asks_for_no_refresh_in_a_session_answered_under_a_submitted_key() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::Connect),
    ];
    let name = "N100, O under a submitted key";
    let mut sim = Sim::new(name, &Json::List(Vec::new()), 1, hands);
    let on_disk = KeyStore::new(
        Some(StoredKey::loaded(&P, Zeroizing::new([0x77; 32]))),
        None,
    );
    sim.a = machine_with(true, &sim.shared, false, true, on_disk);
    sim.free = Some(everything_arrives);
    sim.run(10_000);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    assert!(sim.alarms.is_empty(), "{:?}", sim.alarms);
    assert!(
        n100_ignored(&sim, A) >= 4,
        "A drops B's PK1s: counted ({})",
        n100_ignored(&sim, A)
    );
    // What A sends after the ACK that made the session (1.003 s): nothing in the run.
    let from_a: Vec<(u64, usize)> = sim
        .all
        .iter()
        .filter(|s| s.1 && s.0 > 1_003)
        .map(|s| (s.0, s.3))
        .collect();
    assert!(
        from_a.is_empty(),
        "A begins nothing of an exchange in that session, a PK_REQ at its 5 s mark included: {from_a:?}"
    );
}

/// The hand actions of one of N100's cases, by the name the record gives it, as the row
/// and the record's `input` state them, and the instant the case ends.
fn n100_hands(case: &str) -> (Vec<(When, bool, Do)>, u64) {
    let mut hands = Vec::new();
    let mut end = 5_000;
    match case {
        "(a)" | "(b)" | "(h)" | "(i)" => {
            hands.extend(n100_b_rotated(0));
            hands.push((When::At(1_000), case != "(b)", Do::TrySendIp));
            hands.extend(n100_a_takes(match case {
                "(h)" => 1_001,
                "(i)" => 1_003,
                _ => 2_000,
            }));
        }
        "(c)" | "(d)" => {
            hands.push((When::At(0), B, Do::SubmitV13));
            hands.extend(n100_a_takes(0));
            hands.push((When::At(1_000), case == "(d)", Do::TrySendIp));
            hands.extend(n100_b_applies(2_000));
        }
        "(e)" => hands.extend([
            (When::At(0), A, Do::SubmitN55),
            (When::At(0), B, Do::TakeRotation),
            (When::At(0), B, Do::Roster(8)),
            (When::At(1_000), B, Do::TrySendIp),
            (When::At(2_000), A, Do::ApplyRotation),
            (When::At(2_000), A, Do::Roster(8)),
        ]),
        "(f)" => {
            hands.push((When::At(0), A, Do::Connect));
            hands.push((When::At(500), B, Do::SubmitV13));
            hands.extend(n100_a_takes(500));
            hands.push((When::At(1_000), A, Do::Connect));
            hands.extend(n100_b_applies(2_000));
        }
        "(g)" => {
            hands.push((When::At(0), A, Do::Connect));
            hands.extend(n100_b_rotated(500));
            hands.extend(n100_a_takes(500));
            hands.push((When::At(130_000), A, Do::TrySendIp));
            end = 131_000;
        }
        // (j), draft 108: the submitted key's rule alone. As (d), but A, which holds
        // B's new keys, shows epoch 7 still (the record's reading: the false epoch is
        // the epoch the machine shows; nothing else of its apply changes).
        "(j) first run: as (d), A shows epoch 7" => {
            hands.push((When::At(0), B, Do::SubmitV13));
            hands.push((When::At(0), A, Do::TakeRotationV13));
            hands.push((When::At(1_000), A, Do::TrySendIp));
            hands.extend(n100_b_applies(2_000));
        }
        // And as (e), but B, which holds A's new keys, shows 7.
        "(j) second run: as (e), B shows epoch 7" => hands.extend([
            (When::At(0), A, Do::SubmitN55),
            (When::At(0), B, Do::TakeRotation),
            (When::At(1_000), B, Do::TrySendIp),
            (When::At(2_000), A, Do::ApplyRotation),
            (When::At(2_000), A, Do::Roster(8)),
        ]),
        // (k), draft 108: as (e), with B showing 8, but A withdraws its rotation and
        // never applies it; its roster then reaches epoch 8 by an entry not its own.
        "(k) first run: A withdraws at 1.6 s, level at 3 s"
        | "(k) second run: A withdraws at 1.002 s, level at 2 s" => {
            let (withdraws, level) = if case.starts_with("(k) first run") {
                (1_600, 3_000)
            } else {
                (1_002, 2_000)
            };
            hands.extend([
                (When::At(0), A, Do::SubmitN55),
                (When::At(0), B, Do::TakeRotation),
                (When::At(0), B, Do::Roster(8)),
                (When::At(1_000), B, Do::TrySendIp),
                (When::At(withdraws), A, Do::WithdrawRotation),
                (When::At(level), A, Do::Roster(8)),
            ]);
            end = if case.starts_with("(k) first run") {
                30_000
            } else {
                20_000
            };
        }
        other => panic!("N100 has no case {other}"),
    }
    (hands, end)
}

/// One case of N100 on the reference's record (`n100-rotation-crosses-contact`, K5P
/// drafts 101 and 108), by the name the record gives it.
///
/// **Compared with the record:** every INIT and RESP, by instant and sender, and each
/// RESP the record marks dropped (counted at its receiver 1 ms on, and nothing else
/// counted as dropped); every pair-key frame, by instant, sender and kind; each
/// machine's sessions (the index, the kind, the instant it became Established there,
/// whether it was ever one made with a previous static key, whether it is erased by the
/// end; and of a session the record says was answered under a submitted key for good,
/// that it is a restricted one, there at the end, whose machine sent no `PK2`) and that
/// it held no other; the first normal session made with current keys at
/// each; how many pair-key frames each dropped in a session no exchange runs in; that
/// neither raised an alarm; and that each had something due at every instant the
/// record has one of its timers fire.
///
/// **How a pair-key frame is told:** this driver does not see inside a transport packet.
/// In these runs every non-empty one is a pair-key frame or an IP packet given by hand,
/// and the four frames differ in length (`PK1` 1152 bytes, `PK2` 1184, `PK3` 96,
/// `PK_ACK` 64); a hand's IP packet that went (64 bytes) is taken out by its instant.
/// **Not compared:** the machines' lines; a session's role; the number the record gives
/// a handshake that was given up (its dropped RESP is compared).
fn n100_record_case(case: &str) {
    let file = vector("n100-rotation-crosses-contact");
    let v = file
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N100")
        .expect("the record has N100")
        .clone();
    let run = v.get("observed").get(case);
    let name = format!("N100 {case} on the record");
    let (hands, end) = n100_hands(case);
    let ips: Vec<(u64, bool)> = hands
        .iter()
        .filter_map(|(when, by, what)| match (when, what) {
            (When::At(t), Do::TrySendIp) => Some((*t, *by)),
            _ => None,
        })
        .collect();
    let sim = n100(&name, hands, end);
    let who = |by_a: bool| if by_a { "A" } else { "B" };

    // Every INIT and RESP.
    let rows = run.get("INITs and RESPs (t, from, what)").list();
    let want: Vec<(u64, &str, &str)> = rows
        .iter()
        .map(|row| {
            let row = row.list();
            (ms(&row[0]), row[1].text(), row[2].text())
        })
        .collect();
    let got: Vec<(u64, &str, &str)> = sim
        .all
        .iter()
        .filter(|d| d.2 == 0x01 || d.2 == 0x02)
        .map(|d| (d.0, who(d.1), if d.2 == 0x01 { "INIT" } else { "RESP" }))
        .collect();
    assert_eq!(got, want, "{name}: every INIT and RESP");
    // A RESP the record marks dropped is dropped, counted, where it arrives; and
    // nothing else is.
    let want: Vec<(u64, bool, &str)> = rows
        .iter()
        .map(Json::list)
        .filter(|row| row.len() > 3)
        .map(|row| {
            assert!(row[3].text().starts_with("dropped: 4.3/2"), "{name}");
            (ms(&row[0]) + 1, row[1].text() != "A", "dropped")
        })
        .collect();
    assert_eq!(sim.counted, want, "{name}: what is dropped and counted");

    // Every pair-key frame.
    let mut sent_ips: Vec<(u64, bool)> = ips
        .into_iter()
        .filter(|(t, by)| {
            !sim.refused_out
                .iter()
                .any(|r| r.0 == *t && r.1 == *by && r.2.is_none())
        })
        .collect();
    let mut got: Vec<(u64, &str, &str)> = Vec::new();
    for d in sim.all.iter().filter(|d| d.2 == 0x06 && d.3 > 32) {
        if d.3 == 64
            && let Some(at) = sent_ips.iter().position(|ip| *ip == (d.0, d.1))
        {
            sent_ips.remove(at);
            continue;
        }
        let what = match d.3 {
            N100_PK1 => "PK1",
            N100_PK2 => "PK2",
            96 => "PK3",
            64 => "PK_ACK",
            other => panic!("{name}: a transport packet of {other} bytes at {} ms", d.0),
        };
        got.push((d.0, who(d.1), what));
    }
    assert!(sent_ips.is_empty(), "{name}: a hand's IP packet not seen");
    let want: Vec<(u64, &str, &str)> = run
        .get("pair-key frames (t, from, what)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (ms(&row[0]), row[1].text(), row[2].text())
        })
        .collect();
    assert_eq!(got, want, "{name}: every pair-key frame");

    for (which, by_a) in [(0, A), (1, B)] {
        let who = who(by_a);
        let list = run.get(&format!(
            "{who}'s sessions (index, kind, role, Established at, previous key or submitted key, erased by the end)"
        ));
        check_sessions(&sim, &name, by_a, 0, (list, 3), None);
        let at_the_end = &held_at(&sim, end)[which];
        let mut listed: Vec<u32> = Vec::new();
        for row in list.list().iter().map(Json::list) {
            let x = index(&row[0]);
            listed.push(x);
            let old = match &row[4] {
                Json::Null => false,
                words => match words.text() {
                    "made with a previous static key" => true,
                    // (k): the key it was answered under was withdrawn. It stands, a
                    // restricted session to the end, and its machine answers no `PK1`.
                    "answered under a submitted key: for good" => {
                        assert!(
                            at_the_end
                                .iter()
                                .any(|(held, kind)| *held == x && *kind == Kind::Restricted),
                            "{name}: {who}'s session {} is a restricted one at the end",
                            row[0].text()
                        );
                        assert!(
                            n100_sized(&sim, by_a, N100_PK2).is_empty(),
                            "{name}: {who} answers no PK1"
                        );
                        false
                    }
                    other => panic!("{name}: words this replay does not know: {other}"),
                },
            };
            assert_eq!(
                sim.made_old[which].contains(&x),
                old,
                "{name}: whether {who}'s session {} was one made with a previous static key",
                row[0].text()
            );
            assert_eq!(
                !at_the_end.iter().any(|(held, _)| *held == x),
                matches!(row[5], Json::Bool(true)),
                "{name}: whether {who}'s session {} is erased by the end",
                row[0].text()
            );
        }
        let mut held: Vec<u32> = sim
            .held
            .iter()
            .flat_map(|(_, both)| both[which].iter().map(|(x, _)| *x))
            .collect();
        held.sort_unstable();
        held.dedup();
        listed.sort_unstable();
        assert_eq!(held, listed, "{name}: the sessions {who} ever held");
        let first: Option<u64> = sim
            .held
            .iter()
            .flat_map(|(_, both)| both[which].iter())
            .filter(|(x, kind)| *kind == Kind::Normal && !sim.made_old[which].contains(x))
            .filter_map(|(x, _)| first_held(&sim, by_a, *x))
            .min();
        let want = match &run
            .get("a normal session made with current keys from 0.5 s, Established at (A, B)")
            .list()[which]
        {
            Json::Null => None,
            at => Some(ms(at)),
        };
        assert_eq!(
            first, want,
            "{name}: {who}'s first normal session made with current keys"
        );
        assert_eq!(
            n100_ignored(&sim, by_a),
            run.get("pair-key frames dropped in such sessions (A, B)")
                .list()[which]
                .number(),
            "{name}: the pair-key frames {who} dropped where no exchange runs"
        );
        assert!(
            run.get("alarms (A, B)").list()[which].list().is_empty(),
            "{name}: the record has no alarm at {who}"
        );
        for row in run
            .get(&format!("timer firings, {who} (t, what)"))
            .list()
            .iter()
            .map(Json::list)
        {
            // Two of the record's "timers" have no deadline of their own here, as in this
            // driver's own check of a record's timer firings (N50, N94 to N97):
            // §8.5's handshake after a commit is started in the step of the commit; and
            // "REKEY_AFTER on ...": §5 has the initiator start the handshake "when it
            // next has something to send", so here it starts at that send (case (g):
            // A's packet of 130 s). Its INIT is compared above, by its instant.
            let what = row[1].text();
            if what.starts_with("§8.5:") || what.starts_with("REKEY_AFTER on ") {
                continue;
            }
            assert!(
                sim.ticks.contains(&(ms(&row[0]), by_a)),
                "{name}: the record's timer of {who} at {} s ({}): nothing was due here",
                row[0].text(),
                row[1].text()
            );
        }
    }
    assert!(sim.alarms.is_empty(), "{name}: no alarm: {:?}", sim.alarms);
}

/// N100's cases (a) to (i) on the reference's record.
#[test]
fn n100_on_the_references_record() {
    for case in [
        "(a)", "(b)", "(c)", "(d)", "(e)", "(f)", "(g)", "(h)", "(i)",
    ] {
        n100_record_case(case);
    }
}

/// N100 (j) and (k) on the reference's record (K5P draft 108), two runs each: the
/// submitted key's rule where the rule for a machine behind on the roster does not act
/// (a peer that shows no higher epoch), and a withdrawn key once the machine that
/// withdrew is level.
#[test]
fn n100_j_and_k_on_the_references_record() {
    for case in [
        "(j) first run: as (d), A shows epoch 7",
        "(j) second run: as (e), B shows epoch 7",
        "(k) first run: A withdraws at 1.6 s, level at 3 s",
        "(k) second run: A withdraws at 1.002 s, level at 2 s",
    ] {
        n100_record_case(case);
    }
}

// ---------------------------------------------------------------------------
// A submitted key that is WITHDRAWN after it answered a handshake (K5P §4.5 step 4,
// §8.4, draft 101; control §3.4): the session stands, and stays one in which no
// pair-key exchange runs at the machine that withdrew: for good.
// ---------------------------------------------------------------------------

/// What A sent after `after` ms: the instant and the length of each datagram.
fn withdrawn_sent_by_a(sim: &Sim, after: u64) -> Vec<(u64, usize)> {
    sim.all
        .iter()
        .filter(|s| s.1 && s.0 > after)
        .map(|s| (s.0, s.3))
        .collect()
}

/// N100 (e)'s world, without the apply: A, which is O, submitted its rotation and B has
/// the entry; B's packet of 1 s makes the contact, addressed to A's new key, and A
/// answers it under the submitted key. At 1.6 s A withdraws the rotation. The session
/// stands, and no exchange ever runs in it at A: every `PK1` of B's is dropped there,
/// counted, before the withdrawal and after it, with no answer and no alarm. No normal
/// session comes; B gives its exchange up at 31.004 s and erases its end, and A's end
/// goes by `RESTRICTED_AFTER` at 46.003 s.
#[test]
fn a_session_answered_under_a_key_then_withdrawn_stays_barred() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(1_600), A, Do::WithdrawRotation),
    ];
    let sim = n100("a submitted key withdrawn after its session", hands, 60_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    // B's PK1 and its resends, 500 ms doubling to 8 s, until it gives the exchange up.
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![1_004, 1_504, 2_504, 4_504, 8_504, 16_504, 24_504],
        "B's PK1s: two before the withdrawal, five after it"
    );
    assert_eq!(
        n100_ignored(&sim, A),
        7,
        "A drops every one: counted, before the withdrawal and after it"
    );
    assert!(n100_sized(&sim, A, N100_PK2).is_empty(), "A answers none");
    assert_eq!(n100_first(&sim, A, Kind::Normal), None, "no normal session");
    assert_eq!(n100_first(&sim, B, Kind::Normal), None);
    // The session stood at the withdrawal, and each end goes by its own rule.
    assert_eq!(
        held_at(&sim, 1_600)[0].len(),
        1,
        "A holds it at the withdrawal"
    );
    assert_eq!(held_at(&sim, 31_003)[1].len(), 1);
    assert!(
        held_at(&sim, 31_004)[1].is_empty(),
        "B gives the exchange up 30 s after it began, and its restricted session with it"
    );
    assert_eq!(held_at(&sim, 46_002)[0].len(), 1);
    assert!(
        held_at(&sim, 46_003)[0].is_empty(),
        "A's end goes by RESTRICTED_AFTER"
    );
    assert!(
        sim.made_old[0].is_empty(),
        "it was never one made with a previous key at A: {:?}",
        sim.made_old
    );
}

/// The same, with the withdrawal BETWEEN the RESP and its CONF: A answers B's INIT of
/// 1 s at 1.001 s under the submitted key, withdraws at 1.002 s, and the CONF arrives at
/// 1.003 s. Its biscuit says the INIT was addressed to a submitted key (bit 2); A holds
/// none now, and the one it held last was withdrawn: the session is made, as control
/// §3.4 has it, and is barred for good (§4.5 step 4). B's `PK1` of 1.004 s and every one
/// after it is dropped at A, counted, with no alarm.
#[test]
fn a_conf_after_the_withdrawal_makes_a_session_that_is_barred() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(1_002), A, Do::WithdrawRotation),
    ];
    let sim = n100("a CONF after the withdrawal", hands, 20_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(
        n100_first(&sim, A, Kind::Restricted),
        Some(1_003),
        "the handshake the key answered completes, and its session stands"
    );
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_004));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![1_004, 1_504, 2_504, 4_504, 8_504, 16_504]
    );
    assert_eq!(n100_ignored(&sim, A), 6, "A drops every one: counted");
    assert!(n100_sized(&sim, A, N100_PK2).is_empty(), "A answers none");
    // After its ACK of 1.003 s A sends nothing but the empty packet `KEEPALIVE_AFTER`
    // owes B's frames (32 bytes).
    let after: Vec<(u64, usize)> = withdrawn_sent_by_a(&sim, 1_003);
    assert!(
        after.iter().all(|(_, len)| *len == 32),
        "A begins nothing of an exchange: {after:?}"
    );
    // An INIT addressed to the withdrawn key after the withdrawal is not answered: B's
    // next one is none in this run, so the INITs are the one of 1 s alone.
    assert_eq!(n100_inits(&sim), vec![(1_000, "B")]);
}

/// The rotated machine as R (N100 (d)'s world, without the apply): B submitted, A has
/// the entry and begins the contact toward B's new key; B withdraws at 1.5 s. A refresh
/// asked of B at 2 s starts nothing: no `PK1` ever goes on that session.
#[test]
fn r_starts_no_exchange_in_a_session_answered_under_a_key_then_withdrawn() {
    let mut hands = vec![(When::At(0), B, Do::SubmitV13)];
    hands.extend(n100_a_takes(0));
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.push((When::At(1_500), B, Do::WithdrawRotation));
    hands.push((When::At(2_000), B, Do::Refresh));
    let sim = n100("R after a withdrawal", hands, 50_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert!(
        n100_sized(&sim, B, N100_PK1).is_empty(),
        "B starts no exchange in it, before the withdrawal or after: {:?}",
        n100_sized(&sim, B, N100_PK1)
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), None);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "A")],
        "and no handshake follows"
    );
    assert!(
        held_at(&sim, 46_003)[1].is_empty() && held_at(&sim, 46_004)[0].is_empty(),
        "both ends go by RESTRICTED_AFTER"
    );
}

// ---------------------------------------------------------------------------
// The submitted key's rule ALONE (K5P §8.4, draft 101), where the rule for a machine
// that is behind on the roster (drafts 105, 106) does not act. In N100's own worlds the
// peer that has the entry shows roster epoch 8 against the rotated machine's 7, so the
// biscuit has bit 3 beside bit 2 and both rules shut the same session until the same
// step. They part in two places: a peer that addresses the submitted key and shows an
// epoch that is not above the rotated machine's (bit 2 alone), and a withdrawn key
// once the machine that withdrew is level with the epoch the peer showed.
// ---------------------------------------------------------------------------

/// N100 (d)'s world, but A, which holds B's new keys, shows roster epoch 7 as B does.
/// B answers under the submitted key and is not behind: the submitted key alone keeps
/// it, as R, from starting an exchange before its apply, and its `PK1` goes in the step
/// of the apply.
#[test]
fn n100_d_a_peer_that_shows_no_higher_epoch_is_held_by_the_submitted_key_alone() {
    let mut hands = vec![
        (When::At(0), B, Do::SubmitV13),
        (When::At(0), A, Do::TakeRotationV13),
        (When::At(1_000), A, Do::TrySendIp),
    ];
    hands.extend(n100_b_applies(2_000));
    let sim = n100("N100 (d), the peer shows 7", hands, 5_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_004));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![2_000],
        "in the step of the apply, and not before"
    );
    assert_eq!(n100_sized(&sim, A, N100_PK2), vec![2_001]);
    assert_eq!(sim.keys_changed, vec![(2_002, B), (2_003, A)]);
    assert!(n100_first(&sim, B, Kind::Normal).is_some());
    assert!(n100_first(&sim, A, Kind::Normal).is_some());
    assert_eq!((n100_ignored(&sim, A), n100_ignored(&sim, B)), (0, 0));
}

/// N100 (e)'s world, but B, which holds A's new keys, shows roster epoch 7 as A does.
/// A, which is O, answers under the submitted key and is not behind: the submitted key
/// alone has it drop B's `PK1`s before its apply, counted, with no alarm, and the one
/// sent again after the apply is answered.
#[test]
fn n100_e_a_peer_that_shows_no_higher_epoch_has_its_pk1_dropped_until_the_apply() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(2_000), A, Do::ApplyRotation),
        (When::At(2_000), A, Do::Roster(8)),
    ];
    let sim = n100("N100 (e), the peer shows 7", hands, 5_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_sized(&sim, B, N100_PK1), vec![1_004, 1_504, 2_504]);
    assert_eq!(n100_ignored(&sim, A), 2, "A drops the two before its apply");
    assert_eq!(
        n100_sized(&sim, A, N100_PK2),
        vec![2_505],
        "A answers the first PK1 after its apply, and none before"
    );
    assert!(n100_first(&sim, A, Kind::Normal).is_some());
    assert!(n100_first(&sim, B, Kind::Normal).is_some());
}

/// A session answered under a key that is then withdrawn, as above, and at 3 s A's
/// roster reaches the epoch B showed. A is level, and the session is still one in which
/// no exchange runs at A: every `PK1` of B's is dropped there, counted, with no answer
/// and no alarm, before that step and after it.
#[test]
fn a_session_answered_under_a_key_then_withdrawn_stays_barred_when_level() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(1_600), A, Do::WithdrawRotation),
        (When::At(3_000), A, Do::Roster(8)),
    ];
    let sim = n100("a submitted key withdrawn; then level", hands, 32_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![1_004, 1_504, 2_504, 4_504, 8_504, 16_504, 24_504],
        "B's PK1s: three before A is level, four after"
    );
    assert_eq!(
        n100_ignored(&sim, A),
        7,
        "A drops every one: counted, before it is level and after"
    );
    assert!(n100_sized(&sim, A, N100_PK2).is_empty(), "A answers none");
    assert_eq!(n100_first(&sim, A, Kind::Normal), None, "no normal session");
    assert_eq!(n100_first(&sim, B, Kind::Normal), None);
}

/// The withdrawal between the RESP and its CONF, as above, and at 2 s A's roster reaches
/// the epoch B showed. The session the CONF made is barred by the withdrawn key, not by
/// A's having been behind: level, A still drops every `PK1`.
#[test]
fn a_conf_after_the_withdrawal_makes_a_session_barred_when_level() {
    let hands = vec![
        (When::At(0), A, Do::SubmitN55),
        (When::At(0), B, Do::TakeRotation),
        (When::At(0), B, Do::Roster(8)),
        (When::At(1_000), B, Do::TrySendIp),
        (When::At(1_002), A, Do::WithdrawRotation),
        (When::At(2_000), A, Do::Roster(8)),
    ];
    let sim = n100("a CONF after the withdrawal; then level", hands, 20_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, A, Kind::Restricted), Some(1_003));
    assert_eq!(
        n100_sized(&sim, B, N100_PK1),
        vec![1_004, 1_504, 2_504, 4_504, 8_504, 16_504],
        "B's PK1s: two before A is level, four after"
    );
    assert_eq!(n100_ignored(&sim, A), 6, "A drops every one: counted");
    assert!(n100_sized(&sim, A, N100_PK2).is_empty(), "A answers none");
    assert_eq!(n100_first(&sim, A, Kind::Normal), None, "no normal session");
}

/// The rotated machine as R, its key withdrawn at 1.5 s as above, and at 3 s its roster
/// reaches the epoch A showed. Level, B still starts no exchange in the session it
/// answered under the withdrawn key: no `PK1` ever goes on it.
#[test]
fn r_starts_no_exchange_in_a_session_answered_under_a_key_then_withdrawn_when_level() {
    let mut hands = vec![(When::At(0), B, Do::SubmitV13)];
    hands.extend(n100_a_takes(0));
    hands.push((When::At(1_000), A, Do::TrySendIp));
    hands.push((When::At(1_500), B, Do::WithdrawRotation));
    hands.push((When::At(2_000), B, Do::Refresh));
    hands.push((When::At(3_000), B, Do::Roster(8)));
    let sim = n100("R after a withdrawal; then level", hands, 30_000);
    assert!(sim.alarms.is_empty(), "no alarm: {:?}", sim.alarms);
    assert_eq!(n100_first(&sim, B, Kind::Restricted), Some(1_003));
    assert!(
        n100_sized(&sim, B, N100_PK1).is_empty(),
        "B starts no exchange in it, behind or level: {:?}",
        n100_sized(&sim, B, N100_PK1)
    );
    assert_eq!(n100_first(&sim, B, Kind::Normal), None);
    assert_eq!(
        n100_inits(&sim),
        vec![(1_000, "A")],
        "and no handshake follows"
    );
}
