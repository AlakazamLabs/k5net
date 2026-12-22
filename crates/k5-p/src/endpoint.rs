//! The endpoint: one machine's whole K5P state, tying the other modules together.
//!
//! It owns the responder and, for each member of the roster, the initiator's state
//! machine, the sessions, the control-message state of each session, and the pair-key
//! machine for that pair's role. It still does no I/O, has no clock and draws no
//! randomness: the caller hands it datagrams, the time and an [`Entropy`], and gets
//! back what to send, what to deliver and what happened.
//!
//! **Memory:** state exists for roster members only, and is created by
//! [`Endpoint::set_member`]. A datagram from anyone else allocates nothing.
//!
//! Not here: where a datagram is sent (the path rules), the real duplicate filter and
//! budgets (the [`Gate`] the caller supplies), sealing stored keys on disk, and join
//! sessions.

use core::cell::Cell;
use core::ops::Range;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use k5p_crypto::{CryptoError, KEM_EK_LEN, KemKeyPair, Provider, XNONCE_LEN, Zeroizing};
use zeroize::Zeroize;

use crate::control::{ControlReassembly, ControlSender};
use crate::ctypes::{self, Carrier, Direction};
use crate::exchange::{
    self, ExchangeRandom, KeyStore, Other, Pair, Refresher, SessionInfo, SessionKind, StoredKey,
};
use crate::handle::{RxLane, TxLane};
use crate::handshake::{InitRandom, InitiatorPsk, RespRandom};
use crate::initiator::{Event as InitiatorEvent, Initiator, Start, State as InitiatorState, Step};
use crate::keys::Secret;
use crate::lane::{Accepted, MARKS, Mark};
use crate::pairkey::{Frame, is_refresher};
use crate::responder::{
    Admit, Arrival, ConfOutcome, Directory, Gate, InitAnswer, ReceiveTables, Responder,
    ResponderDraws, ResponderRandom, Source, StaticKey, Submitted,
};
use crate::session::{
    Dropped as SessionDropped, Kind, PeerSessions, RESTRICTED_AFTER_MS, Role, SendRefused, Session,
    SessionParams, Slot, SlotList, What,
};
use crate::wire::{
    Class, Conf, CookieReply, Fragment, FragmentOf, PacketType, Payload1, PrincipalKind, Resp,
    Suite, Suites, Transport,
};

/// What an INIT draws after its index, in this order (K5P §10, "what a machine draws").
pub struct InitSecrets {
    /// The ephemeral X25519 secret key (32 bytes).
    pub e_i: Secret,
    /// The seed `d ‖ z` of the ephemeral ML-KEM key pair (64 bytes).
    pub kem_seed: Zeroizing<[u8; 64]>,
}

/// What a RESP draws after its index, in this order (K5P §10).
pub struct RespSecrets {
    /// The ephemeral X25519 secret key (32 bytes).
    pub e_r: Secret,
    /// The randomness `m` of the ML-KEM encapsulation (32 bytes).
    pub kem_randomness: Zeroizing<[u8; 32]>,
}

/// The random values the endpoint needs, one method per purpose. The caller draws them
/// from the operating system; tests hand over fixed ones.
///
/// **The order of the draws is K5P §10's** ("what a machine draws, and in what order"),
/// and the endpoint asks in that order: for an INIT [`init_index`](Self::init_index),
/// then [`index`](Self::index) while the value is in use here, and only then
/// [`init_secrets`](Self::init_secrets); for a RESP [`resp_index`](Self::resp_index),
/// [`index`](Self::index) likewise, then [`resp_secrets`](Self::resp_secrets); for a
/// cookie reply [`cookie_nonce`](Self::cookie_nonce) alone; at the start and at each
/// rotation [`rotation`](Self::rotation); [`exchange`](Self::exchange) when a `PK1` with
/// a new `xid` or a `PK2` is built; [`jitter`](Self::jitter) each time a back-off wait
/// is set. A value is asked for when the message that uses it is built, and not before:
/// a message that is not built draws nothing. A source that takes its bytes from one
/// stream implements each of those methods as one read of the stream, and then its
/// stream is read in §10's order. [`init`](Self::init) and
/// [`responder`](Self::responder) are for a source that makes a message's values
/// together (fixed ones, given by name): the endpoint itself calls neither.
pub trait Entropy {
    /// The values of one INIT, made together. The endpoint does not call it: it is what
    /// [`init_index`](Self::init_index) and [`init_secrets`](Self::init_secrets) give by
    /// default.
    fn init(&mut self) -> InitRandom;
    /// The values of one RESP and one cookie reply, made together. The endpoint does not
    /// call it: see [`init`](Self::init).
    fn responder(&mut self) -> ResponderRandom;
    /// An INIT's index: the first value drawn for it (K5P §4, draft 70). With it a
    /// source may hand over the INIT's other values, if it has made them already (by
    /// default: [`init`](Self::init)'s, made together); a source that reads one stream
    /// hands over `None`, and is asked by [`init_secrets`](Self::init_secrets) once an
    /// unused index has come.
    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        let InitRandom {
            sender_index,
            e_i,
            kem_seed,
        } = self.init();
        (sender_index, Some(InitSecrets { e_i, kem_seed }))
    }
    /// An INIT's ephemeral values, asked for after its index, and only when
    /// [`init_index`](Self::init_index) handed over none.
    fn init_secrets(&mut self) -> InitSecrets {
        let InitRandom { e_i, kem_seed, .. } = self.init();
        InitSecrets { e_i, kem_seed }
    }
    /// A RESP's index: the first value drawn for it. As
    /// [`init_index`](Self::init_index).
    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        let RespRandom {
            sender_index,
            e_r,
            kem_randomness,
        } = self.resp();
        (
            sender_index,
            Some(RespSecrets {
                e_r,
                kem_randomness,
            }),
        )
    }
    /// A RESP's ephemeral values, asked for after its index, and only when
    /// [`resp_index`](Self::resp_index) handed over none.
    fn resp_secrets(&mut self) -> RespSecrets {
        let RespRandom {
            e_r,
            kem_randomness,
            ..
        } = self.resp();
        RespSecrets {
            e_r,
            kem_randomness,
        }
    }
    /// The values of one pair-key exchange.
    fn exchange(&mut self) -> ExchangeRandom;
    /// A new biscuit key and a new cookie key.
    fn rotation(&mut self) -> (Secret, Secret);
    /// One random byte, for a back-off.
    fn jitter(&mut self) -> u8;
    /// One more index, asked for when the index of an INIT or a RESP just drawn is in
    /// use at this machine (K5P §4, draft 65: it draws again until the value is
    /// unused, before it builds the message, and before any other value of that
    /// message is drawn: draft 70). As given: the index of another
    /// [`init`](Self::init) draw. A source that reads one stream reads 4 bytes; a test
    /// that hands out fixed values gives the next one it means.
    fn index(&mut self) -> u32 {
        self.init().sender_index
    }
    /// The values of one RESP alone, made together. The endpoint does not call it: it
    /// is what [`resp_index`](Self::resp_index) and
    /// [`resp_secrets`](Self::resp_secrets) give by default. By default
    /// [`responder`](Self::responder)'s.
    fn resp(&mut self) -> RespRandom {
        self.responder().resp
    }
    /// A cookie reply's nonce alone, drawn only when a cookie reply is sealed. By
    /// default [`responder`](Self::responder)'s.
    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN] {
        self.responder().cookie_nonce
    }
}

/// The responder's random values, each drawn from an [`Entropy`] only when it is used:
/// an INIT that is dropped, or answered with a cookie reply, draws no RESP's values. A
/// RESP's index is one that is unused here (K5P §4, draft 65: a RESP is never sent under
/// an index in use; §4.5 step 5 still tests the CONF, since nothing is kept for a RESP
/// that is out): drawn again by [`Entropy::index`] while it is in use.
struct Draws<'a> {
    by_index: &'a HashMap<u32, [u8; 16]>,
    entropy: &'a mut dyn Entropy,
    /// [`Counters::randomness_broken`]: counted when no unused index comes (draft 66).
    broken: &'a mut u64,
    /// [`Counters::randomness_broken_last_ms`], and the instant of this call.
    last: &'a mut Option<u64>,
    now_ms: u64,
}

impl ResponderDraws for Draws<'_> {
    fn resp(&mut self) -> Option<RespRandom> {
        // §4 (draft 70), §10: the index first, again while it is in use; the
        // ephemeral values only once an unused one has come.
        let (first, made) = self.entropy.resp_index();
        let Some(sender_index) = unused_index(self.by_index, first, self.entropy) else {
            *self.last = Some(self.now_ms);
            *self.broken += 1;
            return None;
        };
        let RespSecrets {
            e_r,
            kem_randomness,
        } = made.unwrap_or_else(|| self.entropy.resp_secrets());
        Some(RespRandom {
            sender_index,
            e_r,
            kem_randomness,
        })
    }
    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN] {
        self.entropy.cookie_nonce()
    }
}

/// How often an index is drawn again before the attempt is left (K5P §4, draft 66: "after
/// 32 further draws that were all in use the machine stops drawing"; it is counted in
/// [`Counters::randomness_broken`]).
const INDEX_DRAWS: usize = 32;

/// Who this machine is.
pub struct Identity {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// The network.
    pub network_id: [u8; 32],
    /// Its static X25519 secret key.
    pub static_secret: Secret,
    /// Its static ML-KEM key pair.
    pub kem: KemKeyPair,
    /// Whether it is a hub.
    pub hub: bool,
}

/// Settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The suites this machine lists: the `suites` of its own roster record as it
    /// holds it when it starts (`k5p-control-v1.md` §3.3; K5P §4.1, "Which suite").
    /// [`Endpoint::set_suites`] changes it when an entry does. It is no preference: the
    /// suite of a handshake follows from this list and the peer's
    /// ([`Member::suites`]), and nothing here chooses one.
    pub suites: Suites,
    /// The lanes it offers and at most agrees to.
    pub lanes: u8,
    /// The size of a control message's segments. The path's size decides it.
    pub control_segment_len: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            // Suite 2 alone, which every machine lists (control §3.3): a caller that
            // gives no list gets the slower cipher, never a handshake nobody answers.
            suites: Suites::TWO,
            lanes: 2,
            control_segment_len: 1_200,
        }
    }
}

/// One member or hub, as the roster has it.
///
/// Built with [`Member::new`]; it may gain fields.
#[derive(Clone)]
#[non_exhaustive]
pub struct Member {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its static X25519 public key.
    pub static_key: [u8; 32],
    /// Its static ML-KEM encapsulation key.
    pub kem_key: Box<[u8; KEM_EK_LEN]>,
    /// Whether it is a hub.
    pub hub: bool,
    /// Whether a suspension notice is in force against it.
    pub suspended: bool,
    /// Whether its lease is out on every path it has.
    pub lease_out: bool,
    /// The suites its roster record lists, as this machine holds that record
    /// (`k5p-control-v1.md` §3.3).
    pub suites: Suites,
}

impl Member {
    /// A member that is not a hub, not suspended, with its lease in, and that lists
    /// suite 2 alone until [`Member::suites`] says what its record lists (every machine
    /// lists suite 2, control §3.3).
    pub fn new(peer_id: [u8; 16], static_key: [u8; 32], kem_key: Box<[u8; KEM_EK_LEN]>) -> Self {
        Member {
            peer_id,
            static_key,
            kem_key,
            hub: false,
            suspended: false,
            lease_out: false,
            suites: Suites::TWO,
        }
    }

    /// Marks it as a hub.
    pub fn hub(mut self, hub: bool) -> Self {
        self.hub = hub;
        self
    }

    /// The suites its record lists.
    pub fn suites(mut self, suites: Suites) -> Self {
        self.suites = suites;
        self
    }
}

/// Where a datagram goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To {
    /// To this peer, by whatever path the path rules choose.
    Peer([u8; 16]),
    /// Back to the address a handshake message came from: a RESP, a cookie reply, an
    /// ACK (§4).
    Source(Source),
}

/// One of the caller's sockets (or of the addresses a socket sends from), named by the
/// caller. This file carries the name and never reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Local(pub u16);

/// Where the RESP that made a session came from, as its datagram arrived
/// (`k5p-paths-v1.md` §1, cause 3: the initiator's path to the address an accepted RESP
/// came from).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RespFrom {
    /// The source the caller gave with the RESP's datagram, its address and its port:
    /// what the datagram came from, which behind a NAT is not where the INIT was sent.
    /// For a RESP taken out of a relay envelope it is the relayed path's name
    /// ([`Endpoint::relayed_datagram_in_place`]).
    pub source: Source,
    /// The socket the datagram arrived on, if the caller named it
    /// ([`Endpoint::datagram_in_place_on`]); `None` if it gave the datagram by an entry
    /// that names none.
    pub local: Option<Local>,
}

/// A datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Where it goes.
    pub to: To,
    /// The session it was sealed under (this machine's index for it), for a transport
    /// packet: the path rules pick the table by it (`k5p-paths-v1.md` §1). `None` for a
    /// handshake message, a fragment or a cookie message, which no session sealed.
    pub session: Option<u32>,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether it is a resend: a handshake datagram sent because the §9.1 timer of its
    /// handshake fired while the handshake waits for the RESP (the INIT again at 1 s
    /// and at 3 s, whole or in fragments, and the cookie request that goes with it or
    /// in its place). `false` for everything else: a first INIT, the INIT that answers a
    /// cookie reply, a CONF and its repeats, a RESP, an ACK, a cookie reply, and every
    /// datagram of a session. The caller chooses the path by it (`k5p-paths-v1.md` §9,
    /// draft 27: a resend goes on the next relayed path of the handshake's ranking;
    /// every other datagram of a handshake goes on the path of the transmission it
    /// belongs to, however long after it). It is told by its cause and never by the
    /// time since the datagram before.
    pub resend: bool,
}

/// A packet for the layer above.
#[derive(Debug)]
pub struct Delivered {
    /// The peer it came from.
    pub peer: [u8; 16],
    /// The session it came on (this machine's index for it).
    pub session: u32,
    /// Its class.
    pub class: Class,
    /// Its lane.
    pub lane: u8,
    /// The plaintext, with its padding.
    pub packet: Zeroizing<Vec<u8>>,
}

/// A whole control message this file doesn't handle itself (every `ctype` but the pair
/// key's), which its session may carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlIn {
    /// The peer it came from.
    pub peer: [u8; 16],
    /// The session it came on.
    pub session: u32,
    /// The frame type.
    pub ctype: u8,
    /// The body.
    pub body: Vec<u8>,
}

/// Something that happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A session became Established.
    Established {
        /// The peer.
        peer: [u8; 16],
        /// This machine's index for the session.
        session: u32,
        /// What it may carry.
        kind: Kind,
        /// The lanes agreed: `lanes_agreed` (§4.2).
        lanes: u8,
        /// The PEER's roster epoch and the first 8 bytes of its roster head, as its
        /// handshake payload showed them (control §4.1 step 1). At an initiator: the
        /// RESP's payload 2 of this session's handshake. At a responder: payload 1 of
        /// the last INIT of this peer that was answered, which is this session's
        /// unless the peer had two handshakes under way (the responder keeps nothing
        /// between a RESP and its CONF, §4.4, so the values are kept per peer, not per
        /// handshake). Zeros if no payload of the peer has been seen.
        roster: (u64, [u8; 8]),
        /// Whether this session came up after a gap: at this moment the machine holds no
        /// OTHER normal session with the peer that is Established, not yet over and not
        /// dead. A dead one does not count (§8.4: `DEAD_AFTER` has fired on it and
        /// nothing has authenticated on it since). So it is false at a rekey, where the
        /// session being replaced is alive, and true at first contact and when the peer
        /// restarted and the old session was found dead. A caller that asks afterwards
        /// cannot tell: by then the old session has moved to another slot.
        after_gap: bool,
        /// For a session this machine INITIATED: where the RESP that made it came from
        /// (the source of that datagram, with its port, and the socket it arrived on),
        /// kept from the moment the RESP was accepted. This event comes later, at the
        /// peer's first authenticated packet (§5), which may come from elsewhere: this
        /// is the RESP's, not that packet's. `None` for a session this machine answered:
        /// a responder takes no address from a handshake (`k5p-paths-v1.md` §3).
        resp_from: Option<RespFrom>,
    },
    /// A control-only session is a normal session from this moment: `admit(peer)`
    /// became yes while this machine held one made so by the lease (K5P §5, draft 69).
    /// It is the session [`Event::Established`] named with `kind` control-only, the
    /// same index, keys, counters and age; it counts as having become Established when
    /// its handshake completed, and §5's rule says whether it is now the current session
    /// ([`Endpoint::session`] tells). **No handshake was made, and nothing was or is to
    /// be sent because of it.** For every rule that speaks of a normal session becoming
    /// Established with the peer, this moment is one (§8.5's erasure of a restricted
    /// session, which has been done and is told by [`Event::Erased`]; the list of
    /// `k5p-paths-v1.md` §7.1).
    ///
    /// [`Endpoint::set_member`] has no output: the event is handed over with the next
    /// [`Output`] of any call, and makes no deadline of its own. A caller that wants it
    /// at once calls [`Endpoint::tick`]. The moment is the latest instant the endpoint
    /// was given ([`Endpoint::clock`]).
    Promoted {
        /// The peer.
        peer: [u8; 16],
        /// This machine's index for the session.
        session: u32,
        /// The lanes agreed at its handshake: a normal session's lanes from now.
        lanes: u8,
    },
    /// A session's keys were erased.
    Erased {
        /// The peer.
        peer: [u8; 16],
        /// This machine's index for the session.
        session: u32,
    },
    /// A pair-key tag did not verify (§8.6). One event for each wrong tag; the alarm in a
    /// machine's status is one for each peer, and names what this carries (draft 104).
    Alarm {
        /// The peer.
        peer: [u8; 16],
        /// The address the wrong tag was counted against: where the session's handshake
        /// came from (the INIT's source for a session this machine answered, the RESP's
        /// for one it began), an IPv4 address as itself (IPv4-mapped), anything else as
        /// its /64 with the rest zero, so a relayed name is its pair (relay §5).
        address: [u8; 16],
        /// The instant (this endpoint's clock, ms) at which pair-key frames from that
        /// address are taken again, if this wrong tag muted it; `None` if it is not
        /// muted.
        muted_until_ms: Option<u64>,
    },
    /// The pair keys stored for this peer changed: seal them on disk.
    KeysChanged {
        /// The peer.
        peer: [u8; 16],
    },
}

/// A transport packet that authenticated (§6: its tag verified and the replay window took
/// it as new) and is handed over nowhere else: not an IP packet and not a probe.
///
/// It is an empty packet (a keepalive, the ACK), one segment of a control message (every
/// segment gives one, whether or not it completes its message, and whatever becomes of
/// the message), or a packet its session may not carry, dropped after it authenticated
/// (§6). The path rules mark a path alive by it and count it in their reports
/// (`k5p-paths-v1.md` §4, §7.3). So each packet that authenticates leaves exactly one
/// trace: an IP packet handed over, an entry of [`Output::probes`], or one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    /// The peer it came from.
    pub peer: [u8; 16],
    /// The session it came on (this machine's index for it).
    pub session: u32,
    /// Its lane.
    pub lane: u8,
    /// Whether it was an empty packet.
    pub empty: bool,
}

/// What one call asks of the caller.
#[derive(Debug, Default)]
pub struct Output {
    /// Datagrams to send, in order.
    pub send: Vec<Datagram>,
    /// IP packets to deliver.
    pub ip: Vec<Delivered>,
    /// Path probes, for the path rules.
    pub probes: Vec<Delivered>,
    /// Packets that authenticated and are neither an IP packet nor a probe, for the path
    /// rules: at most one for a datagram.
    pub heard: Vec<Heard>,
    /// Control messages for the layers above.
    pub control: Vec<ControlIn>,
    /// What happened.
    pub events: Vec<Event>,
}

impl Output {
    /// Empties every list and keeps their storage, so one `Output` serves call after
    /// call without allocating.
    pub fn clear(&mut self) {
        self.send.clear();
        self.ip.clear();
        self.probes.clear();
        self.heard.clear();
        self.control.clear();
        self.events.clear();
    }
}

/// An IP packet opened where it lay ([`Endpoint::datagram_in_place`]).
#[derive(Clone, Debug)]
pub struct OpenedIp {
    /// The peer it came from.
    pub peer: [u8; 16],
    /// The session it came on (this machine's index for it).
    pub session: u32,
    /// Its class.
    pub class: Class,
    /// Its lane.
    pub lane: u8,
    /// Where the plaintext, with its padding, now is in the datagram's buffer.
    pub plaintext: Range<usize>,
}

/// The first byte of every relayed source's name (`k5p-relay-v1.md` §5), and of no
/// address a datagram may come from (§4): the multicast prefix.
pub const RELAY_NAME_FIRST: u8 = 0xFF;

/// What was dropped, and why. Counters only ever grow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Datagrams that were malformed, unauthentic, for no session, or refused by a rule.
    pub dropped: u64,
    /// Times this machine drew an index for an INIT or a RESP, found it in use, drew 32
    /// more, and found every one in use (K5P §4, draft 66): it then started no attempt,
    /// or dropped the INIT. With a working source of randomness this stays 0; anything
    /// above 0 is the alarm "the source of randomness is broken", which the daemon's
    /// status shows.
    pub randomness_broken: u64,
    /// When that last happened, on this endpoint's clock (ms); `None` while the count is
    /// 0. The alarm is one however often it happens, "with the count and when the last
    /// one was" (K5P §4, draft 104). Not a count: it moves to each later instant.
    pub randomness_broken_last_ms: Option<u64>,
    /// Authentic packets a session may not carry (§6): IP on a hub session, data on a
    /// session without data.
    pub limited: u64,
    /// Control messages whose `ctype` their session may not carry, or that are
    /// undefined.
    pub ctype_refused: u64,
    /// Datagrams that came outside a relay envelope with a source address beginning
    /// `FF` (§4, draft 46): dropped before anything else.
    pub relay_name_outside_envelope: u64,
    /// Packets taken out of a relay envelope whose principal is not the peer that the
    /// envelope's path set names (relay §4, peer step 4): dropped before they are
    /// opened, answered or acted on. A transport packet is judged by the session its
    /// index names, before it is opened, so this counts a forgery under another
    /// peer's index as well as a packet a hub sent down the wrong path.
    pub relay_wrong_principal: u64,
    /// Pair-key frames ignored by a rule of §8.4 or §8.6.
    pub pair_key_ignored: u64,
    /// `PK_PING` frames sent (§8.5: a restricted session became Established beside a
    /// current session that counts).
    pub pair_key_pings: u64,
}

/// One control message to send.
#[derive(Clone, Copy, Debug)]
pub struct ControlOut<'a> {
    /// The frame type.
    pub ctype: u8,
    /// The body.
    pub body: &'a [u8],
}

/// One IP packet to send.
#[derive(Clone, Copy, Debug)]
pub struct IpOut<'a> {
    /// Its class: 0 or 2.
    pub class: Class,
    /// The lane it goes on.
    pub lane: u8,
    /// The packet, padded with zeros to a multiple of 16 bytes.
    pub packet: &'a [u8],
}

/// Where [`Endpoint::seal_ip_in_place`] sealed a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// This machine's index of the session it was sealed under.
    pub session: u32,
    /// The packet's counter on its lane.
    pub counter: u64,
}

/// The counter a sealed transport packet carries in its header (§6: bytes 8 to 15).
pub(crate) fn counter_in(packet: &[u8]) -> u64 {
    let mut c = [0u8; 8];
    c.copy_from_slice(&packet[8..16]);
    u64::from_le_bytes(c)
}

/// Why something could not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The peer is not in the roster.
    NoSuchPeer,
    /// There is no session that may carry it.
    NoSession,
    /// The session that would carry it may not carry this (§6, the `ctype` table).
    NotAllowed,
    /// A handshake is already under way, or its back-off has not passed.
    Busy,
    /// The provider refused.
    Crypto,
}

enum Machine {
    R(Refresher),
    O(Other),
    /// No pair key: a join principal, which runs no exchange (§4.9).
    None,
}

impl Machine {
    fn key_to_name(&self) -> Option<&StoredKey> {
        match self {
            Machine::R(r) => r.key_to_name(),
            Machine::O(o) => o.key_to_name(),
            Machine::None => None,
        }
    }

    fn key_named(&self, id: &[u8; 8]) -> Option<&Secret> {
        match self {
            Machine::R(r) => r.key_named(id),
            Machine::O(o) => o.key_named(id),
            Machine::None => None,
        }
    }

    fn on_session_erased(&mut self, id: u32) {
        match self {
            Machine::R(r) => r.on_session_erased(id),
            Machine::O(o) => o.on_session_erased(id),
            Machine::None => {}
        }
    }

    fn next_deadline(&self) -> Option<u64> {
        match self {
            Machine::R(r) => r.next_deadline(),
            Machine::O(o) => o.next_deadline(),
            Machine::None => None,
        }
    }
}

/// What the endpoint keeps beside each session.
struct Meta {
    info: SessionInfo,
    kind: Kind,
    role: Role,
    /// The pair key the session's handshake used.
    named: Option<[u8; 8]>,
    established: bool,
    /// When it became Established at this machine (meaningful once `established`).
    established_ms: u64,
    /// The suspended member's door (control §7), at either end.
    door: bool,
    /// At a door: this machine is the one the suspension is against, so this is the
    /// member's end (§2, draft 72), whatever the other end is.
    behind: bool,
    /// A join session on which `J_DONE` has passed (§4.9, draft 61): sent here by a hub,
    /// or delivered here to a joiner. From then it carries the roster frames too.
    join_done: bool,
    /// It was made with a previous static key, this machine's or the peer's (§2, draft
    /// 42): no pair-key exchange runs in it (§8.4).
    old_key: bool,
    /// This machine answered it under a static key it had submitted and has not applied
    /// (§8.4, draft 101; the biscuit's `flags` bit 2): no pair-key exchange runs in it
    /// here until the apply, from which it is a session made with current keys. For good
    /// if that key was withdrawn.
    submitted: bool,
    /// At the initiator: the roster epoch the peer showed in this session's handshake
    /// (RESP's payload 2). While it is above this machine's own, the machine takes no
    /// part in a pair-key exchange here (§8.4, draft 105). Not read at a responder.
    shown_epoch: u64,
    /// At the responder: the biscuit's `flags` bit 3 (§4.4, draft 106): this machine
    /// answered the INIT while behind the initiator on the roster. Such a session takes
    /// part in no exchange while this machine's epoch is below the one that peer's
    /// latest INIT showed (§8.4). Never set at an initiator.
    answered_behind: bool,
    tx: ControlSender,
    rx: ControlReassembly,
    /// The ACK, kept to answer a repeated CONF with the same bytes.
    ack: Option<Vec<u8>>,
    /// The biscuit number that created it, at the responder.
    biscuit_no: Option<u64>,
    /// The lanes agreed.
    lanes: u8,
    /// At the initiator: where the RESP came from, for [`Event::Established`].
    resp_from: Option<RespFrom>,
}

/// A handshake this machine has started and not finished.
struct Attempt {
    index: u32,
    /// The suite of its INIT, which the session it makes has (§4.1): the pair's when
    /// it began, whatever the two lists say by its end.
    suite: Suite,
    /// The key the INIT names, with its id: a pair key, or for a join the invite's id
    /// and its join key.
    psk: Option<([u8; 8], Secret)>,
    /// Whether it is a join.
    join: bool,
    /// It was begun with this machine's previous static key, whose 24 hours end at
    /// this instant (§2): the handshake is abandoned then, and a session it makes
    /// ends then.
    old_until: Option<u64>,
}

/// What makes a principal a join principal rather than a roster member (§4.9).
enum Join {
    /// At a hub: a live invite, its join key, and the static key it is bound to once a
    /// join CONF has created a session.
    Invite {
        psk: Secret,
        bound: Option<[u8; 32]>,
        /// The invite has ended (§4.9, draft 60): no new join handshake is answered on
        /// it, and a join session that is up goes on until its own end.
        over: bool,
    },
    /// At the joiner: the hub it is joining through, and the hub's list once the
    /// joiner holds the hub's record (§4.9: `J_NONCE` brings it). Until then every
    /// handshake of the join is in suite 2.
    Hub {
        invite_id: [u8; 8],
        psk: Secret,
        suites: Option<Suites>,
    },
}

/// The suite of an INIT to a peer (§4.1, "Which suite"; §4.9, "The joiner's suite"):
/// from this machine's list and the peer's, and from nothing else. `None`: the two
/// list no suite in common.
fn suite_for(own: Suites, state: &PeerState) -> Option<Suite> {
    match &state.join {
        Some(Join::Hub { suites: None, .. }) => Some(Suite::ChaChaPoly),
        Some(Join::Hub {
            suites: Some(hub), ..
        }) => own.pair(*hub),
        _ => own.pair(state.member.suites),
    }
}

/// The principal of an invite: its id followed by 8 zero bytes (§4.2).
fn invite_principal(invite_id: &[u8; 8]) -> [u8; 16] {
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(invite_id);
    principal
}

struct PeerState {
    member: Member,
    /// Its previous static key and the instant its 24 hours end on this machine's
    /// clock (§2): accepted as its `S_i` until then. At most one.
    previous_static: Option<([u8; 32], u64)>,
    /// The roster epoch and head its last handshake payload showed (payload 1 of an
    /// INIT this machine answered, payload 2 of a RESP it accepted).
    last_roster: Option<(u64, [u8; 8])>,
    /// The roster epoch the peer's latest answered INIT showed in its payload 1 (§8.4,
    /// draft 106): what a session this machine answered while behind waits for.
    last_init_epoch: Option<u64>,
    /// This machine's own roster epoch, as [`Endpoint::set_roster`] last gave it.
    my_epoch: u64,
    /// While this machine holds a previous static key: flipped by every handshake
    /// with this peer that gives up, so the next attempt uses the other key (control
    /// §3.4).
    other_key_next: bool,
    initiator: Initiator,
    attempt: Option<Attempt>,
    /// The session of a handshake this machine initiated, between its CONF and the
    /// first packet that authenticates on it. It is not among the peer's sessions yet:
    /// a session is current from when it becomes Established, not before (§5).
    awaiting: Option<Session>,
    /// A handshake was started because the current session looked dead (`DEAD_AFTER`),
    /// and nothing has been seen to authenticate on that session since.
    dead_attempts: bool,
    /// A normal or control-only session with the peer counted for the pair-key tests
    /// when this was last looked at (§8.4, [`PeerState::better_counts`]). The moment it
    /// stops being so while a restricted session is Established is R's trigger (draft
    /// 50).
    had_better: bool,
    /// The current session counted for those tests when last looked at: the instant
    /// `DEAD_AFTER` judges it dead is then a deadline of the endpoint's.
    current_counted: bool,
    /// `RESTRICTED_AFTER` (§8.5, draft 56): `None` while a normal or control-only session
    /// with the peer counts (§8.4); otherwise the instant the last one stopped counting
    /// or was erased, as first seen, or 0 if none has counted since this state was made.
    /// A restricted session's 45 s run from the later of this and its own Established.
    alone_since: Option<u64>,
    /// The instant this peer's timers last ran ([`Endpoint::tick`]): a session's
    /// `DEAD_AFTER` instant after it is a deadline while a session counts, so that the
    /// moment the last one stops counting is seen when it comes.
    timers_ms: u64,
    /// Handshakes started by hand ([`Endpoint::connect_by_hand`]), for the status.
    hand_starts: u64,
    /// The caller has something to send to this peer and no session exists (§9.1,
    /// draft 41): a standing want, given once by [`Endpoint::connect`] or by a send.
    /// While it stands the machine starts the next attempt itself when the back-off's
    /// wait ends. It ends when a session exists, when the caller withdraws it, or with
    /// the peer.
    wants: bool,
    /// The door of §2 was erased at this member because its suspension ended here: it
    /// starts a handshake with that hub at once (§9.3's row, draft 69). The instant it
    /// was owed from; the tick of that instant starts it.
    handshake_owed: Option<u64>,
    /// §2 and §9.1 (draft 101): a handshake owed since this instant because an entry
    /// that changed static keys was applied: the pair holds only a restricted session
    /// made with a previous key, or a standing want's handshake was given up. The tick
    /// of that instant starts it, not held by the back-off.
    apply_owed: Option<u64>,
    /// §2 (draft 101): this machine's handshake with this index had its CONF out when
    /// the peer's static keys changed here. It goes on; when its session becomes
    /// Established the rule above is looked at again.
    apply_at_established: Option<u32>,
    /// This machine is behind the door with this peer (§2, draft 74): a suspension
    /// against this machine is in force here and the peer is a hub. Every session with
    /// it is then under the door's limits at this end and carries no IP packet,
    /// whenever it was made.
    behind: bool,
    /// Test hook (N76): the pair-key machine takes what it is sent and answers nothing.
    /// The `ctype` of each frame it took so.
    #[cfg(feature = "test-hooks")]
    muted: Option<Vec<u8>>,
    sessions: PeerSessions,
    metas: HashMap<u32, Meta>,
    machine: Machine,
    /// Set for a join principal; `None` for a roster member.
    join: Option<Join>,
    /// At a joiner: a `J_DONE` has been delivered on a join session with this principal
    /// (§4.9, draft 64). From then this machine starts no join handshake with it again,
    /// for any cause: the hub ended the invite as it sent the `J_DONE`, and would drop
    /// the INIT after its public-key work.
    join_over: bool,
    /// The most lanes offered to and agreed with this peer from its next handshake
    /// ([`Endpoint::set_lanes`]); `None`: `Config::lanes`.
    lanes: Option<u8>,
}

impl PeerState {
    /// Whether the current session exists, is Established, and counts for the pair-key
    /// tests (§8.4: `DEAD_AFTER` has not judged it dead).
    fn current_counts(&self, now_ms: u64) -> bool {
        self.sessions.get(Slot::Current).is_some_and(|s| {
            !s.is_over(now_ms)
                && !s.looks_dead(now_ms)
                && self
                    .metas
                    .get(&s.local_index())
                    .is_some_and(|m| m.established)
        })
    }

    /// The first normal or control-only session with the peer that counts (§8.4, L539,
    /// draft 57): one that is Established and not over, in whichever slot it is
    /// (current, previous, control-only) and whichever static keys it was made with,
    /// unless it is dead.
    ///
    /// **Dead** ([`PeerState::is_dead`], K5P draft 58): `DEAD_AFTER` has
    /// fired on it while it was the current session and nothing has authenticated on
    /// it since. A previous session is never judged dead by its own silence; a control-
    /// only session never is.
    ///
    /// **The one test** for every place that asks what counts: §8.5's "only session"
    /// (`RESTRICTED_AFTER`, [`PeerState::note_alone`]), the second form of R's trigger
    /// (`had_better`), and through [`PeerState::best`] the pair-key machines' tests (R's
    /// trigger when a restricted session comes, the `PK1`, `PK3` and `PK_REQ` ignored on
    /// a restricted session, and where an exchange runs).
    fn counting(&self, now_ms: u64) -> Option<&Session> {
        Self::BETTER.into_iter().find_map(|slot| {
            self.sessions.get(slot).filter(|s| {
                s.kind() != Kind::Restricted
                    && s.kind() != Kind::Join
                    && !s.is_over(now_ms)
                    && !self.is_dead(slot, s, now_ms)
                    && self
                        .metas
                        .get(&s.local_index())
                        .is_some_and(|m| m.established)
            })
        })
    }

    /// Whether the session in `slot` is dead (§8.4): `DEAD_AFTER` fired on
    /// it while it was the current session, and nothing has authenticated on it since.
    /// For the current session that is `DEAD_AFTER`'s condition now. For a previous one
    /// it is the same condition, provided it already held when the session became
    /// previous: the 15 s a session's silence runs (`Session::dead_at`) are kept until
    /// a packet authenticates on it, so "it held then and nothing has authenticated
    /// since" is "it holds now and its instant is no later than the change". A previous
    /// session whose 15 s end after it became previous counts until `KEEP_PREVIOUS`
    /// erases it. A control-only session is never dead.
    fn is_dead(&self, slot: Slot, session: &Session, now_ms: u64) -> bool {
        match slot {
            Slot::Current => session.looks_dead(now_ms),
            Slot::Previous | Slot::Earlier(_) => {
                session.looks_dead(now_ms)
                    && self
                        .sessions
                        .became_previous_ms(slot)
                        .zip(session.dead_at())
                        .is_some_and(|(since, dead)| dead <= since)
            }
            _ => false,
        }
    }

    /// Whether a normal or control-only session with the peer counts
    /// ([`PeerState::counting`]).
    fn better_counts(&self, now_ms: u64) -> bool {
        self.counting(now_ms).is_some()
    }

    /// §2 (draft 101): whether a first contact with the peer is stuck on a key that is no
    /// longer current. This machine holds an Established restricted session with it made
    /// with a previous static key, no restricted session in which an exchange may run,
    /// and no normal or control-only session that counts.
    fn first_contact_stalled(&self, now_ms: u64) -> bool {
        if self.better_counts(now_ms) {
            return false;
        }
        let mut any = false;
        for slot in Slot::RESTRICTED {
            let Some(session) = self.sessions.get(slot) else {
                continue;
            };
            if session.kind() != Kind::Restricted || session.is_over(now_ms) {
                continue;
            }
            let Some(meta) = self
                .metas
                .get(&session.local_index())
                .filter(|meta| meta.established)
            else {
                continue;
            };
            if !meta.old_key {
                return false;
            }
            any = true;
        }
        any
    }

    /// The slots a normal or control-only session can be in.
    const BETTER: [Slot; 6] = [
        Slot::Current,
        Slot::Previous,
        Slot::Earlier(1),
        Slot::Earlier(2),
        Slot::Earlier(3),
        Slot::ControlOnly,
    ];

    /// §8.4 (drafts 105 and 106): whether this machine is behind the peer on the roster
    /// in the session of `meta`, and so takes no part in a pair-key exchange there. At
    /// the initiator the peer's epoch is the session's own, from RESP's payload 2. At the
    /// responder the session is one it answered while behind only if its biscuit said so
    /// (`flags` bit 3), and what it waits for is the epoch the peer's latest INIT showed:
    /// that value alone shuts nothing, since a holder of the peer's X25519 key can send
    /// an INIT that shows any epoch.
    fn behind_in(&self, meta: &Meta) -> bool {
        match meta.role {
            Role::Initiator => meta.shown_epoch > self.my_epoch,
            Role::Responder => {
                meta.answered_behind
                    && self
                        .last_init_epoch
                        .is_some_and(|shown| shown > self.my_epoch)
            }
        }
    }

    /// Notes, at `now_ms`, whether a normal or control-only session with the peer
    /// counts: the 45 s of `RESTRICTED_AFTER` are dropped while one does, and start from
    /// the moment none does (§8.5, draft 56).
    fn note_alone(&mut self, now_ms: u64) {
        if self.better_counts(now_ms) {
            self.alone_since = None;
        } else if self.alone_since.is_none() {
            self.alone_since = Some(now_ms);
        }
        // §8.5 (draft 103): a restricted session's 15 s run only while it is the only
        // session with the peer. Each is told, so that a packet sent on it while another
        // session counts begins no run, and a run is dropped when one counts again.
        let only = self.alone_since.is_some();
        for slot in Slot::RESTRICTED {
            if let Some(session) = self.sessions.get(slot)
                && session.kind() == Kind::Restricted
            {
                session.set_only(only);
            }
        }
    }

    /// When the restricted session in `slot` is erased by `DEAD_AFTER` (§8.5, draft
    /// 103), if it is the machine's only session with the peer and a non-empty packet
    /// sent on it has gone unanswered: 15 s after the first such packet. A join session,
    /// which sits in a restricted slot, is not a restricted session.
    fn restricted_dead(&self, slot: Slot) -> Option<u64> {
        self.alone_since?;
        self.sessions.get(slot)?.only_dead_at()
    }

    /// When the restricted session in `slot` is erased by `RESTRICTED_AFTER` (§8.5,
    /// draft 56), if it is one and no normal or control-only session counts: 45 s after
    /// the later of when it became Established here and when the last such session
    /// stopped counting. Each restricted session has its own 45 s. A join session, which
    /// sits in a restricted slot, is not a restricted session.
    fn restricted_after(&self, slot: Slot) -> Option<u64> {
        let since = self.alone_since?;
        let session = self.sessions.get(slot)?;
        if session.kind() != Kind::Restricted {
            return None;
        }
        let meta = self
            .metas
            .get(&session.local_index())
            .filter(|m| m.established)?;
        Some(meta.established_ms.max(since) + RESTRICTED_AFTER_MS)
    }

    /// The best Established session for an exchange, and for a pair-key frame (§8.4,
    /// draft 78): **the one §5's rule picks for a control frame, among the sessions that
    /// count.** Of the current normal session and the control-only one, whichever
    /// became Established last, a dead one left out; else the restricted one that became
    /// Established first. Never a previous session. The suspended member's door is never
    /// one to run in.
    ///
    /// The session the rule picks is the only one looked at: if no exchange may run in
    /// it (it was made with a previous static key, or it is behind the door), none runs
    /// in the older of the two either, whose other end may be gone (the peer keeps a
    /// session that a newer one replaced for as little as 10 s).
    ///
    /// **When a session counts but no exchange may run in any** (§8.4, L539, draft 57:
    /// only a previous session, one made with a previous static key, or the door
    /// counts), it is that counting session, marked [`SessionInfo::no_exchange`]: the
    /// machines read that a better session than a restricted one exists, and an exchange
    /// that is owed waits for a session made with current keys.
    fn best(&self, now_ms: u64) -> Option<SessionInfo> {
        let there = |slot: Slot| -> Option<&Meta> {
            let session = self.sessions.get(slot)?;
            if session.is_over(now_ms) {
                return None;
            }
            // §8.4 (draft 36): a normal session that DEAD_AFTER has judged dead does not
            // count as existing for the pair-key tests, until something authenticates on
            // it. It is still the session data is sent on.
            if slot == Slot::Current && session.looks_dead(now_ms) {
                return None;
            }
            self.metas
                .get(&session.local_index())
                .filter(|meta| meta.established)
        };
        // §8.4 (draft 42): never a session made with a previous static key. And §2
        // (draft 74): behind the door every session with a hub is under the door's
        // limits, a normal one made before the notice with the rest, so no exchange
        // runs in one. Nothing else stops the refresher's `PK1`: an exchange's
        // frames are sent without the table of §9.2.
        let runs = |meta: &Meta| {
            !meta.door && !self.behind && !meta.old_key && !meta.submitted && !self.behind_in(meta)
        };
        if let Some(meta) = self
            .sessions
            .by_established_last()
            .into_iter()
            .find_map(there)
        {
            return Some(if runs(meta) {
                meta.info
            } else {
                meta.info.no_exchange()
            });
        }
        if let Some(session) = self.counting(now_ms) {
            return self
                .metas
                .get(&session.local_index())
                .map(|meta| meta.info.no_exchange());
        }
        let [first, second] = self.sessions.restricted_slots();
        [first, second]
            .into_iter()
            .find_map(|slot| there(slot).filter(|meta| runs(meta)))
            .map(|meta| meta.info)
    }
}

/// How this machine admits the peer of `state` (§2), from what the roster says of it
/// and of this machine: `suspended_here` says a suspension against this machine itself
/// is in force here. Then it admits no member that is not a hub (draft 75): it starts
/// no handshake with one and answers none.
///
/// A join is not judged here. A hub's invite is answered through
/// [`Directory::invite`], which never asks this; an invite's principal is found by no
/// static key; and the one caller that can name it, [`Endpoint::connect`], refuses a
/// hub's own start on a join session whatever this says. A joiner's hub is a hub.
fn admit_of(state: &PeerState, i_am_hub: bool, suspended_here: bool) -> Admit {
    if suspended_here && !state.member.hub {
        return Admit::No;
    }
    admit(&state.member, i_am_hub)
}

/// Whether this machine is the pair's refresher, and the pair as an exchange with that
/// member has it (§8.2): both identities and both static KEM keys, by role.
fn pair_of(me: &Identity, member: &Member) -> (bool, Pair) {
    let mine_is_r = is_refresher(&me.peer_id, &member.peer_id);
    let (peer_id_r, peer_id_o) = if mine_is_r {
        (me.peer_id, member.peer_id)
    } else {
        (member.peer_id, me.peer_id)
    };
    let (ek_r, ek_o) = if mine_is_r {
        (Box::new(me.kem.ek), member.kem_key.clone())
    } else {
        (member.kem_key.clone(), Box::new(me.kem.ek))
    };
    (
        mine_is_r,
        Pair {
            peer_id_r,
            peer_id_o,
            ek_r,
            ek_o,
            dk_mine: Zeroizing::new(*me.kem.dk),
        },
    )
}

/// How a machine admits a member (§2), from what the roster says of that member.
fn admit(member: &Member, i_am_hub: bool) -> Admit {
    if member.suspended {
        // One door stays open, at hubs only.
        if i_am_hub {
            Admit::ControlOnly
        } else {
            Admit::No
        }
    } else if member.lease_out {
        Admit::ControlOnly
    } else {
        Admit::Yes
    }
}

/// This machine's own static-key rotation (§2, draft 42).
#[derive(Default)]
struct OwnRotation {
    /// New keys submitted and not yet applied.
    pending: Option<(Secret, KemKeyPair)>,
    /// The previous static secret, while its 24 hours last. (The previous KEM key is
    /// not kept: no pair-key message uses it, §8.4.)
    previous: Option<Secret>,
    /// The instant those 24 hours end.
    previous_until: Option<u64>,
    /// The roster epoch of the entry that applied the rotation.
    entry_epoch: u64,
}

/// How long a previous static key is accepted after a rotation (§2): 86,400 seconds of
/// this machine's continuous clock from the moment it took the new record, half-open.
pub const PREVIOUS_STATIC_MS: u64 = 86_400_000;

/// A principal and the roster epoch and head its INIT's payload 1 showed.
type ShownRoster = ([u8; 16], u64, [u8; 8]);

/// The roster as the responder asks about it.
struct View<'a> {
    i_am_hub: bool,
    /// A suspension against this machine itself is in force here.
    suspended: bool,
    /// The suites this machine lists.
    suites: Suites,
    lanes: u8,
    roster_epoch: u64,
    roster_head: [u8; 8],
    by_static: &'a HashMap<[u8; 32], [u8; 16]>,
    /// Previous static keys within their 24 hours, by key.
    by_previous: &'a HashMap<[u8; 32], [u8; 16]>,
    peers: &'a HashMap<[u8; 16], PeerState>,
    now_ms: u64,
    /// What an answered INIT's payload 1 showed, for the endpoint to keep.
    heard: Cell<Option<ShownRoster>>,
    /// The peer a relayed packet's path set names, if the packet came in an envelope:
    /// no other principal is a member on that path.
    named: Option<[u8; 16]>,
    /// A principal other than `named` was asked for.
    wrong: Cell<bool>,
}

impl Directory for View<'_> {
    fn lists(&self, suite: Suite) -> bool {
        self.suites.has(suite)
    }

    fn member(&self, s_i: &[u8; 32], _source: &Source) -> Option<([u8; 16], Admit)> {
        // A record's CURRENT key wins over another machine's previous one (control
        // §3.3). A previous key counts for the 86,400 seconds from the moment this
        // machine took the new record; at 86,400 it is gone (§2: half-open).
        let peer_id = match self.by_static.get(s_i) {
            Some(peer_id) => peer_id,
            None => {
                let peer_id = self.by_previous.get(s_i)?;
                let (_, until) = self.peers.get(peer_id)?.previous_static?;
                if self.now_ms >= until {
                    return None;
                }
                peer_id
            }
        };
        if self.named.is_some_and(|named| &named != peer_id) {
            self.wrong.set(true);
            return None;
        }
        let state = self.peers.get(peer_id)?;
        Some((*peer_id, admit_of(state, self.i_am_hub, self.suspended)))
    }

    fn pair_key(&self, peer: &[u8; 16], pair_key_id: &[u8; 8]) -> Option<Secret> {
        let key = self.peers.get(peer)?.machine.key_named(pair_key_id)?;
        Some(Zeroizing::new(**key))
    }

    fn invite(&self, invite_id: &[u8; 8], s_i: &[u8; 32]) -> Option<Secret> {
        // Only a hub answers a join, and only for a live invite that is unbound or
        // bound to this static key.
        if !self.i_am_hub {
            return None;
        }
        // "A hub under a suspension of its own answers no join" (§4.9, draft 77): an
        // INIT is dropped at step 6 and a CONF at §4.5 step 4, both through here. The
        // invite itself is untouched.
        if self.suspended {
            return None;
        }
        // A join's principal is an invite, never the peer a relayed path names.
        if self.named.is_some() {
            self.wrong.set(true);
            return None;
        }
        match &self.peers.get(&invite_principal(invite_id))?.join {
            // "When the invite ends, no new join handshake is answered on it" (§4.9):
            // an INIT is dropped at step 6 and a CONF at §4.5 step 4, both through here.
            Some(Join::Invite {
                psk,
                bound,
                over: false,
            }) if bound.is_none_or(|b| &b == s_i) => Some(Zeroizing::new(**psk)),
            _ => None,
        }
    }

    // The endpoint binds the invite itself, from the biscuit, when the CONF's session is
    // created (`Endpoint::on_conf`): this view only reads.
    fn bind_invite(&mut self, _invite_id: &[u8; 8], _s_i: &[u8; 32]) {}

    fn lanes(&self, principal: &[u8; 16], offered: u8) -> u8 {
        let limit = self
            .peers
            .get(principal)
            .and_then(|state| state.lanes)
            .unwrap_or(self.lanes);
        offered.min(limit)
    }

    fn peer_roster(&self, principal: &[u8; 16], epoch: u64, head: &[u8; 8]) {
        self.heard.set(Some((*principal, epoch, *head)));
    }

    fn roster(&self) -> (u64, [u8; 8]) {
        (self.roster_epoch, self.roster_head)
    }
}

/// One machine's K5P state.
pub struct Endpoint<G: Gate> {
    me: Identity,
    config: Config,
    /// The suites this machine lists: its own record's, as it holds it (§4.1).
    suites: Suites,
    /// Whether a suspension notice is in force against this machine itself.
    suspended: bool,
    roster_epoch: u64,
    roster_head: [u8; 8],
    responder: Responder,
    gate: G,
    peers: HashMap<[u8; 16], PeerState>,
    /// The peers' ids as the last tick walked them: kept so a tick allocates nothing.
    tick_peers: Vec<[u8; 16]>,
    by_static: HashMap<[u8; 32], [u8; 16]>,
    /// Members' previous static keys ([`PeerState::previous_static`]), by key.
    by_previous: HashMap<[u8; 32], [u8; 16]>,
    /// The latest instant this endpoint was given: when a record changes, a previous
    /// key's 24 hours start from it.
    clock_ms: u64,
    /// Events of calls that have no output ([`Endpoint::set_member`],
    /// [`Endpoint::set_suspended`]): handed over with the next [`Output`].
    owed: Vec<Event>,
    /// While a packet taken out of a relay envelope is being handled: the peer that the
    /// envelope's path set names. Only that principal's packets are taken (relay §4,
    /// peer step 4).
    named: Option<[u8; 16]>,
    /// While a datagram given by [`Endpoint::datagram_in_place_on`] is being handled:
    /// the socket the caller said it arrived on.
    arrived: Option<Local>,
    /// This machine's own rotation (§2, draft 42).
    rotation: OwnRotation,
    /// Every index in use here: a session's, or a handshake's under way.
    by_index: HashMap<u32, [u8; 16]>,
    counters: Counters,
    /// What the receiving handles dropped, counted with [`Counters::dropped`].
    handle_drops: Arc<AtomicU64>,
}

impl<G: Gate> Endpoint<G> {
    /// An endpoint with an empty roster.
    pub fn new<P: Provider>(
        p: &P,
        me: Identity,
        config: Config,
        gate: G,
        entropy: &mut dyn Entropy,
        now_ms: u64,
    ) -> Self {
        let (bk, rk) = entropy.rotation();
        let static_key = StaticKey::new(p, Zeroizing::new(*me.static_secret));
        let responder = Responder::new(me.network_id, static_key, bk, rk, now_ms);
        Endpoint {
            me,
            suites: config.suites,
            config,
            suspended: false,
            roster_epoch: 0,
            roster_head: [0; 8],
            responder,
            gate,
            peers: HashMap::new(),
            tick_peers: Vec::new(),
            by_static: HashMap::new(),
            by_previous: HashMap::new(),
            clock_ms: now_ms,
            owed: Vec::new(),
            named: None,
            arrived: None,
            rotation: OwnRotation::default(),
            by_index: HashMap::new(),
            counters: Counters::default(),
            handle_drops: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The gate, to read its tables and counters.
    pub fn gate(&self) -> &G {
        &self.gate
    }

    /// The sizes of the responder's tables for INIT fragments (§4.8).
    pub fn receive_tables(&self) -> ReceiveTables {
        self.responder.tables()
    }

    /// What was dropped so far, through the endpoint and through receiving handles.
    pub fn counters(&self) -> Counters {
        let mut c = self.counters;
        c.dropped += self.handle_drops.load(Ordering::Relaxed);
        c
    }

    /// A handle to the sending side of `lane` on the peer's current normal session (the
    /// one [`seal_ip_in_place`](Self::seal_ip_in_place) would use), for the lane's own
    /// thread. `None` if there is no such session or lane. The contracts are in
    /// [`crate::handle`]: the loop ticks at least every 100 ms while a handle is in use,
    /// holds a guard for one batch only, and asks for a new handle on `Gone`.
    pub fn tx_lane(&self, peer: &[u8; 16], lane: u8) -> Option<TxLane> {
        let session = self.peers.get(peer)?.sessions.get(Slot::Current)?;
        if !session.carries_data() {
            return None;
        }
        session.tx_lane(lane)
    }

    /// A handle to the receiving side of `lane` of the session whose local index is
    /// `session`, for the lane's own thread. `None` if there is no such session (one
    /// that is Established) or lane. See [`crate::handle`].
    pub fn rx_lane(&self, session: u32, lane: u8) -> Option<RxLane> {
        let peer = self.by_index.get(&session)?;
        let sessions = &self.peers.get(peer)?.sessions;
        let s = sessions.get(sessions.slot_of(session)?)?;
        s.rx_lane(lane, *peer, Arc::clone(&self.handle_drops))
    }

    /// The most lanes this machine offers to `peer` and agrees to with it, from its next
    /// handshake (as initiator: `lanes_offered`; as responder: its limit in step 7). A
    /// live session is not touched. Without a call, `Config::lanes` holds. `lanes` is
    /// taken as 1 to 8, the range the wire carries. Returns whether the peer is known.
    pub fn set_lanes(&mut self, peer: &[u8; 16], lanes: u8) -> bool {
        match self.peers.get_mut(peer) {
            Some(state) => {
                state.lanes = Some(lanes.clamp(1, 8));
                true
            }
            None => false,
        }
    }

    /// How many peers have state here: exactly the roster's members.
    pub fn peers(&self) -> usize {
        self.peers.len()
    }

    /// How many indexes are in use: sessions, and handshakes under way.
    pub fn indexes(&self) -> usize {
        self.by_index.len()
    }

    /// The roster's position, sent in payload 1 and payload 2.
    ///
    /// §8.4 (drafts 105, 106): a session in which this machine took no part in a
    /// pair-key exchange, being behind the peer on the roster, is one in which an
    /// exchange runs from the step that brings it level. Where this machine is R, the
    /// timer pass of this instant starts the exchange a trigger owes.
    pub fn set_roster(&mut self, epoch: u64, head: [u8; 8]) {
        self.roster_epoch = epoch;
        self.roster_head = head;
        for state in self.peers.values_mut() {
            let shut = |state: &PeerState| {
                state
                    .metas
                    .values()
                    .filter(|meta| state.behind_in(meta))
                    .count()
            };
            let before = shut(state);
            state.my_epoch = epoch;
            if shut(state) < before
                && let Machine::R(r) = &mut state.machine
            {
                r.start_now();
            }
        }
    }

    /// The instant, for the calls that carry none: [`set_member`](Self::set_member) and
    /// [`set_suspended`](Self::set_suspended) act at the latest instant this endpoint
    /// was given, by this call or by any other. **Call it with the present instant
    /// before either of them:** a promotion (§5) makes an older current session the
    /// previous one from that instant (`KEEP_PREVIOUS` runs from it), and a previous
    /// static key's 24 hours start from it (§2). Nothing is done by this call itself,
    /// and what the clock owes at that instant is still done by the next call that has
    /// an output. An instant earlier than the latest is ignored.
    pub fn clock(&mut self, now_ms: u64) {
        self.clock_ms = self.clock_ms.max(now_ms);
    }

    /// Says whether a suspension notice is in force against this machine itself. It acts
    /// at the latest instant given ([`clock`](Self::clock)).
    ///
    /// **While it is, with a hub** (§2, drafts 72 and 74): this machine is behind the
    /// door. Its end of EVERY session with a hub is the door's end: one made before
    /// this call with the rest, whatever its kind and whichever machine started its
    /// handshake. It sends what a hub's end of the door takes, and a request for
    /// entries; it takes what a hub's end sends; any other control frame is refused to
    /// the caller or dropped and counted. A session made or answered meanwhile is
    /// control-only here; an older one keeps its kind. (No IP packet travels on a
    /// session with a hub in any case, §6.)
    ///
    /// **While it is, with a member that is not a hub** (§2, draft 75): every session
    /// with such a member is erased now, **and the pair key with it, the current and the
    /// previous one, with any exchange under way** (a pending key, a kept `PK3`); while
    /// the notice is in force this machine starts no handshake with one and answers
    /// none. A key that K5P calls erased does not wait in memory for the caller: if one
    /// was held, [`Event::KeysChanged`] for that member is handed over with the next
    /// [`Output`], and the caller erases its stored copy
    /// ([`stored_keys`](Self::stored_keys) then gives none). A cookie request names no
    /// member and is answered as any is (§4.7). Nothing is told of the sessions: the
    /// caller asked.
    ///
    /// **When it ends** (§9.3's row): every session this machine holds with a hub is
    /// erased now, an older normal one with the rest, and the machine starts ONE
    /// handshake with each such hub at once: it is due at this instant
    /// ([`next_deadline`](Self::next_deadline)), and the tick of this instant starts it
    /// (a handshake with that hub that has made no session yet is that handshake). The
    /// [`Event::Erased`] of each session is handed over with the next [`Output`].
    /// Nothing is owed to a member that is not a hub.
    ///
    /// **At a hub, its joins** (§4.9, draft 77): every join session it holds is erased
    /// now, on a live invite or an ended one, and nothing is sent on one first; the
    /// [`Event::Erased`] of each is handed over with the next [`Output`]. While the
    /// notice is in force no join handshake is answered. The invites are kept, each
    /// with its binding, and are answered again when the notice has ended; nothing is
    /// owed to a joiner then.
    pub fn set_suspended(&mut self, suspended: bool) {
        let over = self.suspended && !suspended;
        self.suspended = suspended;
        if suspended {
            let mut invites: Vec<[u8; 16]> = self
                .peers
                .iter()
                .filter(|(_, state)| matches!(state.join, Some(Join::Invite { .. })))
                .map(|(principal, _)| *principal)
                .collect();
            invites.sort_unstable();
            for principal in invites {
                self.erase_told(&principal, "admit");
            }
        }
        let mut peers: Vec<([u8; 16], bool)> = self
            .peers
            .iter()
            .filter(|(_, state)| state.join.is_none())
            .map(|(peer, state)| (*peer, state.member.hub))
            .collect();
        peers.sort_unstable();
        for (peer, hub) in peers {
            if !hub {
                if suspended {
                    self.erase_all(&peer);
                    self.erase_pair_keys(&peer);
                }
                continue;
            }
            if let Some(state) = self.peers.get_mut(&peer) {
                state.behind = suspended;
            }
            if over
                && self.erase_behind(&peer)
                && let Some(state) = self.peers.get_mut(&peer)
            {
                state.handshake_owed = Some(self.clock_ms);
            }
        }
    }

    /// §2 (draft 75): erases the pair keys held with a member, the current and the
    /// previous one, and with them any exchange under way: its pair-key machine is a new
    /// one, with nothing stored and nothing pending. If a key was held,
    /// [`Event::KeysChanged`] is handed over with the next [`Output`].
    fn erase_pair_keys(&mut self, peer: &[u8; 16]) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let held = match &state.machine {
            Machine::R(r) => r.store().current().is_some() || r.store().previous().is_some(),
            Machine::O(o) => o.store().current().is_some() || o.store().previous().is_some(),
            Machine::None => return,
        };
        let (mine_is_r, pair) = pair_of(&self.me, &state.member);
        state.machine = if mine_is_r {
            Machine::R(Refresher::new(pair, KeyStore::default()))
        } else {
            Machine::O(Other::new(pair, KeyStore::default()))
        };
        if held {
            self.owed.push(Event::KeysChanged { peer: *peer });
        }
    }

    /// §2 (draft 74): the suspension against this machine has ended here. Every session
    /// it holds with the hub `peer` was under the door's limits, an older normal one
    /// with the rest: all are erased, and with them a session of its own handshake that
    /// still waits for the ACK, since it was made behind the door (that handshake is
    /// abandoned). Returns whether there was any.
    fn erase_behind(&mut self, peer: &[u8; 16]) -> bool {
        self.erase_told(peer, "door")
    }

    /// Erases every session held with a principal, and a session of this machine's own
    /// handshake that still waits for the ACK; the [`Event::Erased`] of each is handed
    /// over with the next [`Output`]. Returns whether there was any. `why` is the word
    /// the test hooks are told for each (`admit`, or `door` for a door's end).
    #[cfg_attr(not(feature = "test-hooks"), allow(unused_variables))]
    fn erase_told(&mut self, peer: &[u8; 16], why: &'static str) -> bool {
        #[cfg(feature = "test-hooks")]
        let now_ms = self.clock_ms;
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let half_made = state.awaiting.is_some();
        if state.sessions.is_empty() && !half_made {
            return false;
        }
        #[cfg(feature = "test-hooks")]
        for slot in Slot::ALL {
            hook!(erasing_session(state.sessions.get(slot), Some(why), now_ms));
        }
        state.sessions.erase_all();
        if half_made {
            state.awaiting = None;
            state.initiator.admit_revoked();
            if let Some(attempt) = state.attempt.take() {
                hook!(hs_end(attempt.index, "admit"));
                self.by_index.remove(&attempt.index);
            }
        }
        let mut out = Output::default();
        self.sync(peer, &mut out);
        self.owed.append(&mut out.events);
        true
    }

    /// Erases this hub's end of the door of §2 held with the member `peer`, if there is
    /// one (control-only when a pair key was named, restricted when none was). Returns
    /// whether there was. (The member's own end goes with every session it holds with
    /// the hub: [`erase_behind`](Self::erase_behind).)
    fn erase_door(&mut self, peer: &[u8; 16]) -> bool {
        #[cfg(feature = "test-hooks")]
        let now_ms = self.clock_ms;
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let mut erased = false;
        for slot in [
            Slot::ControlOnly,
            Slot::RestrictedMine,
            Slot::RestrictedTheirs,
        ] {
            let Some(session) = state.sessions.get(slot) else {
                continue;
            };
            if !state
                .metas
                .get(&session.local_index())
                .is_some_and(|meta| meta.door && !meta.behind)
            {
                continue;
            }
            hook!(erasing_session(Some(session), Some("door"), now_ms));
            state.sessions.erase(slot);
            erased = true;
        }
        if erased {
            let mut out = Output::default();
            self.sync(peer, &mut out);
            self.owed.append(&mut out.events);
        }
        erased
    }

    /// §5 (draft 69): `admit(peer)` is yes, and this machine holds a control-only
    /// session with the peer that the lease made so. It is a normal session from now.
    /// Never the door of §2. Nothing is sent and no handshake is started; nothing of
    /// §8.4 happens (draft 73): O's check of an old key was at this session's 5 s mark,
    /// and the mark does not move.
    fn promote(&mut self, peer: &[u8; 16]) {
        let now_ms = self.clock_ms;
        let i_am_hub = self.me.hub;
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // Behind the door nothing is made normal (§2, draft 74): a session made there,
        // or an older one. And a hub's end of a door is never here to be made normal:
        // while the member is suspended `admit` is not yes, and when the suspension
        // ends the door is erased in place of this call ([`Endpoint::set_member`]).
        if state.behind || admit_of(state, i_am_hub, self.suspended) != Admit::Yes {
            return;
        }
        let Some(index) = state
            .sessions
            .get(Slot::ControlOnly)
            .map(Session::local_index)
        else {
            return;
        };
        let Some(meta) = state.metas.get_mut(&index) else {
            return;
        };
        if state.sessions.promote(now_ms).is_none() {
            return;
        }
        meta.kind = Kind::Normal;
        meta.info.kind = SessionKind::Normal;
        // One whose handshake is not complete here yet says its kind when it is
        // (`Event::Established`), and §8.5's erasure is made then.
        if !meta.established {
            return;
        }
        let mut out = Output::default();
        out.events.push(Event::Promoted {
            peer: *peer,
            session: index,
            lanes: meta.lanes,
        });
        // §8.5: a normal session with the peer has become Established here.
        if Slot::RESTRICTED
            .iter()
            .any(|slot| state.sessions.get(*slot).is_some())
        {
            state.sessions.erase_restricted();
            self.sync(peer, &mut out);
        }
        if let Some(state) = self.peers.get_mut(peer) {
            // What §8.4's tests read of the sessions is as it was: a control-only
            // session counted as this one does. Kept in step, so that no change is
            // seen where there is none.
            state.had_better = state.better_counts(now_ms);
            state.current_counted = state.current_counts(now_ms);
            state.note_alone(now_ms);
        }
        self.owed.append(&mut out.events);
    }

    /// The pair keys stored for a peer, and the pair-key state, for status and tests.
    pub fn pair_keys(&self, peer: &[u8; 16]) -> Option<PairKeyStatus> {
        let state = self.peers.get(peer)?;
        let (refresher, store, pending, done) = match &state.machine {
            Machine::R(r) => (
                true,
                r.store(),
                None,
                r.state() == exchange::RefresherState::Done,
            ),
            Machine::O(o) => (false, o.store(), o.pending_id(), false),
            Machine::None => return None,
        };
        Some(PairKeyStatus {
            refresher,
            current: store.current().map(|k| k.id),
            previous: store.previous().map(|k| k.id),
            pending,
            done,
        })
    }

    /// The pair keys stored for a peer, for the caller to keep across a restart: the
    /// current one and the previous one (§8.3). Asked on [`Event::KeysChanged`].
    ///
    /// - **These are copies of key bytes.** They wipe themselves when dropped; the
    ///   caller writes them where the machine's static key is kept, with that file's
    ///   protection, and drops them. Nothing may log them.
    /// - **The previous key is part of it:** a machine that restarts between sending
    ///   `PK3` and hearing that O has the new key names its previous key (§8.4), and
    ///   must still hold it.
    /// - **Not the pending key** (O's, between `PK2` and `PK3`): it is no stored key, and
    ///   a restart ends its exchange. **And no age:** ages are not saved (§8.4), so a key
    ///   given back with [`StoredKey::loaded`](crate::exchange::StoredKey::loaded) is
    ///   refreshed at the first session.
    ///
    /// `None` for a peer this endpoint has no pair-key state for.
    pub fn stored_keys(&self, peer: &[u8; 16]) -> Option<StoredKeys> {
        let store = match &self.peers.get(peer)?.machine {
            Machine::R(r) => r.store(),
            Machine::O(o) => o.store(),
            Machine::None => return None,
        };
        Some(StoredKeys {
            current: store.current().map(|k| Zeroizing::new(*k.key)),
            previous: store.previous().map(|k| Zeroizing::new(*k.key)),
        })
    }

    /// How many receiving lanes of the session in a slot hold a previous phase's key
    /// (§7: each is erased 3 seconds after the first packet under the current key, by
    /// [`tick`](Self::tick) at the instant [`next_deadline`](Self::next_deadline) gives).
    pub fn previous_lane_keys(&self, peer: &[u8; 16], slot: Slot) -> Option<usize> {
        Some(
            self.peers
                .get(peer)?
                .sessions
                .get(slot)?
                .previous_lane_keys(),
        )
    }

    /// For the session in a slot: each receiving lane with the instant at which it must
    /// erase its previous phase's key (§7), in lane order. `Some(instant)` for a lane
    /// that holds a previous key, `None` for one that holds none. `None` for the whole
    /// if there is no such peer or no session in that slot.
    ///
    /// A soak or a status can check the erasure property lane by lane with it: once
    /// [`tick`](Self::tick) has run at or after a lane's instant, that lane's entry must
    /// be `None`. Read without the lanes' locks, as
    /// [`next_deadline`](Self::next_deadline) reads them.
    pub fn previous_lane_erase_at(
        &self,
        peer: &[u8; 16],
        slot: Slot,
    ) -> Option<Vec<(u8, Option<u64>)>> {
        Some(
            self.peers
                .get(peer)?
                .sessions
                .get(slot)?
                .lane_erase_instants(),
        )
    }

    /// Whether this machine holds a normal session with `peer` that counts (§8.4): one
    /// that is Established, not over, and not dead (`DEAD_AFTER` has fired on it and
    /// nothing has authenticated on it since). The relay's open after a gap is owed when
    /// this becomes true having been false (`k5p-relay-v1.md` §3, draft 27): a session
    /// becoming Established, or a packet authenticating on a dead one.
    pub fn holds_counting(&self, peer: &[u8; 16], now_ms: u64) -> bool {
        let Some(state) = self.peers.get(peer) else {
            return false;
        };
        Slot::ALL.iter().any(|slot| {
            state.sessions.get(*slot).is_some_and(|s| {
                s.kind() == Kind::Normal
                    && state
                        .metas
                        .get(&s.local_index())
                        .is_some_and(|m| m.established)
                    && !s.is_over(now_ms)
                    && !s.looks_dead(now_ms)
            })
        })
    }

    /// The kind of the session in a slot, if there is one.
    pub fn session(&self, peer: &[u8; 16], slot: Slot) -> Option<(u32, Kind)> {
        let s = self.peers.get(peer)?.sessions.get(slot)?;
        Some((s.local_index(), s.kind()))
    }

    /// Whether the session in a slot was made with a previous static key, this
    /// machine's or the peer's (§2): one in which no pair-key exchange runs (§8.4), and
    /// which is erased when that key's 24 hours end. `None` if the slot holds none.
    pub fn session_old_key(&self, peer: &[u8; 16], slot: Slot) -> Option<bool> {
        let state = self.peers.get(peer)?;
        let index = state.sessions.get(slot)?.local_index();
        state.metas.get(&index).map(|meta| meta.old_key)
    }

    /// Adds a member, or replaces what the roster says of one. `stored` is the pair
    /// keys read from disk for it; it is used only when the member is new. It acts at
    /// the latest instant given ([`clock`](Self::clock)).
    ///
    /// **A promotion (§5, draft 69):** if `admit(peer)` is yes with what is given and
    /// this machine holds a control-only session with the peer that the lease made so,
    /// that session is a normal one from this call on ([`Event::Promoted`]). **The door
    /// of §2 is never promoted:** at a hub, when the member's suspension ends with this
    /// call, the session it was given is erased. A last frame for it (control §7) is
    /// sent before this call.
    pub fn set_member(&mut self, member: Member, stored: KeyStore) {
        let pair = pair_of;
        if let Some(state) = self.peers.get_mut(&member.peer_id) {
            if state.member.static_key != member.static_key {
                self.by_static.remove(&state.member.static_key);
                self.by_static.insert(member.static_key, member.peer_id);
                // The old key stays this machine's `S_i` for 24 hours from now (§2);
                // one previous key at most: an older one goes at once.
                if let Some((older, _)) = state.previous_static.take() {
                    self.by_previous.remove(&older);
                }
                state.previous_static =
                    Some((state.member.static_key, self.clock_ms + PREVIOUS_STATIC_MS));
                self.by_previous
                    .insert(state.member.static_key, member.peer_id);
                // Every session with it was made with what is now a previous key.
                for meta in state.metas.values_mut() {
                    meta.old_key = true;
                }
                // The peer's addresses are what they were: handshakes go where they went.
                if state.awaiting.is_some() {
                    // §9.1 (draft 101): a handshake whose CONF is out goes on to its
                    // end. The responder makes the session from the CONF alone; a
                    // machine that dropped its own end would leave the peer sending on
                    // a session nobody holds. Its session is one made with a previous
                    // key (above), and §2's rule is looked at when it is Established.
                    state.initiator.set_peer_static(member.static_key);
                    state.apply_at_established = state.attempt.as_ref().map(|a| a.index);
                } else {
                    // A handshake that has not had its RESP is given up: its INIT was
                    // addressed to a key the roster no longer names. The RESP, when it
                    // comes, names no handshake. No back-off starts.
                    let gave_up = state.attempt.is_some();
                    let target = state.initiator.target();
                    state.initiator = Initiator::new(member.static_key);
                    state.initiator.set_target(target);
                    if let Some(attempt) = state.attempt.take() {
                        self.by_index.remove(&attempt.index);
                    }
                    // What wanted it still stands: a standing want is tried again at
                    // once, with the new key. And §2: a pair in the middle of a first
                    // contact does not wait. A hub starts no handshake.
                    let stalled = !self.me.hub && state.first_contact_stalled(self.clock_ms);
                    if (gave_up && state.wants) || stalled {
                        state.apply_owed = Some(self.clock_ms);
                    }
                }
            }
            if state.member.kem_key != member.kem_key {
                let (_, pair) = pair(&self.me, &member);
                match &mut state.machine {
                    Machine::R(r) => r.kem_keys_changed(pair),
                    Machine::O(o) => o.kem_keys_changed(pair),
                    Machine::None => {}
                }
            }
            let lease_out = member.lease_out;
            let suspended_here = self.suspended;
            // §2: a suspended member's sessions are all erased. At a machine that is no
            // hub it then gets none. At a hub its NEXT handshake is answered with the
            // door (a control-only session limited to control §7's frames): a session
            // made before the suspension is not a door and must not outlive it.
            let gone = member.suspended && (!self.me.hub || !state.member.suspended);
            let suspension_over = state.member.suspended && !member.suspended;
            // §2 (draft 74): this machine's end of every session with a hub is the
            // door's while a suspension against it is in force here.
            let behind = suspended_here && member.hub;
            state.member = member;
            state.behind = behind;
            state.sessions.set_lease_out(lease_out);
            let peer = state.member.peer_id;
            if gone {
                self.erase_all(&peer);
            } else if suspension_over {
                // §2 (draft 69): the session a hub gives a suspended member is never
                // made normal. This end erases it when the suspension ends here.
                self.erase_door(&peer);
            } else {
                // §5 (draft 69): a control-only session made so by the lease is a normal
                // one from the moment `admit(peer)` is yes again.
                self.promote(&peer);
            }
            return;
        }
        let (mine_is_r, pair) = pair(&self.me, &member);
        let machine = if mine_is_r {
            Machine::R(Refresher::new(pair, stored))
        } else {
            Machine::O(Other::new(pair, stored))
        };
        self.by_static.insert(member.static_key, member.peer_id);
        let behind = self.suspended && member.hub;
        self.peers.insert(
            member.peer_id,
            PeerState {
                initiator: Initiator::new(member.static_key),
                member,
                previous_static: None,
                last_roster: None,
                last_init_epoch: None,
                my_epoch: self.roster_epoch,
                other_key_next: false,
                attempt: None,
                awaiting: None,
                dead_attempts: false,
                had_better: false,
                current_counted: false,
                alone_since: Some(0),
                timers_ms: 0,
                hand_starts: 0,
                wants: false,
                handshake_owed: None,
                apply_owed: None,
                apply_at_established: None,
                behind,
                #[cfg(feature = "test-hooks")]
                muted: None,
                sessions: PeerSessions::new(),
                metas: HashMap::new(),
                machine,
                join: None,
                join_over: false,
                lanes: None,
            },
        );
    }

    /// At a hub: makes an invite live. A joiner that knows the code can then handshake
    /// (§4.9). Returns the invite's principal, which names it in every other call.
    pub fn add_invite(&mut self, invite_id: [u8; 8], join_psk: Secret) -> [u8; 16] {
        let principal = invite_principal(&invite_id);
        self.join_principal(
            principal,
            [0; 32],
            false,
            Join::Invite {
                psk: join_psk,
                bound: None,
                over: false,
            },
        );
        principal
    }

    /// At a joiner: names the hub to join through, from the join line. The handshake
    /// starts with [`Endpoint::connect`] on the principal this returns.
    pub fn join_through(
        &mut self,
        hub_static_key: [u8; 32],
        invite_id: [u8; 8],
        join_psk: Secret,
    ) -> [u8; 16] {
        let principal = invite_principal(&invite_id);
        self.join_principal(
            principal,
            hub_static_key,
            true,
            Join::Hub {
                invite_id,
                psk: join_psk,
                suites: None,
            },
        );
        principal
    }

    fn join_principal(&mut self, principal: [u8; 16], static_key: [u8; 32], hub: bool, join: Join) {
        // A join principal is not in the roster: it has no ML-KEM key and no pair key,
        // and it is never found by a static key.
        let member = Member::new(principal, static_key, Box::new([0u8; KEM_EK_LEN])).hub(hub);
        // A join session is no door.
        let behind = false;
        self.peers.insert(
            principal,
            PeerState {
                initiator: Initiator::new(static_key),
                member,
                previous_static: None,
                last_roster: None,
                last_init_epoch: None,
                my_epoch: self.roster_epoch,
                other_key_next: false,
                attempt: None,
                awaiting: None,
                dead_attempts: false,
                had_better: false,
                current_counted: false,
                alone_since: Some(0),
                timers_ms: 0,
                hand_starts: 0,
                wants: false,
                handshake_owed: None,
                apply_owed: None,
                apply_at_established: None,
                behind,
                #[cfg(feature = "test-hooks")]
                muted: None,
                sessions: PeerSessions::new(),
                metas: HashMap::new(),
                machine: Machine::None,
                join: Some(join),
                join_over: false,
                lanes: None,
            },
        );
    }

    /// The static key an invite is bound to, once a join CONF has created a session.
    pub fn invite_bound_to(&self, invite_id: &[u8; 8]) -> Option<[u8; 32]> {
        match &self.peers.get(&invite_principal(invite_id))?.join {
            Some(Join::Invite { bound, .. }) => *bound,
            _ => None,
        }
    }

    /// At a hub: the invite has ended, and its join session, if one is up, goes on
    /// (§4.9, draft 60: the hub's `J_DONE` or `J_REFUSED` and the joiner's catch-up
    /// cross it after the invite is over). From now no INIT and no CONF of a join
    /// handshake on this invite is answered; the session that is up is untouched and
    /// ends at its own end, and the invite stays a principal, for that session only,
    /// until [`Endpoint::remove_join`]. Returns whether the invite was live here.
    pub fn end_invite(&mut self, invite_id: &[u8; 8]) -> bool {
        match self
            .peers
            .get_mut(&invite_principal(invite_id))
            .and_then(|state| state.join.as_mut())
        {
            Some(Join::Invite { over, .. }) if !*over => {
                *over = true;
                true
            }
            _ => false,
        }
    }

    /// Ends an invite, or a join: its sessions and its state go at once.
    pub fn remove_join(&mut self, invite_id: &[u8; 8]) {
        let principal = invite_principal(invite_id);
        if self
            .peers
            .get(&principal)
            .is_some_and(|state| state.join.is_some())
        {
            self.erase_all(&principal);
            self.peers.remove(&principal);
            self.responder.forget(&principal);
        }
    }

    /// This machine has submitted a rotation of its static keys (control §3.4, K5P
    /// §2): from now an INIT addressed to the new static key is answered beside the
    /// current one. It goes on initiating with the current key, and its pair-key
    /// exchanges go on with the current KEM key, until [`Endpoint::apply_rotation`].
    /// After a restart the caller gives the pending keys again, from where it keeps
    /// them. A rotation submitted earlier and never applied is replaced.
    pub fn submit_rotation<P: Provider>(&mut self, p: &P, static_secret: Secret, kem: KemKeyPair) {
        self.responder
            .submit_static(StaticKey::new(p, Zeroizing::new(*static_secret)));
        self.rotation.pending = Some((static_secret, kem));
    }

    /// The submitted rotation's entry is applied here, at the roster epoch
    /// `entry_epoch`: the new keys are this machine's, and for 86,400 seconds from now
    /// (the latest instant this endpoint was given) the old static key is still
    /// answered and, toward a peer that has not shown the entry, initiated with (§2,
    /// control §3.4). One previous key at most. Returns false, and changes nothing, if
    /// no rotation was submitted.
    pub fn apply_rotation(&mut self, entry_epoch: u64) -> bool {
        let Some((static_secret, kem)) = self.rotation.pending.take() else {
            return false;
        };
        let old = core::mem::replace(&mut self.me.static_secret, static_secret);
        self.me.kem = kem;
        self.responder.apply_static();
        self.rotation.previous = Some(old);
        self.rotation.previous_until = Some(self.clock_ms + PREVIOUS_STATIC_MS);
        self.rotation.entry_epoch = entry_epoch;
        // This machine's static KEM key changed in the roster: every pair's exchange
        // is abandoned and begins again with the new key (§8.4), and every session it
        // has was made with what is now a previous key.
        for state in self.peers.values_mut() {
            let mine_is_r = is_refresher(&self.me.peer_id, &state.member.peer_id);
            let (peer_id_r, peer_id_o) = if mine_is_r {
                (self.me.peer_id, state.member.peer_id)
            } else {
                (state.member.peer_id, self.me.peer_id)
            };
            let (ek_r, ek_o) = if mine_is_r {
                (Box::new(self.me.kem.ek), state.member.kem_key.clone())
            } else {
                (state.member.kem_key.clone(), Box::new(self.me.kem.ek))
            };
            let pair = Pair {
                peer_id_r,
                peer_id_o,
                ek_r,
                ek_o,
                dk_mine: Zeroizing::new(*self.me.kem.dk),
            };
            match &mut state.machine {
                Machine::R(r) => r.kem_keys_changed(pair),
                Machine::O(o) => o.kem_keys_changed(pair),
                Machine::None => {}
            }
            // §2 (draft 101): one kind of session was made with the keys that are
            // current from now, the one this machine answered under the submitted key.
            let mut now_current = false;
            for meta in state.metas.values_mut() {
                if meta.submitted {
                    meta.submitted = false;
                    now_current = true;
                } else {
                    meta.old_key = true;
                }
            }
            // §8.4: the trigger of this apply starts the exchange on such a session at
            // once, where this machine is R: the timer pass of this instant does it.
            if now_current && let Machine::R(r) = &mut state.machine {
                r.start_now();
            }
            // A handshake of this machine's own under way was begun with the key that is
            // now the previous one (§2: "its previous key" is read when the session
            // becomes Established).
            if let Some(attempt) = &mut state.attempt
                && attempt.old_until.is_none()
            {
                attempt.old_until = self.rotation.previous_until;
            }
            // §2: toward a peer that has shown the entry's epoch, a first contact stuck
            // on the old key does not wait. A hub starts no handshake.
            let shown = state
                .last_roster
                .is_some_and(|(epoch, _)| epoch >= entry_epoch);
            if shown && !self.me.hub && state.first_contact_stalled(self.clock_ms) {
                state.apply_owed = Some(self.clock_ms);
            }
        }
        true
    }

    /// This machine withdrew the rotation it submitted (control §3.4, draft 134): from
    /// now an INIT addressed to the withdrawn key is dropped, as addressed to no key of
    /// this machine's, and nothing of the keys is kept. **A handshake an INIT under that
    /// key began before the call completes, and its session stands** (control §3.4): when
    /// it began, the key was rightly answered. Its biscuit says it was answered under a
    /// submitted key (§4.4, `flags` bit 2), so the session is one in which no pair-key
    /// exchange ever runs at this machine (§4.5 step 4, §8.4, draft 101). Returns false,
    /// and changes nothing, if no rotation was submitted.
    pub fn withdraw_rotation(&mut self) -> bool {
        if self.rotation.pending.take().is_none() {
            return false;
        }
        self.responder.withdraw_static();
        true
    }

    /// The submitted rotation's entry was applied while this machine was down, and this
    /// is the start that finds it so (control §3.4: "at its own restart they are
    /// forgotten"): what [`Endpoint::apply_rotation`] does, then at once what the end
    /// of its 86,400 seconds does. No previous key is kept, nor its time; this machine
    /// initiates with the new key toward every peer, whatever epoch it showed. A session
    /// made before the call was made with the old key and is erased, as a previous
    /// key's sessions are at the end of its time; the [`Event::Erased`] of each is
    /// handed over with the next [`Output`]. A handshake of its own in flight is
    /// abandoned: its RESP makes no session. Returns false, and changes nothing, if no
    /// rotation was submitted.
    pub fn apply_rotation_at_start(&mut self) -> bool {
        if !self.apply_rotation(0) {
            return false;
        }
        self.forget_own_previous();
        // (A handshake of this machine's own still in flight began under the old key:
        // `apply_rotation` marked it so, and forgetting the key abandoned it, as one under
        // a previous key is at the end of its time. Its RESP makes no session under a key
        // the roster no longer names.)
        let mut with: Vec<[u8; 16]> = self
            .peers
            .iter()
            .filter(|(_, state)| !state.metas.is_empty())
            .map(|(peer, _)| *peer)
            .collect();
        with.sort_unstable();
        for peer in with {
            self.erase_told(&peer, "oldkey");
        }
        true
    }

    /// This machine's previous static key is forgotten when its 24 hours are over
    /// (§2: at 86,400 seconds exactly), before anything that arrives then is judged.
    fn expire_own_previous(&mut self, now_ms: u64) {
        if self
            .rotation
            .previous_until
            .is_some_and(|until| now_ms >= until)
        {
            self.forget_own_previous();
        }
    }

    /// The previous static key and its time are gone; a handshake begun with it is
    /// abandoned.
    fn forget_own_previous(&mut self) {
        self.responder.drop_previous_static();
        self.rotation.previous = None;
        self.rotation.previous_until = None;
        // A handshake begun with that key and not complete is abandoned: no CONF
        // is sent for it (§2).
        for state in self.peers.values_mut() {
            state.other_key_next = false;
            if state
                .attempt
                .as_ref()
                .is_some_and(|a| a.old_until.is_some())
            {
                state.initiator.key_expired();
                state.awaiting = None;
                if let Some(attempt) = state.attempt.take() {
                    hook!(hs_end(attempt.index, "oldkey"));
                    self.by_index.remove(&attempt.index);
                }
            }
        }
    }

    /// Removes a member: its sessions, its handshake and its state go at once. Its
    /// static keys stop naming it; a key that names another member now (a device-key
    /// replacement keeps the static keys under a new `peer_id`, control §3.4, and the
    /// new record may come first) still names that one. The same holds for its previous
    /// key, though no path gives another member that key today (a new `peer_id`'s record
    /// is new, with no previous key): that half is defensive, and no test can reach it.
    pub fn remove_member(&mut self, peer: &[u8; 16]) {
        self.erase_all(peer);
        if let Some(state) = self.peers.remove(peer) {
            if self.by_static.get(&state.member.static_key) == Some(peer) {
                self.by_static.remove(&state.member.static_key);
            }
            if let Some((previous, _)) = state.previous_static
                && self.by_previous.get(&previous) == Some(peer)
            {
                self.by_previous.remove(&previous);
            }
            self.responder.forget(peer);
        }
    }

    fn erase_all(&mut self, peer: &[u8; 16]) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        for index in state.metas.keys() {
            self.by_index.remove(index);
        }
        hook!(erased_silently(state.metas.keys(), "admit"));
        if let Some(attempt) = state.attempt.take() {
            hook!(hs_end(attempt.index, "admit"));
            self.by_index.remove(&attempt.index);
        }
        state.metas.clear();
        state.awaiting = None;
        state.sessions.erase_all();
        state.initiator.admit_revoked();
    }

    /// Erases one session with a peer, as its `REJECT_AFTER` or the peer's restart would
    /// (§5); whatever ran in it is told, as for any session that is erased. Only under
    /// the `test-hooks` feature: the reference's vectors erase a session by hand (N46),
    /// and nothing that ships needs to. Returns whether there was such a session.
    #[cfg(feature = "test-hooks")]
    pub fn erase_session(&mut self, peer: &[u8; 16], local_index: u32, out: &mut Output) -> bool {
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let Some(slot) = state.sessions.slot_of(local_index) else {
            return false;
        };
        state.sessions.erase(slot);
        self.sync(peer, out);
        true
    }

    /// Asks for a pair-key refresh with a peer (an operator's request). It runs if this
    /// machine is the pair's refresher; the other side can only ask.
    pub fn refresh_pair_key<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let best = state.best(now_ms);
        let x = match &mut state.machine {
            Machine::R(r) => {
                r.request();
                r.on_timer(p, best.as_ref(), || entropy.exchange(), now_ms)
            }
            Machine::O(_) | Machine::None => return,
        };
        self.apply(p, peer, x, now_ms, entropy, out);
    }

    // -----------------------------------------------------------------------
    // Sending
    // -----------------------------------------------------------------------

    /// Starts a handshake with a peer because an operator asked for one (§9.1, draft
    /// 40): it is NOT held by the back-off, so a wait that a give-up left is ended and
    /// the attempt starts now. The count of give-ups is kept: if this attempt fails too
    /// the next wait is as long as it would have been. It is still refused while a
    /// handshake with that peer is under way. Each one is counted
    /// ([`hand_given_starts`](Self::hand_given_starts)).
    ///
    /// [`connect`](Self::connect) is for every other cause (something to send, a
    /// start-up, a path event) and is held by the back-off.
    pub fn connect_by_hand<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<(), Refused> {
        // What the clock owes at this instant comes first (§10, draft 70).
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        self.peers
            .get_mut(peer)
            .ok_or(Refused::NoSuchPeer)?
            .initiator
            .start_is_owed();
        // One attempt: a start given by hand sets no standing want.
        hook!(why("hand"));
        self.start_attempt(p, peer, now_ms, entropy, out)?;
        if let Some(state) = self.peers.get_mut(peer) {
            state.hand_starts += 1;
        }
        Ok(())
    }

    /// How many handshakes with a peer were started by hand, for the machine's status.
    pub fn hand_given_starts(&self, peer: &[u8; 16]) -> Option<u64> {
        Some(self.peers.get(peer)?.hand_starts)
    }

    /// Starts a handshake with a peer because there is something to send to it, naming
    /// the pair key the pair-key rules say. Held by the back-off (§9.1): refused as busy
    /// before the wait a give-up left is over, or while a handshake is under way.
    ///
    /// **It is a standing want, given once** (§9.1, draft 41): whether this call starts
    /// an attempt or is refused as busy, from now the machine goes on trying by itself,
    /// each attempt starting when the back-off's wait ends ([`next_deadline`] says
    /// when), until a session with the peer exists, the caller withdraws the want
    /// ([`withdraw_want`](Self::withdraw_want)), or the peer is removed. The caller need
    /// not ask again.
    ///
    /// [`next_deadline`]: Self::next_deadline
    pub fn connect<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<(), Refused> {
        // What the clock owes at this instant comes first (§10, draft 70).
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        hook!(why("send"));
        let started = self.start_attempt(p, peer, now_ms, entropy, out);
        // No USABLE session: one whose age has reached REJECT_AFTER, not yet erased by
        // the timers of this instant, is no session to send on (§5), so the want is set.
        if matches!(started, Ok(()) | Err(Refused::Busy))
            && let Some(state) = self.peers.get_mut(peer)
            && state.sessions.none_alive(now_ms)
        {
            state.wants = true;
        }
        started
    }

    /// The suites of this machine's own roster record changed (an entry that this
    /// machine has applied: its own binding, control change `0x03`). From this call on
    /// the machine lists these: it answers an INIT in any of them (§4.1 step 1), and
    /// the suite of each INIT it builds follows from them and the peer's list. A
    /// handshake under way goes on in the suite it began in.
    pub fn set_suites(&mut self, suites: Suites) {
        self.suites = suites;
    }

    /// The suites this machine lists.
    pub fn suites(&self) -> Suites {
        self.suites
    }

    /// At a joiner: it now holds its hub's record (control §9.2: `J_NONCE` carries
    /// it), which lists these suites. From this call on its join handshakes follow
    /// §4.1's rule, with this list and its own; before it they are in suite 2 (§4.9,
    /// "The joiner's suite"). `principal` is what [`Endpoint::join_through`] returned.
    /// Returns whether it names a join through a hub.
    pub fn join_hub_suites(&mut self, principal: &[u8; 16], suites: Suites) -> bool {
        match self.peers.get_mut(principal).map(|state| &mut state.join) {
            Some(Some(Join::Hub { suites: held, .. })) => {
                *held = Some(suites);
                true
            }
            _ => false,
        }
    }

    /// For the machine's status: the suite of an INIT this machine would send a peer
    /// now (§4.1). `Some(None)` is the line the status owes: this machine and that
    /// peer list no suite in common, so it sends that peer no INIT. `None`: no such
    /// peer.
    pub fn suite_with(&self, peer: &[u8; 16]) -> Option<Option<Suite>> {
        Some(suite_for(self.suites, self.peers.get(peer)?))
    }

    /// The caller no longer has anything to send to a peer: its standing want ends
    /// (§9.1, draft 41), and the machine starts no further attempt for it. A handshake
    /// under way goes on to its end. Returns whether a want stood.
    pub fn withdraw_want(&mut self, peer: &[u8; 16]) -> bool {
        self.peers
            .get_mut(peer)
            .is_some_and(|state| std::mem::take(&mut state.wants))
    }

    /// Whether a standing want for a peer stands, for the machine's status.
    pub fn wants(&self, peer: &[u8; 16]) -> Option<bool> {
        Some(self.peers.get(peer)?.wants)
    }

    /// One attempt: what [`connect`](Self::connect) and
    /// [`connect_by_hand`](Self::connect_by_hand) both do.
    fn start_attempt<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<(), Refused> {
        let state = self.peers.get_mut(peer).ok_or(Refused::NoSuchPeer)?;
        if admit_of(state, self.me.hub, self.suspended) == Admit::No {
            return Err(Refused::NotAllowed);
        }
        // A hub never initiates on a join session (§4.9).
        if matches!(state.join, Some(Join::Invite { .. })) {
            return Err(Refused::NotAllowed);
        }
        // Nor does a joiner once a `J_DONE` has been delivered to it (§4.9, draft 64).
        if state.join_over {
            return Err(Refused::NotAllowed);
        }
        // §4.1, "Which suite": the suite follows from the two lists. With none in
        // common no handshake starts: nothing is drawn, and no INIT and no cookie
        // request is sent, until one of the two records changes.
        let Some(suite) = suite_for(self.suites, state) else {
            return Err(Refused::NotAllowed);
        };
        if state.initiator.state() != InitiatorState::Idle || now_ms < state.initiator.not_before()
        {
            return Err(Refused::Busy);
        }
        let (psk, join) = match &state.join {
            Some(Join::Hub { invite_id, psk, .. }) => {
                (Some((*invite_id, Zeroizing::new(**psk))), true)
            }
            _ => (
                state
                    .machine
                    .key_to_name()
                    .map(|k| (k.id, Zeroizing::new(*k.key))),
                false,
            ),
        };
        // §4 (drafts 65 and 70), §10: the index is the first value drawn, and one in
        // use is drawn again before anything else is, and before the INIT is built; a
        // clash does not put the attempt off. The ephemeral values are drawn only once
        // an unused index has come: an INIT that is not built draws nothing more.
        let (first, made) = entropy.init_index();
        let Some(index) = unused_index(&self.by_index, first, entropy) else {
            self.counters.randomness_broken_last_ms = Some(now_ms);
            self.counters.randomness_broken += 1;
            return Err(Refused::Busy);
        };
        let InitSecrets { e_i, kem_seed } = made.unwrap_or_else(|| entropy.init_secrets());
        let random = InitRandom {
            sender_index: index,
            e_i,
            kem_seed,
        };
        // Which static key it initiates with (control §3.4, K5P §2). Until its own
        // rotation is applied: the current one. While it holds a previous key: the new
        // one toward a peer whose last handshake payload showed an epoch at or above
        // the entry's, whatever came before; toward a peer that is behind, the old one,
        // and after a handshake with it that gave up, the other one. (The alternation
        // is for a peer that may not know the new key. A peer that has the entry is
        // never tried with the old one because a handshake with the new one gave up.)
        let old = self.rotation.previous.as_ref().filter(|_| {
            let behind = state
                .last_roster
                .is_none_or(|(epoch, _)| epoch < self.rotation.entry_epoch);
            behind && !state.other_key_next
        });
        let old_until = old.and(self.rotation.previous_until);
        let start = Start {
            suite,
            network_id: self.me.network_id,
            s_i: Zeroizing::new(**old.unwrap_or(&self.me.static_secret)),
            payload1: Payload1 {
                roster_epoch: self.roster_epoch,
                roster_head: self.roster_head,
                pair_key_id: if join {
                    [0; 8]
                } else {
                    psk.as_ref().map_or([0; 8], |(id, _)| *id)
                },
                lanes_offered: state.lanes.unwrap_or(self.config.lanes),
                join,
                invite_id: if join {
                    psk.as_ref().map_or([0; 8], |(id, _)| *id)
                } else {
                    [0; 8]
                },
            },
            random,
        };
        let step = state
            .initiator
            .start(p, start, now_ms)
            .map_err(|_: CryptoError| Refused::Crypto)?;
        if psk.is_some()
            && !join
            && let Machine::R(r) = &mut state.machine
        {
            // §8.4: the INIT named a pair key. If the session comes back restricted, O
            // does not hold it.
            r.named_a_key_in(index);
        }
        state.attempt = Some(Attempt {
            index,
            suite,
            psk,
            join,
            old_until,
        });
        self.by_index.insert(index, *peer);
        hook!(hs_start(index));
        for bytes in step.send {
            out.send.push(Datagram {
                to: To::Peer(*peer),
                session: None,
                bytes,
                resend: false,
            });
        }
        Ok(())
    }

    /// Sends one IP packet to a peer on its current normal session.
    ///
    /// If the session is past `REKEY_AFTER` for this side, a new handshake starts with
    /// it. If there is no session of any kind, a handshake starts and the packet is
    /// refused: holding it meanwhile is the caller's choice (§8.5 allows up to 32
    /// packets for 2 seconds).
    pub fn send_ip<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        packet: &IpOut<'_>,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<(), Refused> {
        // What the clock owes at this instant comes first (§10, draft 70).
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        let state = self.peers.get_mut(peer).ok_or(Refused::NoSuchPeer)?;
        let Some(session) = state.sessions.for_data(now_ms) else {
            if state.sessions.none_alive(now_ms) {
                let _ = self.connect(p, peer, now_ms, entropy, out);
            }
            return Err(Refused::NoSession);
        };
        let index = session.local_index();
        let bytes = session
            .seal(p, packet.class, false, packet.lane, packet.packet, now_ms)
            .map_err(|_| Refused::NotAllowed)?;
        out.send.push(Datagram {
            to: To::Peer(*peer),
            session: Some(index),
            bytes,
            resend: false,
        });
        self.rekey_if_due(p, peer, Slot::Current, now_ms, entropy, out);
        Ok(())
    }

    /// Sends one IP packet to a peer on its current normal session, sealed where it
    /// lies. `packet` is the whole transport packet: its first 16 bytes are written
    /// with the header, the bytes after them up to the last 16 hold the IP packet
    /// (padded with zeros to a multiple of 16 bytes) and are encrypted in place, and
    /// the last 16 are written with the tag. On `Ok` the caller sends `packet` to the
    /// peer. Nothing is allocated for it.
    ///
    /// The rules are [`send_ip`](Self::send_ip)'s: the same session, counters and key
    /// update, and the same handshakes started. A handshake's datagrams are added to
    /// `out.send`, which the caller clears and reuses; `packet` itself is never put
    /// there. On a refusal `packet` is left as it was.
    ///
    /// On `Ok`, the session it was sealed under (this machine's index) and the packet's
    /// counter on its lane, for a sender that counts what it put on the wire by counter
    /// (`k5p-paths-v1.md` §7.3's lane records).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_ip_in_place<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        class: Class,
        lane: u8,
        packet: &mut [u8],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<Sealed, Refused> {
        // What the clock owes at this instant comes first (§10, draft 70).
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        let state = self.peers.get_mut(peer).ok_or(Refused::NoSuchPeer)?;
        let Some(session) = state.sessions.for_data(now_ms) else {
            if state.sessions.none_alive(now_ms) {
                let _ = self.connect(p, peer, now_ms, entropy, out);
            }
            return Err(Refused::NoSession);
        };
        session
            .seal_in_place(p, class, false, lane, packet, now_ms)
            .map_err(|_| Refused::NotAllowed)?;
        let sealed = Sealed {
            session: session.local_index(),
            counter: counter_in(packet),
        };
        self.rekey_if_due(p, peer, Slot::Current, now_ms, entropy, out);
        Ok(sealed)
    }

    /// What receiving lane `lane` of the peer's session `session` (this machine's index)
    /// has accepted, and how many counters above `above` (`k5p-paths-v1.md` §7.3's lane
    /// records: the count at or below a counter is `total - above`). `None` if there is
    /// no such peer, session or lane.
    pub fn accepted(
        &self,
        peer: &[u8; 16],
        session: u32,
        lane: u8,
        above: Option<u64>,
    ) -> Option<Accepted> {
        let sessions = &self.peers.get(peer)?.sessions;
        sessions
            .get(sessions.slot_of(session)?)?
            .accepted(lane, above)
    }

    /// Marks the highest counter accepted on receiving lane `lane` of the peer's session
    /// `session` (this machine's index), and returns it (`k5p-paths-v1.md` §7.3: a
    /// receiver notes each lane's highest counter at least every 50 ms). `None` if there
    /// is no such peer, session or lane, or nothing was accepted on it yet.
    pub fn mark(&self, peer: &[u8; 16], session: u32, lane: u8) -> Option<u64> {
        let sessions = &self.peers.get(peer)?.sessions;
        sessions.get(sessions.slot_of(session)?)?.mark(lane)
    }

    /// That lane's marks, oldest first, each with the count of counters accepted at or
    /// below it and whether that count is final (the replay window has moved past the
    /// mark). A lane record's `settled` is the newest mark that is final or was made at
    /// least 250 ms ago; the caller keeps the times.
    pub fn marks(&self, peer: &[u8; 16], session: u32, lane: u8) -> Option<[Option<Mark>; MARKS]> {
        let sessions = &self.peers.get(peer)?.sessions;
        sessions.get(sessions.slot_of(session)?)?.marks(lane)
    }

    /// Test hook (N76): from now this machine's pair-key machine for `peer` takes every
    /// pair-key frame it is sent and answers nothing; the transport goes on as it is.
    /// Only with the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    pub fn mute_exchange(&mut self, peer: &[u8; 16]) -> bool {
        self.peers
            .get_mut(peer)
            .map(|state| state.muted = Some(Vec::new()))
            .is_some()
    }

    /// Test hook (N76): the `ctype` of each pair-key frame the muted machine took.
    #[cfg(feature = "test-hooks")]
    pub fn muted_frames(&self, peer: &[u8; 16]) -> Vec<u8> {
        self.peers
            .get(peer)
            .and_then(|state| state.muted.clone())
            .unwrap_or_default()
    }

    /// Test hook (N58): the initiator toward `peer` holds this cookie until `until_ms`,
    /// as if a cookie reply had carried it. Only with the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    pub fn give_cookie(&mut self, peer: &[u8; 16], value: [u8; 16], until_ms: u64) -> bool {
        match self.peers.get_mut(peer) {
            Some(state) => {
                state.initiator.give_cookie(value, until_ms);
                true
            }
            None => false,
        }
    }

    /// Test hook: the cookie held for the address handshakes with `peer` go to, and when
    /// it stops being used.
    #[cfg(feature = "test-hooks")]
    pub fn held_cookie(&self, peer: &[u8; 16]) -> Option<([u8; 16], u64)> {
        self.peers.get(peer)?.initiator.held_cookie()
    }

    /// Test hook: the cookie held for `peer`'s address `to` (a relayed path's name, for
    /// one), and when it stops being used.
    #[cfg(feature = "test-hooks")]
    pub fn held_cookie_at(&self, peer: &[u8; 16], to: &Source) -> Option<([u8; 16], u64)> {
        self.peers.get(peer)?.initiator.held_cookie_at(to)
    }

    /// The path rules now send handshakes with `peer` to the address `to` (another of its
    /// addresses, a relayed path's name in place of a direct address, or back; or the
    /// first they name). A cookie and the `small_path` mark are kept for each address
    /// (§4.6, §4.8; relay §5: each relayed path has its own), so nothing is forgotten:
    /// from now on the INIT carries `to`'s cookie, if one younger than 120 s is held for
    /// it, and goes as fragments if `to` is marked small; what is held for the address
    /// before stays for it. Until the first call handshakes go to
    /// `initiator::NO_TARGET`. Returns whether the peer is known.
    pub fn handshake_target_changed(&mut self, peer: &[u8; 16], to: &Source) -> bool {
        match self.peers.get_mut(peer) {
            Some(state) => {
                state.initiator.set_target(*to);
                true
            }
            None => false,
        }
    }

    /// When the §9.1 timer of the handshake in hand with `peer` next sends the INIT
    /// again, or what goes in its place (1 s and 3 s after the handshake began); `None`
    /// when no such resend is left, no handshake is in hand, or the peer is not known.
    ///
    /// [`tick`](Self::tick) builds that resend for the address handshakes with the peer
    /// go to at that moment: its cookie keys the `mac2` or the fragments' `fmac`, and
    /// its `small_path` mark says whole or fragments. **So a caller that moves a resend
    /// to another path (`k5p-paths-v1.md` §9: each resend goes on the next relayed path)
    /// calls [`handshake_target_changed`](Self::handshake_target_changed) with that
    /// path's address before the `tick` at or after this instant, and sends every
    /// datagram of the resend there.** It never moves a datagram that is already built:
    /// [`Datagram::resend`] says afterwards which datagrams were the resend, as a check.
    /// [`handshake_resends_due`](Self::handshake_resends_due) lists the peers to look
    /// at before a `tick`.
    pub fn handshake_resend_due(&self, peer: &[u8; 16]) -> Option<u64> {
        self.peers.get(peer)?.initiator.resend_due()
    }

    /// The peers whose handshake's §9.1 resend a [`tick`](Self::tick) at `now_ms` will
    /// send ([`handshake_resend_due`](Self::handshake_resend_due) at or before
    /// `now_ms`), in ascending order of `peer_id`, which is the order `tick` takes them
    /// in.
    pub fn handshake_resends_due(&self, now_ms: u64) -> Vec<[u8; 16]> {
        let mut due: Vec<[u8; 16]> = self
            .peers
            .iter()
            .filter(|(_, state)| state.initiator.resend_due().is_some_and(|at| at <= now_ms))
            .map(|(peer, _)| *peer)
            .collect();
        due.sort_unstable();
        due
    }

    /// Where handshakes with `peer` go, as [`handshake_target_changed`] last said
    /// (`initiator::NO_TARGET` before it was first called); `None` for a peer this
    /// machine doesn't know.
    ///
    /// [`handshake_target_changed`]: Self::handshake_target_changed
    pub fn handshake_target(&self, peer: &[u8; 16]) -> Option<Source> {
        Some(self.peers.get(peer)?.initiator.target())
    }

    /// Sets or clears the `small_path` mark for `peer`'s address `to` (§4.8), and for no
    /// other of its addresses: while it is set, this machine's INIT to that peer goes as
    /// fragments when handshakes go to `to`. The path rules set it when the path is not
    /// confirmed to carry 1408 bytes, and clear it when it is. Returns whether the peer is
    /// known.
    pub fn set_small_path(
        &mut self,
        peer: &[u8; 16],
        to: &Source,
        small: bool,
        now_ms: u64,
    ) -> bool {
        match self.peers.get_mut(peer) {
            Some(state) => {
                state.initiator.set_small_path(*to, small, now_ms);
                true
            }
            None => false,
        }
    }

    /// Seals `plaintext` (a multiple of 16 bytes) as a path probe (`k5p-paths-v1.md` §2):
    /// class 0, `flags` bit 2, on `lane`, under the Established session whose index on
    /// this machine is `session`. Every kind of session may carry one, a session that
    /// carries no data on lane 0 only (§6).
    ///
    /// The packet is added to `out.send` as its last datagram, marked with the session.
    /// Where it goes is the path rules' choice, not the peer's usual path: the caller
    /// takes it from there and sends it to the address being probed.
    ///
    /// A probe counts for the timers as an empty packet does (paths §2): it arms neither
    /// `KEEPALIVE_AFTER` nor `DEAD_AFTER` and is not something to send for `REKEY_AFTER`,
    /// so this call starts no handshake.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_probe<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        session: u32,
        lane: u8,
        plaintext: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) -> Result<(), Refused> {
        let state = self.peers.get_mut(peer).ok_or(Refused::NoSuchPeer)?;
        if !state
            .metas
            .get(&session)
            .is_some_and(|meta| meta.established)
        {
            return Err(Refused::NoSession);
        }
        let s = state
            .sessions
            .slot_of(session)
            .and_then(|slot| state.sessions.get_mut(slot))
            .ok_or(Refused::NoSession)?;
        let bytes = s
            .seal(p, Class::Ip, true, lane, plaintext, now_ms)
            .map_err(|e| match e {
                SendRefused::Erased => Refused::NoSession,
                _ => Refused::NotAllowed,
            })?;
        out.send.push(Datagram {
            to: To::Peer(*peer),
            session: Some(session),
            bytes,
            resend: false,
        });
        Ok(())
    }

    /// `REKEY_AFTER`: something was just sent on a session that age renews; if that session
    /// is old enough for this side, a new handshake starts.
    fn rekey_if_due<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        slot: Slot,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        if self
            .peers
            .get(peer)
            .is_some_and(|state| state.sessions.wants_rekey(slot, now_ms))
        {
            hook!(why("rekey"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
    }

    /// Sends one control message to a peer, on the best session that may carry it.
    pub fn send_control<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        message: &ControlOut<'_>,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Result<(), Refused> {
        // What the clock owes at this instant comes first (§10, draft 70).
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        let state = self.peers.get(peer).ok_or(Refused::NoSuchPeer)?;
        let slot = state
            .sessions
            .slot_for_control(now_ms)
            .ok_or(Refused::NoSession)?;
        let session = state
            .sessions
            .get(slot)
            .ok_or(Refused::NoSession)?
            .local_index();
        let (carrier, hub_end) = self.carrier(peer, session).ok_or(Refused::NoSession)?;
        let with_hub = self.me.hub || state.member.hub;
        if !ctypes::allowed(carrier, with_hub, hub_end, Direction::Out, message.ctype) {
            return Err(Refused::NotAllowed);
        }
        if !self.send_message(p, peer, session, message.ctype, message.body, now_ms, out) {
            return Err(Refused::NotAllowed);
        }
        // "After `J_DONE`" is, for the hub, "from the moment it sends a `J_DONE` on that
        // session" (§4.9).
        if carrier == Carrier::Join && self.me.hub && message.ctype == ctypes::J_DONE {
            self.note_j_done(peer, session);
        }
        self.rekey_if_due(p, peer, slot, now_ms, entropy, out);
        Ok(())
    }

    /// Test hook: sends one control message on the session with this local index,
    /// whichever session §5's rule picks and whatever the `ctype` table says of it. No
    /// rule of K5P sends a frame this way: it is for a record in which a machine is made
    /// to send on a session that its peer has erased (N78). Returns whether it was sent.
    #[cfg(feature = "test-hooks")]
    pub fn send_control_on<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        local_index: u32,
        message: &ControlOut<'_>,
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        self.send_message(
            p,
            peer,
            local_index,
            message.ctype,
            message.body,
            now_ms,
            out,
        )
    }

    /// `J_DONE` has passed on this join session.
    fn note_j_done(&mut self, peer: &[u8; 16], session: u32) {
        if let Some(meta) = self
            .peers
            .get_mut(peer)
            .and_then(|state| state.metas.get_mut(&session))
        {
            meta.join_done = true;
        }
    }

    /// What kind of carrier a session is for the `ctype` table, and the table's
    /// `i_am_hub`: whether this machine is a hub, or, at the door, whether its end is
    /// the hub's (a suspended hub's own end of a session with another hub is not).
    fn carrier(&self, peer: &[u8; 16], session: u32) -> Option<(Carrier, bool)> {
        let state = self.peers.get(peer)?;
        let meta = state.metas.get(&session)?;
        // §2 (draft 74): behind the door, this machine's end of every session with a
        // hub is the door's, one made before the suspension was in force here with the
        // rest. Never a join session.
        let behind = meta.kind != Kind::Join && (meta.behind || state.behind);
        Some(if behind {
            (Carrier::SuspendedDoor, false)
        } else if meta.door {
            (Carrier::SuspendedDoor, true)
        } else {
            let carrier = match meta.kind {
                Kind::Normal if state.member.lease_out => Carrier::ControlOnly,
                Kind::Normal => Carrier::Normal,
                Kind::Restricted => Carrier::Restricted,
                Kind::ControlOnly => Carrier::ControlOnly,
                Kind::Join if meta.join_done => Carrier::JoinDone,
                Kind::Join => Carrier::Join,
            };
            (carrier, self.me.hub)
        })
    }

    /// Cuts a control message and seals its segments on one session. Returns whether it
    /// was sent.
    #[allow(clippy::too_many_arguments)]
    fn send_message<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        session: u32,
        ctype: u8,
        body: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let (Some(meta), Some(slot)) = (
            state.metas.get_mut(&session),
            state.sessions.slot_of(session),
        ) else {
            return false;
        };
        let Ok(segments) = meta.tx.cut(ctype, body, self.config.control_segment_len) else {
            return false;
        };
        let Some(s) = state.sessions.get_mut(slot) else {
            return false;
        };
        for segment in segments {
            match s.seal(p, Class::Ip, false, 0, &segment, now_ms) {
                Ok(bytes) => out.send.push(Datagram {
                    to: To::Peer(*peer),
                    session: Some(session),
                    bytes,
                    resend: false,
                }),
                Err(_) => return false,
            }
        }
        true
    }

    // -----------------------------------------------------------------------
    // Receiving
    // -----------------------------------------------------------------------

    /// Takes one datagram and hands back everything it caused in a new [`Output`], an
    /// IP packet as a new vector in `Output::ip`. The same as
    /// [`datagram_in_place`](Self::datagram_in_place), which a data path uses.
    pub fn datagram_in<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
    ) -> Output {
        let mut out = Output::default();
        let mut buf = Zeroizing::new(datagram.to_vec());
        if let Some(opened) = self.datagram_in_place(p, &mut buf, source, now_ms, entropy, &mut out)
        {
            buf.truncate(opened.plaintext.end);
            buf.drain(..opened.plaintext.start);
            out.ip.push(Delivered {
                peer: opened.peer,
                session: opened.session,
                class: opened.class,
                lane: opened.lane,
                packet: buf,
            });
        }
        out
    }

    /// [`relayed_datagram_in_place`](Self::relayed_datagram_in_place), with an IP packet
    /// as a new vector in `Output::ip`.
    pub fn relayed_datagram_in<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        name: Source,
        named: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
    ) -> Output {
        let mut out = Output::default();
        let mut buf = Zeroizing::new(datagram.to_vec());
        if let Some(opened) =
            self.relayed_datagram_in_place(p, &mut buf, name, named, now_ms, entropy, &mut out)
        {
            buf.truncate(opened.plaintext.end);
            buf.drain(..opened.plaintext.start);
            out.ip.push(Delivered {
                peer: opened.peer,
                session: opened.session,
                class: opened.class,
                lane: opened.lane,
                packet: buf,
            });
        }
        out
    }

    /// Takes one datagram, opening a transport packet where it lies.
    ///
    /// For an IP packet that authenticated and that its session may carry, returns
    /// where its plaintext now is in `datagram`; nothing is allocated for it, and
    /// erasing the plaintext when done is the caller's to do. Everything else a
    /// datagram causes (handshake replies, probes, control messages, events) is added
    /// to `out`, which the caller clears and reuses; `out.ip` is not used.
    ///
    /// When `None` is returned `datagram` holds nothing to use, and no plaintext: a
    /// probe or a control frame is copied to `out` and overwritten with zeros.
    ///
    /// **This is the entry for a datagram that did NOT arrive in a relay envelope.** One
    /// whose source address begins `FF` is dropped here, counted, before anything else
    /// (§4, draft 46): that byte begins only multicast addresses, which are never a
    /// source, and the names of relayed sources. A packet taken out of an envelope goes
    /// to [`relayed_datagram_in_place`](Self::relayed_datagram_in_place).
    pub fn datagram_in_place<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Option<OpenedIp> {
        // Not in an envelope: no path set names a peer. Cleared here too, so that a
        // panic a caller caught inside a relayed packet's handling cannot leave it set.
        self.named = None;
        if source.addr[0] == RELAY_NAME_FIRST {
            self.counters.relay_name_outside_envelope += 1;
            datagram.fill(0);
            return None;
        }
        self.take_in_place(p, datagram, source, now_ms, entropy, out)
    }

    /// [`datagram_in_place`](Self::datagram_in_place) for a caller that names the socket
    /// the datagram arrived on. Nothing is decided by `local`: it is kept with an
    /// accepted RESP's source and handed back on [`Event::Established`]
    /// ([`RespFrom`]; `k5p-paths-v1.md` §1, cause 3).
    #[allow(clippy::too_many_arguments)]
    pub fn datagram_in_place_on<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        source: Source,
        local: Local,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Option<OpenedIp> {
        self.arrived = Some(local);
        let opened = self.datagram_in_place(p, datagram, source, now_ms, entropy, out);
        self.arrived = None;
        opened
    }

    /// The inner packet of a relay envelope, with the name `k5p-relay-v1.md` §5 gives
    /// its source (16 bytes that begin `FF`, port 0). Otherwise as
    /// [`datagram_in_place`](Self::datagram_in_place). A `name` that does not begin
    /// `FF` is no name: the packet is dropped, counted.
    #[allow(clippy::too_many_arguments)]
    pub fn relayed_datagram_in_place<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        name: Source,
        named: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Option<OpenedIp> {
        if name.addr[0] != RELAY_NAME_FIRST {
            self.counters.dropped += 1;
            datagram.fill(0);
            return None;
        }
        // Relay §4, peer step 4: only the principal the path set names is heard on it.
        self.named = Some(*named);
        // A relayed packet has no socket of its own to name (cleared here too, as
        // `named` is in the other entry: a caught panic cannot leave it set).
        self.arrived = None;
        let opened = self.take_in_place(p, datagram, name, now_ms, entropy, out);
        self.named = None;
        opened
    }

    /// Whether this machine has a handshake under way toward `peer` with that index.
    fn handshake_under_way(&self, peer: &[u8; 16], index: u32) -> bool {
        self.peers
            .get(peer)
            .and_then(|state| state.attempt.as_ref())
            .is_some_and(|attempt| attempt.index == index)
    }

    /// Whether a packet being handled came in a relay envelope whose path set names a
    /// peer other than `principal` (relay §4, peer step 4). Counted if so.
    fn not_the_named(&mut self, principal: Option<[u8; 16]>) -> bool {
        match (self.named, principal) {
            (Some(named), Some(principal)) if named != principal => {
                self.counters.relay_wrong_principal += 1;
                true
            }
            _ => false,
        }
    }

    fn take_in_place<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> Option<OpenedIp> {
        self.clock_ms = self.clock_ms.max(now_ms);
        // §10 (draft 70): what is due by the clock at this instant is done before the
        // packet delivered at it: the rotations of `bk` and `rk`, and the end of a
        // previous static key's 24 hours.
        self.rotations(now_ms, entropy);
        self.hand_over(out);
        self.expire_own_previous(now_ms);
        let mut opened = None;
        let handled = match datagram.first().copied() {
            Some(t) if t == PacketType::Init as u8 => {
                self.on_init(p, datagram, source, now_ms, entropy, out)
            }
            Some(t) if t == PacketType::Resp as u8 => {
                self.on_resp(p, datagram, source, now_ms, out)
            }
            Some(t) if t == PacketType::CookieReply as u8 => {
                self.on_cookie_reply(p, datagram, now_ms, out)
            }
            Some(t) if t == PacketType::Conf as u8 => {
                self.on_conf(p, datagram, source, now_ms, entropy, out)
            }
            Some(t) if t == PacketType::Fragment as u8 => {
                self.on_fragment(p, datagram, source, now_ms, entropy, out)
            }
            Some(t) if t == PacketType::Transport as u8 => {
                let (handled, ip) = self.on_transport(p, datagram, source, now_ms, entropy, out);
                opened = ip;
                handled
            }
            Some(0x07) => {
                let arrival = Arrival::new(datagram, source, now_ms);
                match self
                    .responder
                    .on_cookie_request_with(p, &arrival, || entropy.cookie_nonce())
                {
                    Ok(reply) => {
                        out.send.push(Datagram {
                            to: To::Source(source),
                            session: None,
                            bytes: reply.to_vec(),
                            resend: false,
                        });
                        true
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        };
        if !handled {
            hook!(dropped());
            self.counters.dropped += 1;
        }
        opened
    }

    fn on_init<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> bool {
        let arrival = Arrival::new(datagram, source, now_ms);
        let view = View {
            i_am_hub: self.me.hub,
            suspended: self.suspended,
            suites: self.suites,
            lanes: self.config.lanes,
            roster_epoch: self.roster_epoch,
            roster_head: self.roster_head,
            by_static: &self.by_static,
            by_previous: &self.by_previous,
            peers: &self.peers,
            now_ms,
            heard: Cell::new(None),
            named: self.named,
            wrong: Cell::new(false),
        };
        let draws = Draws {
            by_index: &self.by_index,
            entropy,
            broken: &mut self.counters.randomness_broken,
            last: &mut self.counters.randomness_broken_last_ms,
            now_ms,
        };
        let answer = self
            .responder
            .on_init(p, &arrival, draws, &view, &mut self.gate);
        if view.wrong.take() {
            self.counters.relay_wrong_principal += 1;
        }
        if let Some((peer, epoch, head)) = view.heard.take()
            && let Some(state) = self.peers.get_mut(&peer)
        {
            state.last_roster = Some((epoch, head));
            state.last_init_epoch = Some(epoch);
        }
        match answer {
            Ok(InitAnswer::Resp(resp)) => out.send.push(Datagram {
                to: To::Source(source),
                session: None,
                bytes: resp.to_vec(),
                resend: false,
            }),
            Ok(InitAnswer::CookieReply(reply)) => {
                out.send.push(Datagram {
                    to: To::Source(source),
                    session: None,
                    bytes: reply.to_vec(),
                    resend: false,
                });
            }
            Err(_) => return false,
        }
        true
    }

    fn on_fragment<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> bool {
        let Ok(fragment) = Fragment::parse(datagram) else {
            return false;
        };
        if fragment.of() == FragmentOf::Init {
            let arrival = Arrival::new(datagram, source, now_ms);
            let view = View {
                i_am_hub: self.me.hub,
                suspended: self.suspended,
                suites: self.suites,
                lanes: self.config.lanes,
                roster_epoch: self.roster_epoch,
                roster_head: self.roster_head,
                by_static: &self.by_static,
                by_previous: &self.by_previous,
                peers: &self.peers,
                now_ms,
                heard: Cell::new(None),
                named: self.named,
                wrong: Cell::new(false),
            };
            let draws = Draws {
                by_index: &self.by_index,
                entropy,
                broken: &mut self.counters.randomness_broken,
                last: &mut self.counters.randomness_broken_last_ms,
                now_ms,
            };
            let answer = self
                .responder
                .on_init_fragment(p, &arrival, draws, &view, &mut self.gate);
            if view.wrong.take() {
                self.counters.relay_wrong_principal += 1;
            }
            if let Some((peer, epoch, head)) = view.heard.take()
                && let Some(state) = self.peers.get_mut(&peer)
            {
                state.last_roster = Some((epoch, head));
                state.last_init_epoch = Some(epoch);
            }
            return match answer {
                Ok(datagrams) => {
                    for bytes in datagrams {
                        out.send.push(Datagram {
                            to: To::Source(source),
                            session: None,
                            bytes,
                            resend: false,
                        });
                    }
                    true
                }
                Err(_) => false,
            };
        }
        // A RESP fragment: `frag_id` is the initiator's index.
        let index = fragment.frag_id();
        let Some(peer) = self.by_index.get(&index).copied() else {
            return false;
        };
        let Some(state) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(attempt) = state.attempt.as_ref().filter(|a| a.index == index) else {
            return false;
        };
        let psk = match &attempt.psk {
            Some((_, key)) if attempt.join => InitiatorPsk::Join(key),
            Some((_, key)) => InitiatorPsk::PairKey(key),
            None => InitiatorPsk::None,
        };
        match state.initiator.on_resp_fragment(p, datagram, &psk, now_ms) {
            Ok(step) => {
                self.on_step(p, &peer, step, Some(source), now_ms, out);
                true
            }
            Err(_) => false,
        }
    }

    fn on_cookie_reply<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        let Ok(reply) = CookieReply::parse(datagram) else {
            return false;
        };
        let index = reply.receiver_index();
        let Some(peer) = self.by_index.get(&index).copied() else {
            return false;
        };
        // After the index is matched to a handshake under way (§4.3 step 2): one that
        // names no handshake is the ordinary drop, whatever path it came on.
        if self.handshake_under_way(&peer, index) && self.not_the_named(Some(peer)) {
            return false;
        }
        let Some(state) = self.peers.get_mut(&peer) else {
            return false;
        };
        match state.initiator.on_cookie_reply(p, datagram, now_ms) {
            Ok(step) => {
                self.on_step(p, &peer, step, None, now_ms, out);
                true
            }
            Err(_) => false,
        }
    }

    fn on_resp<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        source: Source,
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        let Ok(resp) = Resp::parse(datagram) else {
            return false;
        };
        let index = resp.receiver_index();
        hook!(step("4.3/2"));
        let Some(peer) = self.by_index.get(&index).copied() else {
            return false;
        };
        // After the index is matched to a handshake under way (§4.3 step 2): one that
        // names no handshake is the ordinary drop, whatever path it came on.
        if self.handshake_under_way(&peer, index) && self.not_the_named(Some(peer)) {
            return false;
        }
        let Some(state) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(attempt) = state.attempt.as_ref().filter(|a| a.index == index) else {
            return false;
        };
        let psk = match &attempt.psk {
            Some((_, key)) if attempt.join => InitiatorPsk::Join(key),
            Some((_, key)) => InitiatorPsk::PairKey(key),
            None => InitiatorPsk::None,
        };
        match state.initiator.on_resp(p, datagram, &psk, now_ms) {
            Ok(step) => {
                self.on_step(p, &peer, step, Some(source), now_ms, out);
                true
            }
            Err(_) => false,
        }
    }

    /// Acts on what the initiator's machine returned: datagrams, a finished handshake's
    /// keys, or a give-up.
    fn on_step<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        step: Step,
        source: Option<Source>,
        now_ms: u64,
        out: &mut Output,
    ) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // The §9.1 timer's resend (paths §9, draft 27): said on each datagram of it.
        let resend = step.resend;
        match step.event {
            InitiatorEvent::None => {}
            InitiatorEvent::GaveUp => {
                state.awaiting = None;
                if let Some(attempt) = state.attempt.take() {
                    self.by_index.remove(&attempt.index);
                }
                // Control §3.4: the next attempt uses the other key.
                if self.rotation.previous.is_some() {
                    state.other_key_next = !state.other_key_next;
                }
            }
            InitiatorEvent::Keyed(done) => {
                let Some(attempt) = state.attempt.as_ref() else {
                    return;
                };
                let index = attempt.index;
                let suite = attempt.suite;
                let join = attempt.join;
                let old_until = attempt.old_until;
                state.last_roster = Some((done.payload2.roster_epoch, done.payload2.roster_head));
                let named = if done.restricted || join {
                    None
                } else {
                    attempt.psk.as_ref().map(|(id, _)| *id)
                };
                // §2: this machine's own end of every session with a hub, while a
                // suspension against it is in force here; or a hub's end of a session
                // with a member it holds suspended.
                let behind = state.behind && !join;
                let door = behind || (state.member.suspended && self.me.hub && !join);
                let kind = if join {
                    Kind::Join
                } else if done.restricted {
                    Kind::Restricted
                } else if door || admit(&state.member, self.me.hub) == Admit::ControlOnly {
                    Kind::ControlOnly
                } else {
                    Kind::Normal
                };
                let done = *done;
                let params = SessionParams::new(
                    suite,
                    Role::Initiator,
                    kind,
                    index,
                    done.responder_index,
                    done.secrets,
                    now_ms,
                )
                .with_lanes(done.payload2.lanes_agreed)
                .with_hub(self.me.hub || state.member.hub)
                .ending_by(old_until);
                let Ok(session) = Session::new(p, params) else {
                    return;
                };
                state.awaiting = Some(session);
                let origin = source.map_or([0; 16], |s| s.addr);
                // Paths §1, cause 3: the RESP's own source and the socket it came to,
                // as this datagram arrived.
                let arrived = self.arrived;
                let resp_from = source.map(|source| RespFrom {
                    source,
                    local: arrived,
                });
                state.metas.insert(
                    index,
                    Meta {
                        info: SessionInfo::new(index, exchange_kind(kind), done.th, origin),
                        kind,
                        role: Role::Initiator,
                        named,
                        established: false,
                        established_ms: 0,
                        door,
                        behind,
                        join_done: false,
                        old_key: old_until.is_some(),
                        submitted: false,
                        shown_epoch: done.payload2.roster_epoch,
                        answered_behind: false,
                        tx: ControlSender::new(),
                        rx: ControlReassembly::new(),
                        ack: None,
                        biscuit_no: None,
                        lanes: done.payload2.lanes_agreed,
                        resp_from,
                    },
                );
            }
        }
        for bytes in step.send {
            out.send.push(Datagram {
                to: To::Peer(*peer),
                session: None,
                bytes,
                resend,
            });
        }
        self.sync(peer, out);
    }

    fn on_conf<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> bool {
        let arrival = Arrival::new(datagram, source, now_ms);
        let mut view = View {
            i_am_hub: self.me.hub,
            suspended: self.suspended,
            suites: self.suites,
            lanes: self.config.lanes,
            roster_epoch: self.roster_epoch,
            roster_head: self.roster_head,
            by_static: &self.by_static,
            by_previous: &self.by_previous,
            peers: &self.peers,
            now_ms,
            heard: Cell::new(None),
            named: self.named,
            wrong: Cell::new(false),
        };
        let by_index = &self.by_index;
        let outcome = self.responder.on_conf(p, &arrival, &mut view, |index| {
            by_index.contains_key(&index)
        });
        if view.wrong.take() {
            self.counters.relay_wrong_principal += 1;
        }
        let opened = match outcome {
            Ok(ConfOutcome::Created(opened)) => *opened,
            Ok(ConfOutcome::RepeatAck) => {
                // The same ACK again, for the session that CONF created.
                let Ok(conf) = Conf::parse(datagram) else {
                    return false;
                };
                let index = conf.receiver_index();
                // The session that CONF made is another principal's than the path names:
                // its ACK is not sent again down this path.
                if self.not_the_named(self.by_index.get(&index).copied()) {
                    return false;
                }
                let ack = self
                    .by_index
                    .get(&index)
                    .and_then(|peer| self.peers.get(peer))
                    .and_then(|state| state.metas.get(&index))
                    .and_then(|meta| meta.ack.clone());
                if let Some(bytes) = ack {
                    out.send.push(Datagram {
                        to: To::Source(source),
                        session: Some(index),
                        bytes,
                        resend: false,
                    });
                }
                return true;
            }
            // §4.5 step 5: "further copies in that second are dropped, counted".
            Ok(ConfOutcome::RepeatSuppressed) => return false,
            Err(_) => return false,
        };
        let peer = opened.biscuit.principal;
        if self.not_the_named(Some(peer)) {
            return false;
        }
        let Some(state) = self.peers.get_mut(&peer) else {
            return false;
        };
        // A join CONF creates a session for an invite, and binds the invite to the
        // static key in its biscuit: from now on only that key may use it (§4.9).
        let join = opened.biscuit.kind == PrincipalKind::Join;
        match (&mut state.join, join) {
            (Some(Join::Invite { bound, .. }), true) => {
                bound.get_or_insert(opened.biscuit.s_i);
            }
            (None, false) => {}
            _ => return false,
        }
        // §2 (draft 72): the end of the machine the suspension is against is the
        // door's whoever started the handshake, and whatever the hub's end is.
        let behind = state.behind && !join;
        let door = behind || (state.member.suspended && self.me.hub && !join);
        // A session made with a previous static key ends when that key's 24 hours do
        // (§2, draft 42): here, the peer's previous key as the biscuit's `S_i`.
        let ends_ms = [
            state
                .previous_static
                .filter(|(key, _)| *key == opened.biscuit.s_i)
                .map(|(_, until)| until),
            // ... or this machine's own, which the INIT was addressed to.
            opened
                .biscuit
                .previous_static
                .then_some(self.rotation.previous_until)
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min();
        let old_key = ends_ms.is_some();
        // §4.5 step 4 (draft 101): answered under a key this machine had submitted. If its
        // entry has been applied since, the session is one made with current keys.
        let submitted =
            opened.biscuit.submitted_static && self.responder.submitted() != Submitted::Applied;
        let kind = if join {
            Kind::Join
        } else if opened.biscuit.restricted {
            Kind::Restricted
        } else if behind || admit(&state.member, self.me.hub) == Admit::ControlOnly {
            Kind::ControlOnly
        } else {
            Kind::Normal
        };
        let index = opened.responder_index;
        let params = SessionParams::new(
            opened.biscuit.suite,
            Role::Responder,
            kind,
            index,
            opened.biscuit.index_i,
            opened.secrets,
            now_ms,
        )
        .with_lanes(opened.biscuit.lanes)
        .with_hub(self.me.hub || state.member.hub)
        .ending_by(ends_ms);
        let Ok(mut session) = Session::new(p, params) else {
            return false;
        };
        // The ACK: this side's first packet, lane 0, counter 0, empty.
        let Ok(ack) = session.seal(p, Class::Ip, false, 0, &[], now_ms) else {
            return false;
        };
        state.sessions.install(session, now_ms);
        // A session with the peer exists: a standing want is met (§9.1, draft 41).
        state.wants = false;
        let named = (!opened.biscuit.restricted && !join).then_some(opened.biscuit.pair_key_id);
        state.metas.insert(
            index,
            Meta {
                info: SessionInfo::new(index, exchange_kind(kind), opened.th, source.addr),
                kind,
                role: Role::Responder,
                named,
                established: false,
                established_ms: 0,
                door,
                behind,
                join_done: false,
                old_key,
                submitted,
                shown_epoch: 0,
                answered_behind: opened.biscuit.behind_on_roster,
                tx: ControlSender::new(),
                rx: ControlReassembly::new(),
                ack: Some(ack.clone()),
                biscuit_no: Some(opened.biscuit_no),
                lanes: opened.biscuit.lanes,
                resp_from: None,
            },
        );
        self.by_index.insert(index, peer);
        out.send.push(Datagram {
            to: To::Source(source),
            session: Some(index),
            bytes: ack,
            resend: false,
        });
        // §5: a CONF from the peer created a normal session and this machine's peer_id
        // is the greater: its own handshake, if still waiting for a RESP, is abandoned.
        if kind == Kind::Normal
            && self.me.peer_id > peer
            && state.initiator.peer_session_created()
            && let Some(attempt) = state.attempt.take()
        {
            hook!(hs_end(attempt.index, "abandon"));
            self.by_index.remove(&attempt.index);
        }
        // A session this one replaced in its slot (§5) is gone before this one becomes
        // Established: the pair-key machine is told so first. R in Done on a restricted
        // session that a newer one has just replaced has no exchange under way, and
        // the newer one is a trigger (§8.4; vector N42 at 93 s).
        self.sync(&peer, out);
        self.established(p, &peer, index, now_ms, entropy, out);
        true
    }

    /// A transport packet, opened where it lies. Returns whether it was handled (else
    /// it counts as dropped) and, for an IP packet, where its plaintext is.
    fn on_transport<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        _source: Source,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) -> (bool, Option<OpenedIp>) {
        let Ok(packet) = Transport::parse(datagram) else {
            return (false, None);
        };
        let index = packet.header.receiver_index;
        let lane = packet.header.lane;
        hook!(step("no-session"));
        let Some(peer) = self.by_index.get(&index).copied() else {
            return (false, None);
        };
        // Before it is opened: a packet under another principal's session moves no
        // replay window and no key phase, and no frame in it is acted on.
        if self.not_the_named(Some(peer)) {
            return (false, None);
        }
        let Some(state) = self.peers.get_mut(&peer) else {
            return (false, None);
        };
        // A session this machine initiated and that is not Established yet is opened where
        // it waits; the first packet that authenticates on it makes it one of the peer's
        // sessions, and the current one if it is normal.
        let awaited = state
            .awaiting
            .as_ref()
            .is_some_and(|s| s.local_index() == index);
        let opened = match state.awaiting.as_mut() {
            Some(session) if awaited => session.open_in_place(p, datagram, now_ms),
            _ => state
                .sessions
                .open_in_place(p, datagram, now_ms)
                .map(|(_, r)| r),
        };
        let authentic = matches!(opened, Ok(_) | Err(SessionDropped::Limited));
        if !authentic {
            hook!(transport_dropped(opened.as_ref().err()));
            self.sync(&peer, out);
            return (false, None);
        }
        if awaited && let Some(session) = state.awaiting.take() {
            state.sessions.install(session, now_ms);
            // A session with the peer exists: a standing want is met (§9.1, draft 41).
            state.wants = false;
        }
        // Anything authentic on a session this machine initiated is its ACK (§9.1).
        let first = state.metas.get(&index).is_some_and(|m| !m.established);
        if first {
            // §9.1 (draft 36): a handshake that gave a restricted session counts as a
            // give-up for the back-off; any other shows the peer is there.
            let restricted = state
                .metas
                .get(&index)
                .is_some_and(|m| m.kind == Kind::Restricted);
            let done = if restricted {
                state
                    .initiator
                    .established_restricted(now_ms, entropy.jitter())
            } else {
                state.initiator.established()
            };
            if done {
                state.attempt = None;
            }
            // §5 (draft 82): a control-only session replaces none, so the current
            // session is still there, and still dead or still old. The handshake
            // `DEAD_AFTER` started for it is over, and `REKEY_AFTER` has had its one:
            // neither starts another at the next timer pass.
            if done
                && state
                    .metas
                    .get(&index)
                    .is_some_and(|m| m.kind == Kind::ControlOnly)
            {
                state.sessions.gave_control_only(now_ms);
            }
            // As for a session a CONF creates: what this one replaced is gone first.
            self.sync(&peer, out);
            self.established(p, &peer, index, now_ms, entropy, out);
        }
        let received = match opened {
            Ok(r) => r,
            Err(_) => {
                hook!(refused(
                    match (
                        self.carrier(&peer, index).map(|(carrier, _)| carrier),
                        self.me.hub || self.peers.get(&peer).is_some_and(|s| s.member.hub),
                    ) {
                        (Some(Carrier::Normal), true) => "6/hub",
                        _ => "6/limited",
                    }
                ));
                self.counters.limited += 1;
                out.heard.push(Heard {
                    peer,
                    session: index,
                    lane,
                    empty: false,
                });
                return (true, None);
            }
        };
        let plaintext = &mut datagram[received.plaintext.clone()];
        match received.what {
            What::Empty => out.heard.push(Heard {
                peer,
                session: index,
                lane,
                empty: true,
            }),
            What::Ip => {
                return (
                    true,
                    Some(OpenedIp {
                        peer,
                        session: index,
                        class: received.class,
                        lane: received.lane,
                        plaintext: received.plaintext,
                    }),
                );
            }
            What::Probe => {
                out.probes.push(Delivered {
                    peer,
                    session: index,
                    class: received.class,
                    lane: received.lane,
                    packet: Zeroizing::new(plaintext.to_vec()),
                });
                plaintext.zeroize();
            }
            What::Control => {
                out.heard.push(Heard {
                    peer,
                    session: index,
                    lane,
                    empty: false,
                });
                let added = self
                    .peers
                    .get_mut(&peer)
                    .and_then(|state| state.metas.get_mut(&index))
                    .map(|meta| meta.rx.add(plaintext, now_ms));
                plaintext.zeroize();
                match added {
                    Some(Ok(Some(message))) => {
                        self.on_control(
                            p,
                            &peer,
                            index,
                            message.ctype,
                            message.body,
                            now_ms,
                            entropy,
                            out,
                        );
                    }
                    Some(Ok(None)) | None => {}
                    Some(Err(_)) => {
                        hook!(refused("8.1"));
                        self.counters.dropped += 1;
                    }
                }
            }
        }
        (true, None)
    }

    /// A whole control message arrived on a session.
    #[allow(clippy::too_many_arguments)]
    fn on_control<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        session: u32,
        ctype: u8,
        body: Vec<u8>,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        let Some((carrier, hub_end)) = self.carrier(peer, session) else {
            return;
        };
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let with_hub = self.me.hub || state.member.hub;
        if !ctypes::allowed(carrier, with_hub, hub_end, Direction::In, ctype) {
            hook!(refused(match carrier {
                _ if !ctypes::is_defined(ctype) => "8.1/ctype",
                Carrier::Join | Carrier::JoinDone => "4.9/ctype",
                _ => "6/limited",
            }));
            self.counters.ctype_refused += 1;
            return;
        }
        // "… for the joiner from the moment one is delivered to it on that session"
        // (§4.9): K5P looks at the `ctype` of that one frame and at nothing inside it.
        if carrier == Carrier::Join
            && !self.me.hub
            && ctype == ctypes::J_DONE
            && let Some(meta) = state.metas.get_mut(&session)
        {
            meta.join_done = true;
            state.join_over = true;
        }
        if !(0x01..=0x06).contains(&ctype) {
            out.control.push(ControlIn {
                peer: *peer,
                session,
                ctype,
                body,
            });
            return;
        }
        let Ok(frame) = Frame::decode(ctype, &body) else {
            hook!(refused("8.1"));
            self.counters.dropped += 1;
            return;
        };
        let Some((info, old_key)) = state
            .metas
            .get(&session)
            .map(|m| (m.info, m.old_key || m.submitted || state.behind_in(m)))
        else {
            return;
        };
        // §8.4 (draft 42): in a session made with a previous static key every pair-key
        // frame is dropped, counted: no state changes, nothing is decapsulated, and
        // there is no §8.6 alarm. A `PK_PING` is no part of an exchange and is not one
        // of them (§8.5, draft 51): nothing is done with it anywhere, and nothing counted.
        if frame == Frame::PkPing {
            return;
        }
        // The same in a session this machine answered under a submitted key, until it
        // applies the entry (draft 101): the two ends hold different records of its
        // `ekS`, and an exchange could only end in a wrong tag. And the same while this
        // machine is behind the peer on the roster in that session (drafts 105, 106):
        // the two may hold different `peer_id`s for one of them.
        if old_key {
            self.counters.pair_key_ignored += 1;
            return;
        }
        // §8.4 (draft 78), O's table: a `PK1` on a previous session is dropped, counted,
        // with no state change and no answer. Its `PK2` could only go on that session,
        // and nothing is sent on a previous one: R abandons that exchange when it sees
        // the newer session, and starts another there.
        if matches!(frame, Frame::Pk1 { .. })
            && matches!(state.machine, Machine::O(_))
            && matches!(
                state.sessions.slot_of(session),
                Some(Slot::Previous | Slot::Earlier(_))
            )
        {
            self.counters.pair_key_ignored += 1;
            return;
        }
        #[cfg(feature = "test-hooks")]
        if let Some(taken) = &mut state.muted {
            taken.push(ctype);
            return;
        }
        let best = state.best(now_ms);
        let x = match &mut state.machine {
            Machine::R(r) => r.on_frame(
                p,
                &info,
                &frame,
                best.as_ref(),
                || entropy.exchange(),
                now_ms,
            ),
            Machine::O(o) => o.on_frame(
                p,
                &info,
                &frame,
                best.as_ref(),
                || entropy.exchange(),
                now_ms,
            ),
            Machine::None => return,
        };
        self.apply(p, peer, x, now_ms, entropy, out);
    }

    /// A session became Established ([`session_established`](Self::session_established)),
    /// and then §9.1's row for a handshake that a normal session has overtaken (draft
    /// 91), once the pair-key machine has been told of the session: the key this machine
    /// would name is the one it would name after that.
    fn established<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        session: u32,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        let normal = self
            .peers
            .get(peer)
            .and_then(|state| state.metas.get(&session))
            .is_some_and(|meta| meta.kind == Kind::Normal);
        // §2 (draft 98): a handshake this machine began with its previous static key is
        // complete, and the RESP's payload showed the peer at or above the entry's
        // epoch: the peer has the entry.
        let renew = self.rotation.previous.is_some()
            && self.peers.get(peer).is_some_and(|state| {
                state
                    .metas
                    .get(&session)
                    .is_some_and(|meta| meta.old_key && meta.role == Role::Initiator)
                    && state
                        .last_roster
                        .is_some_and(|(epoch, _)| epoch >= self.rotation.entry_epoch)
            });
        self.session_established(p, peer, session, now_ms, entropy, out);
        if normal {
            self.erase_overtaken(peer);
        }
        // §2 (draft 101): this handshake's CONF was out when the peer's static keys
        // changed here. Its session is one made with a previous key; if it is restricted
        // and no better session counts, the handshake of the rule starts now.
        let hub = self.me.hub;
        let stalled = self.peers.get_mut(peer).is_some_and(|state| {
            let this = state.apply_at_established == Some(session);
            if this {
                state.apply_at_established = None;
            }
            this && !hub && state.first_contact_stalled(now_ms)
        });
        if stalled && !renew {
            if let Some(state) = self.peers.get_mut(peer) {
                state.initiator.start_is_owed();
            }
            hook!(why("apply"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
        if renew {
            // A new handshake at once, with the current key (the choice of the key gives
            // it: the peer is not behind). The session just made runs no exchange (§8.4),
            // and a first contact's is restricted: the pair would wait on it for
            // `RESTRICTED_AFTER`. Once for a peer: every handshake after this one is
            // made with the current key. It is not held by the back-off a restricted
            // completion left (§9.1), as §8.5's handshake after a commit is not.
            if let Some(state) = self.peers.get_mut(peer) {
                state.initiator.start_is_owed();
            }
            hook!(why("newkey"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
    }

    /// A session became Established: tell the pair-key machine, and erase the restricted
    /// sessions a normal one replaces, both of them (§8.5).
    fn session_established<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        session: u32,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let Some(meta) = state.metas.get_mut(&session) else {
            return;
        };
        meta.established = true;
        meta.established_ms = now_ms;
        let (info, named, kind, door, lanes) =
            (meta.info, meta.named, meta.kind, meta.door, meta.lanes);
        let old_key = meta.old_key;
        let resp_from = meta.resp_from;
        let alive_beside = Slot::ALL.iter().any(|slot| {
            state.sessions.get(*slot).is_some_and(|s| {
                s.local_index() != session
                    && s.kind() == Kind::Normal
                    && state
                        .metas
                        .get(&s.local_index())
                        .is_some_and(|m| m.established)
                    && !s.is_over(now_ms)
                    && !s.looks_dead(now_ms)
            })
        });
        out.events.push(Event::Established {
            peer: *peer,
            session,
            kind,
            lanes,
            roster: state.last_roster.unwrap_or((0, [0; 8])),
            after_gap: !alive_beside,
            resp_from,
        });
        if kind != Kind::Restricted {
            // A normal or control-only session, whoever initiated it: the peer is there,
            // and the back-off starts from nothing (§9.1).
            state.dead_attempts = false;
            state.initiator.peer_is_there();
        }
        if kind == Kind::Normal
            && Slot::RESTRICTED
                .iter()
                .any(|slot| state.sessions.get(*slot).is_some())
        {
            state.sessions.erase_restricted();
            self.sync(peer, out);
        }
        // §8.5 (draft 50): the one packet on the current session.
        if kind == Kind::Restricted && !door {
            self.ping_the_current_session(p, peer, now_ms, out);
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let best = state.best(now_ms);
        state.had_better = state.better_counts(now_ms);
        state.current_counted = state.current_counts(now_ms);
        state.note_alone(now_ms);
        // §8.4 (draft 42): a restricted session made with a previous static key begins
        // no exchange (that trigger is this event), at R or at O.
        if door || (old_key && kind == Kind::Restricted) {
            return;
        }
        let x = match &mut state.machine {
            Machine::R(r) => r.on_established(
                p,
                &info,
                named.as_ref(),
                best.as_ref(),
                || entropy.exchange(),
                now_ms,
            ),
            Machine::O(o) => o.on_established(&info, named.as_ref(), now_ms),
            Machine::None => return,
        };
        self.apply(p, peer, x, now_ms, entropy, out);
    }

    /// §9.1 (draft 91): a normal session with the peer has become Established here. A
    /// handshake of this machine's own that still waits for its RESP is erased if its
    /// INIT names no pair key, or a key other than the one this machine would name now
    /// (§8.4, "A handshake names its key"), whichever `peer_id` is the greater. Its
    /// resend could only be answered restricted, or with a key the pair has left
    /// behind. It is no give-up: no back-off starts and nothing is counted. A handshake
    /// that has sent its CONF is finished as before, and a join handshake is not one of
    /// these.
    fn erase_overtaken(&mut self, peer: &[u8; 16]) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let Some(attempt) = state.attempt.as_ref() else {
            return;
        };
        if attempt.join {
            return;
        }
        let names = attempt.psk.as_ref().map(|(id, _)| *id);
        let would_name = state.machine.key_to_name().map(|k| k.id);
        if names.is_some() && names == would_name {
            return;
        }
        if !state.initiator.overtaken() {
            return;
        }
        if let Some(attempt) = state.attempt.take() {
            hook!(hs_end(attempt.index, "overtaken"));
            self.by_index.remove(&attempt.index);
        }
    }

    /// §8.5 (drafts 50 and 51): a restricted session with the peer has become
    /// Established. If the current session with it counts (§8.4) and no non-empty packet
    /// this machine sent on it is unanswered, one `PK_PING` goes on it, so that
    /// `DEAD_AFTER`'s 15 s run: a peer that is there answers within `KEEPALIVE_AFTER`,
    /// and one that restarted without its keys cannot. Either machine does this, R or O.
    fn ping_the_current_session<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        out: &mut Output,
    ) {
        let Some(state) = self.peers.get(peer) else {
            return;
        };
        let Some(current) = state.sessions.get(Slot::Current) else {
            return;
        };
        let index = current.local_index();
        let counts = state.current_counts(now_ms);
        // `dead_at` is given while a non-empty packet sent since a packet last
        // authenticated is unanswered: the 15 s are then already running.
        if !counts || current.dead_at().is_some() {
            return;
        }
        let ping = Frame::PkPing;
        if self.send_message(p, peer, index, ping.ctype(), &ping.body(), now_ms, out) {
            self.counters.pair_key_pings += 1;
        }
    }

    /// Does what a pair-key machine asked.
    fn apply<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        x: exchange::Out,
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        if x.ignored {
            self.counters.pair_key_ignored += 1;
        }
        for (session, frame) in &x.send {
            self.send_message(p, peer, *session, frame.ctype(), &frame.body(), now_ms, out);
        }
        if let Some(wrong) = x.wrong_tag {
            out.events.push(Event::Alarm {
                peer: *peer,
                address: wrong.address,
                muted_until_ms: wrong.muted_until_ms,
            });
        }
        if x.stored_changed {
            out.events.push(Event::KeysChanged { peer: *peer });
        }
        if let Some(state) = self.peers.get_mut(peer) {
            for session in &x.erase_sessions {
                if let Some(slot) = state.sessions.slot_of(*session) {
                    hook!(erasing(
                        *session,
                        if x.alarm { "wrong-tag" } else { "exchange" }
                    ));
                    state.sessions.erase(slot);
                }
            }
        }
        self.sync(peer, out);
        // §8.5: when the exchange commits on a restricted session, the session's
        // initiator starts a new handshake at once, naming the new key.
        let starts = x.committed_on.is_some_and(|session| {
            self.peers
                .get(peer)
                .and_then(|state| state.metas.get(&session))
                .is_some_and(|meta| meta.kind == Kind::Restricted && meta.role == Role::Initiator)
        });
        if starts {
            // This handshake is not held by the back-off a restricted completion left
            // (§9.1, draft 36).
            if let Some(state) = self.peers.get_mut(peer) {
                state.initiator.start_is_owed();
            }
            hook!(why("commit"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
    }

    /// Drops what the endpoint keeps beside sessions that no longer exist.
    fn sync(&mut self, peer: &[u8; 16], out: &mut Output) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // A session may just have been erased: whether a normal or control-only one
        // still counts, as of the latest instant this machine has seen (§8.5).
        state.note_alone(self.clock_ms);
        let gone: Vec<u32> = state
            .metas
            .keys()
            .copied()
            .filter(|index| {
                state.sessions.slot_of(*index).is_none()
                    && state
                        .awaiting
                        .as_ref()
                        .is_none_or(|s| s.local_index() != *index)
            })
            .collect();
        for index in gone {
            if let Some(meta) = state.metas.remove(&index)
                && let Some(biscuit_no) = meta.biscuit_no
            {
                self.responder.session_ended(peer, biscuit_no);
            }
            self.by_index.remove(&index);
            state.machine.on_session_erased(index);
            out.events.push(Event::Erased {
                peer: *peer,
                session: index,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Time
    // -----------------------------------------------------------------------

    /// When [`Endpoint::tick`] next has something to do, if the caller wants to sleep.
    ///
    /// Only timers (§10): the peers', the rotations', the previous static keys'. The
    /// receive tables (§4.8's fragment tables, §4.6's buckets and filter) name no
    /// deadline: what arrives would otherwise set when the caller wakes. `tick` lets go
    /// of what is due in them whenever it runs, and a timer always exists (the rotation
    /// of `bk` and `rk`, every 120 s), so a flood's entries go within two minutes of
    /// their time.
    pub fn next_deadline(&self) -> Option<u64> {
        self.timer_deadlines()
            // The next rotation of `bk` and `rk` (§4.4, §4.6): a timer, since it erases
            // a key (§10, draft 70).
            .chain(Some(self.responder.next_rotation_ms()))
            // The end of a previous static key's 24 hours, this machine's and each
            // peer's (§2; §10, draft 70).
            .chain(self.rotation.previous_until)
            .chain(
                self.peers
                    .values()
                    .filter_map(|state| state.previous_static.map(|(_, until)| until)),
            )
            .min()
    }

    /// Test hook: the earliest of the peers' timers alone (§10's: the handshakes', the
    /// sessions', the exchanges'), without the times at which tables are forgotten.
    #[cfg(feature = "test-hooks")]
    pub fn timers_deadline(&self) -> Option<u64> {
        self.timer_deadlines().min()
    }

    /// Each peer's timers.
    fn timer_deadlines(&self) -> impl Iterator<Item = u64> + '_ {
        self.peers
            .values()
            .flat_map(|state| {
                // A dead-looking current session causes another attempt once the
                // back-off allows, for as long as the session exists (§9.1).
                let idle = state.initiator.state() == InitiatorState::Idle;
                // (A joiner's newest join session too, §4.9; and never after a `J_DONE`
                // was delivered to it: it starts no join handshake then, so nothing is
                // due.)
                let retry = (idle && !state.join_over)
                    .then(|| {
                        state
                            .sessions
                            .watched()
                            .and_then(Session::owes_handshake_at)
                    })
                    .flatten()
                    .map(|dead| dead.max(state.initiator.not_before()));
                // The door's end at this member (§2, draft 69): a handshake at once.
                let owed = state.handshake_owed;
                // §2, §9.1 (draft 101): a handshake owed at an apply, at once.
                let apply_owed = state.apply_owed;
                // A standing want with no session: the next attempt when the wait a
                // give-up left is over (§9.1, draft 41).
                let wanted = (idle
                    && state.wants
                    && state.sessions.is_empty()
                    && state.initiator.not_before() > 0)
                    .then(|| state.initiator.not_before());
                // A session with a hub is renewed by its initiator as soon as REKEY_AFTER
                // has passed. A joiner's join session is one (from the join line on,
                // which names the hub); it sits in the restricted slot this
                // machine initiated. Nothing is due where no handshake can start: after
                // a `J_DONE` (§4.9), or with no suite in common (§4.1).
                let may_start = !state.join_over && suite_for(self.suites, state).is_some();
                let hub_renewal = (idle && may_start && (state.member.hub || self.me.hub))
                    .then(|| {
                        [Slot::Current, Slot::ControlOnly, Slot::RestrictedMine]
                            .into_iter()
                            .filter(|slot| {
                                state
                                    .sessions
                                    .get(*slot)
                                    .is_some_and(|s| s.role() == Role::Initiator)
                            })
                            .filter_map(|slot| state.sessions.rekey_at(slot))
                            .min()
                    })
                    .flatten()
                    .map(|at| at.max(state.initiator.not_before()));
                // The moment the current session stops counting for the pair-key tests
                // is R's trigger when a restricted session is Established (§8.4).
                let stops_counting = state
                    .current_counted
                    .then(|| state.sessions.get(Slot::Current).and_then(Session::dead_at))
                    .flatten();
                // RESTRICTED_AFTER (§8.5, draft 56): each restricted session's own 45 s;
                // and, while a session counts, the later instant at which `DEAD_AFTER`
                // judges the current one dead: the last to stop counting starts the 45 s,
                // and R's trigger is that moment (§8.4).
                let restricted_after = Slot::RESTRICTED
                    .into_iter()
                    .filter_map(|slot| state.restricted_after(slot))
                    .min();
                // `DEAD_AFTER` on a restricted only-session (§8.5, draft 103): it erases.
                let restricted_dead = Slot::RESTRICTED
                    .into_iter()
                    .filter_map(|slot| state.restricted_dead(slot))
                    .min();
                // (Only the current session's: a previous one stops counting by its
                // `KEEP_PREVIOUS`, never by its own silence.)
                let alone_from = state
                    .alone_since
                    .is_none()
                    .then(|| state.sessions.get(Slot::Current).and_then(Session::dead_at))
                    .flatten()
                    .filter(|at| *at > state.timers_ms);
                [
                    state.initiator.next_deadline(),
                    state.machine.next_deadline(),
                    state.sessions.next_deadline(),
                    retry,
                    owed,
                    apply_owed,
                    wanted,
                    hub_renewal,
                    stops_counting,
                    restricted_after,
                    restricted_dead,
                    alone_from,
                ]
            })
            .flatten()
    }

    /// Hands over the events of calls that had no output.
    fn hand_over(&mut self, out: &mut Output) {
        out.events.append(&mut self.owed);
    }

    /// Every rotation of `bk` and `rk` that is due at `now_ms`, in order, a `bk` and then
    /// an `rk` drawn for each (§4.4, §4.6, draft 70). Run before anything else this
    /// machine does at an instant: a machine that was given no turn at one or more of
    /// the schedule's instants makes them all here, so that no key outlives its 240
    /// seconds and the keys it holds are the ones of the last two instants.
    fn rotations(&mut self, now_ms: u64, entropy: &mut dyn Entropy) {
        while self.responder.rotation_due(now_ms) {
            let (bk, rk) = entropy.rotation();
            self.responder.rotate(bk, rk);
        }
    }

    /// The timers of §5 for one peer, in the order §10 fixes for vectors: a dead-peer
    /// attempt that a back-off was holding; then the sessions in ascending order of
    /// index, each sending an empty packet if it owes one; then a first dead-peer
    /// handshake; then the renewal of a session with a hub.
    fn session_timers<P: Provider>(
        &mut self,
        p: &P,
        peer: &[u8; 16],
        now_ms: u64,
        entropy: &mut dyn Entropy,
        out: &mut Output,
    ) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // The session that looked dead no longer does: something authenticated on it,
        // through the endpoint or through a lane's handle, and the back-off its attempts
        // built up starts from nothing (§9.1, draft 36). A session that is GONE (erased
        // for age) shows nothing of the kind: the count of give-ups is kept, and with no
        // session left the waits are capped instead (§9.1, draft 39).
        if state.dead_attempts && !state.sessions.current_looks_dead(now_ms) {
            state.dead_attempts = false;
            if state.sessions.watched().is_some() {
                state.initiator.peer_is_there();
            }
        }
        // §2 (draft 69): this member's end of the door was erased when its suspension
        // ended here, and it starts a handshake with that hub at once. One that is
        // under way already is that handshake.
        if state.handshake_owed.is_some_and(|at| now_ms >= at) {
            state.handshake_owed = None;
            if state.initiator.state() == InitiatorState::Idle {
                hook!(why("door"));
                let _ = self.start_attempt(p, peer, now_ms, entropy, out);
            }
        }
        // §2, §9.1 (draft 101): the handshake an apply owes. Not held by the back-off.
        // One that is under way already is that handshake.
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        if state.apply_owed.is_some_and(|at| now_ms >= at) {
            state.apply_owed = None;
            if state.initiator.state() == InitiatorState::Idle {
                state.initiator.start_is_owed();
                hook!(why("apply"));
                let _ = self.start_attempt(p, peer, now_ms, entropy, out);
            }
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // A standing want (§9.1, draft 41): it ends when a session exists; while it
        // stands and none does, the next attempt starts when the wait is over, with
        // nobody asking again. An attempt that cannot start for another reason than a
        // handshake under way ends the want: the caller is told the same when it asks.
        if !state.sessions.is_empty() {
            state.wants = false;
        } else if state.wants
            && state.initiator.state() == InitiatorState::Idle
            && state.initiator.not_before() > 0
            && now_ms >= state.initiator.not_before()
        {
            hook!(why("want"));
            match self.start_attempt(p, peer, now_ms, entropy, out) {
                Ok(()) | Err(Refused::Busy) => {}
                Err(_) => {
                    if let Some(state) = self.peers.get_mut(peer) {
                        state.wants = false;
                    }
                }
            }
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // DEAD_AFTER, another attempt after a give-up or a restricted completion (§9.1):
        // `not_before` is set by either and cleared by a handshake that gives a normal
        // or control-only session.
        // §5 (draft 94): at a hub `DEAD_AFTER` starts no handshake toward a machine that
        // is not a hub; the session is dead all the same (§8.4).
        let hub_to_member = self.me.hub && !state.member.hub;
        if hub_to_member && state.sessions.dead_starts_nothing(now_ms) {
            // Nothing is started, and nothing stays due for it. The timer fired all the
            // same: the cookies held for the peer addresses go (§4.6, §9.1 draft 97).
            state.initiator.forget_cookies();
        }
        if state.sessions.current_owes_handshake(now_ms)
            && state.initiator.not_before() > 0
            && !state.join_over
            && !hub_to_member
        {
            if !state.dead_attempts {
                state.initiator.forget_cookies();
            }
            state.dead_attempts = true;
            hook!(why("dead"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let mut sent_on = SlotList::default();
        for slot in state.sessions.owing_keepalive(now_ms).iter() {
            if let Some(session) = state.sessions.get_mut(slot)
                && let Ok(bytes) = session.seal(p, Class::Ip, false, 0, &[], now_ms)
            {
                out.send.push(Datagram {
                    to: To::Peer(*peer),
                    session: Some(session.local_index()),
                    bytes,
                    resend: false,
                });
                sent_on.push(slot);
            }
        }
        if state.sessions.current_owes_handshake(now_ms) && !state.join_over && !hub_to_member {
            // §4.6 (draft 48): when `DEAD_AFTER` fires, every cookie held for the peer's
            // addresses is forgotten, on a path marked small or not. Once: the attempts it owes
            // after that keep the cookie they learn.
            if !state.dead_attempts {
                state.initiator.forget_cookies();
            }
            state.dead_attempts = true;
            // DEAD_AFTER: a new handshake at once; the session stays.
            hook!(why("dead"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
        // A keepalive counts as something to send (REKEY_AFTER).
        for slot in sent_on.iter() {
            self.rekey_if_due(p, peer, slot, now_ms, entropy, out);
        }
        // A session with a hub doesn't wait for something to send: its initiator renews
        // it as soon as REKEY_AFTER has passed (§5).
        let i_am_hub = self.me.hub;
        // (Which of the two slots are this side's is read before either is renewed, and
        // nothing is allocated for it: this runs at every tick.)
        // A joiner's join session is a session with a hub (§5); the restricted
        // slot holds nothing else that `REKEY_AFTER` renews.
        let renewed = [Slot::Current, Slot::ControlOnly, Slot::RestrictedMine];
        let mine = renewed.map(|slot| {
            self.peers.get(peer).is_some_and(|state| {
                (state.member.hub || i_am_hub)
                    && !state.join_over
                    && state
                        .sessions
                        .get(slot)
                        .is_some_and(|s| s.role() == Role::Initiator)
            })
        });
        for (slot, mine) in renewed.into_iter().zip(mine) {
            if mine {
                self.rekey_if_due(p, peer, slot, now_ms, entropy, out);
            }
        }
        // Handle contract 1: a packet sealed through a lane handle, or counters reserved
        // in a block, at or after REKEY_AFTER is something sent; the handshake
        // `seal_ip_in_place` would have started then starts now.
        let sent_late = self.peers.get(peer).is_some_and(|state| {
            state
                .sessions
                .get(Slot::Current)
                .is_some_and(|s| s.handle_sent_ms().is_some_and(|t| t >= s.rekey_at()))
        });
        if sent_late {
            self.rekey_if_due(p, peer, Slot::Current, now_ms, entropy, out);
        }
        // §7: a lane at its last phase seals nothing more, and the sender starts a new
        // handshake instead, whatever the session's age (handle contract 8).
        let last_phase = self.peers.get(peer).is_some_and(|state| {
            state
                .sessions
                .get(Slot::Current)
                .is_some_and(Session::take_needs_handshake)
        });
        if last_phase {
            hook!(why("phase250"));
            let _ = self.start_attempt(p, peer, now_ms, entropy, out);
        }
    }

    /// Runs whatever is due at `now_ms`.
    pub fn tick<P: Provider>(&mut self, p: &P, now_ms: u64, entropy: &mut dyn Entropy) -> Output {
        let mut out = Output::default();
        self.clock_ms = self.clock_ms.max(now_ms);
        self.expire_own_previous(now_ms);
        // A previous static key whose 24 hours are over is forgotten (§2).
        let by_previous = &mut self.by_previous;
        for state in self.peers.values_mut() {
            if let Some((key, until)) = state.previous_static
                && now_ms >= until
            {
                by_previous.remove(&key);
                state.previous_static = None;
            }
        }
        self.rotations(now_ms, entropy);
        self.hand_over(&mut out);
        // What the receive path's tables hold past its time goes now, not when the
        // next datagram of its kind arrives (§4.6, §4.8).
        self.responder.expire_tables(now_ms);
        self.gate.expire(now_ms);
        // The peers' ids, in a list that is kept between ticks: nothing is allocated
        // once it has grown to the number of peers.
        let mut peers = std::mem::take(&mut self.tick_peers);
        peers.clear();
        peers.extend(self.peers.keys().copied());
        // §10: a machine with several peers takes them in ascending order of `peer_id`.
        peers.sort_unstable();
        for &peer in &peers {
            let Some(state) = self.peers.get_mut(&peer) else {
                continue;
            };
            // §9.1 (draft 39): with no session at all the back-off is capped at 8 s.
            state
                .initiator
                .set_no_session(state.sessions.is_empty(), now_ms);
            if state
                .initiator
                .next_deadline()
                .is_some_and(|at| at <= now_ms)
                && let Ok(step) = state
                    .initiator
                    .on_timer_with(p, now_ms, || entropy.jitter())
            {
                hook!(timer_step(state.attempt.as_ref().map(|a| a.index), &step));
                self.on_step(p, &peer, step, None, now_ms, &mut out);
            }
            let Some(state) = self.peers.get_mut(&peer) else {
                continue;
            };
            state.sessions.tick(now_ms);
            // §8.5 (draft 56): RESTRICTED_AFTER, right after REJECT_AFTER (§10's order).
            // It erases and does nothing else: it starts no handshake.
            state.timers_ms = now_ms;
            state.note_alone(now_ms);
            for slot in Slot::RESTRICTED {
                if state.restricted_after(slot).is_some_and(|at| at <= now_ms) {
                    hook!(erasing_session(
                        state.sessions.get(slot),
                        Some("restricted-after"),
                        now_ms
                    ));
                    state.sessions.erase(slot);
                }
            }
            // §8.5 (draft 103): `DEAD_AFTER` on a restricted session that is the only
            // session with the peer: 15 s after a non-empty packet sent on it that
            // nothing answered, it is erased. Nothing else: no handshake starts here.
            for slot in Slot::RESTRICTED {
                if state.restricted_dead(slot).is_some_and(|at| at <= now_ms) {
                    hook!(erasing_session(
                        state.sessions.get(slot),
                        Some("dead-after"),
                        now_ms
                    ));
                    state.sessions.erase(slot);
                }
            }
            // The last session may just have been erased for age: a wait set a moment
            // ago under the longer cap is cut.
            state
                .initiator
                .set_no_session(state.sessions.is_empty(), now_ms);
            self.sync(&peer, &mut out);
            self.session_timers(p, &peer, now_ms, entropy, &mut out);
            let Some(state) = self.peers.get_mut(&peer) else {
                continue;
            };
            // §8.4 (draft 50): the last normal or control-only session that counted has
            // stopped counting (erased, or judged dead) while a restricted session is
            // Established: R's trigger, at that moment.
            let best = state.best(now_ms);
            let better = state.better_counts(now_ms);
            let gone = state.had_better && !better;
            state.had_better = better;
            state.current_counted = state.current_counts(now_ms);
            if gone && let Machine::R(r) = &mut state.machine {
                let x = r.on_better_gone(p, best.as_ref(), || entropy.exchange(), now_ms);
                self.apply(p, &peer, x, now_ms, entropy, &mut out);
            }
            let Some(state) = self.peers.get_mut(&peer) else {
                continue;
            };
            if state.machine.next_deadline().is_some_and(|at| at <= now_ms) {
                let best = state.best(now_ms);
                let x = match &mut state.machine {
                    Machine::R(r) => r.on_timer(p, best.as_ref(), || entropy.exchange(), now_ms),
                    Machine::O(o) => o.on_timer(best.as_ref(), now_ms),
                    Machine::None => exchange::Out::default(),
                };
                self.apply(p, &peer, x, now_ms, entropy, &mut out);
            }
        }
        self.tick_peers = peers;
        out
    }
}

#[cfg(feature = "test-hooks")]
impl<G: Gate> Endpoint<G> {
    /// Test hook: the housekeeping whose time has come, alone, without the timers: a new
    /// `bk` and `rk` once 120 s have passed (§4.4, §4.6). INTEROP.md §5 does it at the
    /// start of a turn, before its datagrams; [`tick`](Self::tick) does it too.
    pub fn housekeeping(&mut self, now_ms: u64, entropy: &mut dyn Entropy) {
        self.rotations(now_ms, entropy);
    }

    /// Test hook: what the interop peer reads of one peer's state.
    pub fn peer_view(
        &self,
        peer: &[u8; 16],
        now_ms: u64,
    ) -> Option<crate::test_hooks::PeerView<'_>> {
        use crate::exchange::{OtherState, RefresherState};
        let state = self.peers.get(peer)?;
        let (pair_state, pair_words) = match &state.machine {
            Machine::R(r) => (
                Some(match r.state() {
                    RefresherState::Idle => "Idle",
                    RefresherState::AwaitPk2 => "AwaitPK2",
                    RefresherState::Done => "Done",
                }),
                r.held_words(),
            ),
            Machine::O(o) => (
                Some(match o.state() {
                    OtherState::Idle => "Idle",
                    OtherState::AwaitPk3 => "AwaitPK3",
                }),
                o.held_words(),
            ),
            Machine::None => (None, Vec::new()),
        };
        Some(crate::test_hooks::PeerView {
            sessions: &state.sessions,
            awaiting: state.awaiting.as_ref(),
            attempt: state.attempt.as_ref().map(|a| a.index),
            handshake_words: state.initiator.held_words(),
            small_path: state.initiator.small_path(now_ms),
            pair_state,
            pair_words,
        })
    }
}

/// The pair keys stored for one peer, as [`Endpoint::stored_keys`] copies them out.
pub struct StoredKeys {
    /// The current key.
    pub current: Option<Secret>,
    /// The previous key.
    pub previous: Option<Secret>,
}

/// The pair keys and pair-key state of one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairKeyStatus {
    /// Whether this machine is the pair's refresher.
    pub refresher: bool,
    /// The current key's id.
    pub current: Option<[u8; 8]>,
    /// The previous key's id.
    pub previous: Option<[u8; 8]>,
    /// The pending key's id (the other side only).
    pub pending: Option<[u8; 8]>,
    /// Whether the refresher is in Done, still keeping `PK3`.
    pub done: bool,
}

/// `first` if no session and no handshake of this machine's has that index, else the
/// first later draw that is unused (K5P §4, draft 65). `None` after [`INDEX_DRAWS`]
/// draws that were all in use.
fn unused_index(
    by_index: &HashMap<u32, [u8; 16]>,
    first: u32,
    entropy: &mut dyn Entropy,
) -> Option<u32> {
    let mut index = first;
    for _ in 0..INDEX_DRAWS {
        if !by_index.contains_key(&index) {
            return Some(index);
        }
        index = entropy.index();
    }
    (!by_index.contains_key(&index)).then_some(index)
}

fn exchange_kind(kind: Kind) -> SessionKind {
    match kind {
        Kind::Normal => SessionKind::Normal,
        Kind::ControlOnly => SessionKind::ControlOnly,
        Kind::Restricted | Kind::Join => SessionKind::Restricted,
    }
}
