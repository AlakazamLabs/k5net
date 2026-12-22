//! The flow table (§3.2, §4.1) and its re-check when the rules change (§4.2).
//!
//! An entry is keyed by the peer, the protocol, and the address and port at each end (an
//! echo's identifier stands for both ports). It holds its openers (the ends whose packets
//! a rule allowed), its state, and when its life was last extended. The table decides
//! nothing about rules itself: the caller says, for each end, whether a rule allows that
//! end to open this flow to the other ([`FlowTable::step`]'s `allows`).
//!
//! Lives (§4.1): TCP opening 30 s, unconfirmed 300 s, open 7,440 s, closing 10 s; UDP one
//! direction 30 s, both 180 s; ICMP echo 30 s. What extends: a packet from an opener, and
//! the first packet from the other end (which also changes the state). Packets from the
//! other end alone don't keep an entry alive.
//!
//! **One choice beyond §4.1, stated:** a SYN without ACK from an opener on an entry that is
//! closing starts the entry again as opening (a new connection on the same four ports);
//! otherwise the new connection would live 10 seconds from each of the opener's packets.

use std::collections::HashMap;

use super::PeerId;
use super::form::{Ip, tcp};

/// The protocol of a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowProto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP echo.
    Echo,
}

/// An end of a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum End {
    /// The session's peer.
    Peer,
    /// This machine.
    Me,
}

impl End {
    /// The other end.
    pub fn other(self) -> End {
        match self {
            End::Peer => End::Me,
            End::Me => End::Peer,
        }
    }

    fn i(self) -> usize {
        match self {
            End::Peer => 0,
            End::Me => 1,
        }
    }
}

/// A flow's key (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    /// The session's peer.
    pub peer: PeerId,
    /// The protocol.
    pub proto: FlowProto,
    /// The address at the peer's end.
    pub peer_addr: Ip,
    /// The port at the peer's end (an echo's identifier).
    pub peer_port: u16,
    /// The address at this machine's end.
    pub my_addr: Ip,
    /// The port at this machine's end (an echo's identifier).
    pub my_port: u16,
}

/// The key hashed as one write of its packed bytes: the table is looked up for every
/// packet, and a keyed hasher's cost is mostly per write (a derived `Hash` makes one for
/// each field and each enum's discriminant). Equal keys pack to equal bytes.
impl std::hash::Hash for FlowKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        fn ip(o: &mut [u8], a: Ip) {
            match a {
                Ip::V4(x) => {
                    o[0] = 4;
                    o[1..5].copy_from_slice(&x);
                }
                Ip::V6(x) => {
                    o[0] = 6;
                    o[1..17].copy_from_slice(&x);
                }
            }
        }
        let mut b = [0u8; 16 + 1 + 17 + 2 + 17 + 2];
        b[..16].copy_from_slice(&self.peer);
        b[16] = match self.proto {
            FlowProto::Tcp => 6,
            FlowProto::Udp => 17,
            FlowProto::Echo => 1,
        };
        ip(&mut b[17..34], self.peer_addr);
        b[34..36].copy_from_slice(&self.peer_port.to_be_bytes());
        ip(&mut b[36..53], self.my_addr);
        b[53..55].copy_from_slice(&self.my_port.to_be_bytes());
        state.write(&b);
    }
}

/// What a packet is, as far as the table follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    /// A TCP segment and its flags.
    Tcp(u8),
    /// A UDP packet.
    Udp,
    /// An ICMP echo request.
    EchoRequest,
    /// An ICMP echo reply.
    EchoReply,
}

/// An entry's state (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// TCP, made by a SYN without ACK; no SYN+ACK from the other end yet.
    Opening,
    /// TCP, made by any other segment; no packet from the other end yet.
    Unconfirmed,
    /// TCP, a packet seen from each end.
    Open,
    /// TCP, a FIN from each end, or an RST, seen.
    Closing,
    /// UDP, one direction seen.
    UdpOne,
    /// UDP, both directions seen.
    UdpBoth,
    /// ICMP echo.
    Echo,
}

impl State {
    /// How long it lives, in milliseconds, from its last extension.
    pub fn life_ms(self) -> u64 {
        1000 * match self {
            State::Opening => 30,
            State::Unconfirmed => 300,
            State::Open => 7_440,
            State::Closing => 10,
            State::UdpOne => 30,
            State::UdpBoth => 180,
            State::Echo => 30,
        }
    }
}

/// One entry (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Whether each end (peer, this machine) is an opener.
    pub openers: [bool; 2],
    /// The end whose packet made it.
    pub made_by: End,
    /// Its state.
    pub state: State,
    /// When its life was last extended.
    pub extended: u64,
    /// When any packet was last seen on it (for "idle longest").
    pub last_seen: u64,
    seen: [bool; 2],
    fin: [bool; 2],
}

impl Entry {
    /// Whether `end` is an opener.
    pub fn opener(&self, end: End) -> bool {
        self.openers[end.i()]
    }

    /// Whether it is still alive at `now`.
    pub fn alive(&self, now: u64) -> bool {
        now < self.extended.saturating_add(self.state.life_ms())
    }

    /// Whether `end` may send `seg` on it (§4.1): a TCP SYN without ACK and an echo request
    /// only from an opener; an echo reply only from the other end (from either when both
    /// are openers).
    fn may_send(&self, end: End, seg: Seg) -> bool {
        match seg {
            Seg::Tcp(f) if f & tcp::SYN != 0 && f & tcp::ACK == 0 => self.opener(end),
            Seg::EchoRequest => self.opener(end),
            Seg::EchoReply => !(self.opener(end) && !self.opener(end.other())),
            _ => true,
        }
    }

    /// A packet `seg` from `end` passed: the state, and the life.
    fn update(&mut self, end: End, seg: Seg, now: u64) {
        let first_from_end = !self.seen[end.i()];
        self.seen[end.i()] = true;
        let both = self.seen[0] && self.seen[1];
        match (self.state, seg) {
            (_, Seg::Tcp(f)) => {
                if f & tcp::RST != 0 {
                    self.state = State::Closing;
                } else if self.state == State::Closing
                    && f & tcp::SYN != 0
                    && f & tcp::ACK == 0
                    && self.opener(end)
                {
                    self.state = State::Opening;
                    self.made_by = end;
                    self.seen = [false; 2];
                    self.seen[end.i()] = true;
                    self.fin = [false; 2];
                } else {
                    if f & tcp::FIN != 0 {
                        self.fin[end.i()] = true;
                    }
                    if self.fin[0] && self.fin[1] {
                        self.state = State::Closing;
                    } else {
                        match self.state {
                            State::Opening
                                if end != self.made_by
                                    && f & tcp::SYN != 0
                                    && f & tcp::ACK != 0 =>
                            {
                                self.state = State::Open;
                            }
                            State::Unconfirmed if both => self.state = State::Open,
                            _ => {}
                        }
                    }
                }
            }
            (State::UdpOne, Seg::Udp) if both => self.state = State::UdpBoth,
            _ => {}
        }
        if self.opener(end) || first_from_end {
            self.extended = now;
        }
        self.last_seen = now;
    }
}

/// How the table let a packet through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stepped {
    /// It belongs to an entry, and is one its end may send on it (§3.2 step 2).
    Flow,
    /// A packet its end may not send on the entry (such as a SYN from the other end),
    /// which a rule lets that end open: the end became one of the entry's openers (§3.2
    /// step 3's parenthesis).
    Opener,
    /// No entry: a rule let its end open the flow, and the entry was made (§3.2 step 3).
    Entry,
}

/// Why the table refused a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No entry lets it through and no rule opens it.
    NoRule,
    /// An echo reply that step 2 did not pass (§3.2 step 3, policy draft 6): it belongs to
    /// no flow, or it is sent by the end that opened its flow (§4.1: a reply only from the
    /// other end). A reply can't open a flow, so no rule is asked. Dropped and counted,
    /// with no refusal record and no answer (the authors'
    /// rulings).
    CannotOpen,
    /// The peer's share of the table is full (§4.1).
    TableFull,
}

/// The table's limits (§4.1: 8,192 entries per peer, 65,536 in all).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Entries per peer.
    pub per_peer: usize,
    /// Entries in all.
    pub total: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            per_peer: 8_192,
            total: 65_536,
        }
    }
}

/// The flow table.
#[derive(Clone, Debug, Default)]
pub struct FlowTable {
    entries: HashMap<FlowKey, Entry>,
    per_peer: HashMap<PeerId, usize>,
    limits: Limits,
    /// Entries evicted because the whole table was full.
    pub evicted: u64,
}

impl FlowTable {
    /// An empty table with these limits.
    pub fn new(limits: Limits) -> FlowTable {
        FlowTable {
            limits,
            ..FlowTable::default()
        }
    }

    /// The entry of `key`, if it is alive at `now`.
    pub fn get(&self, key: &FlowKey, now: u64) -> Option<&Entry> {
        self.entries.get(key).filter(|e| e.alive(now))
    }

    /// The entries alive at `now`, in no order (for the status and the tests).
    pub fn alive(&self, now: u64) -> impl Iterator<Item = (&FlowKey, &Entry)> {
        self.entries.iter().filter(move |(_, e)| e.alive(now))
    }

    /// How many entries (dead ones not yet swept included).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn remove(&mut self, key: &FlowKey) {
        if self.entries.remove(key).is_some()
            && let Some(n) = self.per_peer.get_mut(&key.peer)
        {
            *n -= 1;
            if *n == 0 {
                self.per_peer.remove(&key.peer);
            }
        }
    }

    /// Removes every entry dead at `now`, in place: nothing is allocated.
    pub fn sweep(&mut self, now: u64) {
        let per_peer = &mut self.per_peer;
        self.entries.retain(|k, e| {
            let alive = e.alive(now);
            if !alive && let Some(n) = per_peer.get_mut(&k.peer) {
                *n -= 1;
            }
            alive
        });
        self.per_peer.retain(|_, n| *n > 0);
    }

    /// §3.2 steps 2 and 3 for a packet `seg` of `key` from `end`, at `now`. `allows(e)`:
    /// whether a rule matches the end `e` opening this flow to the other end, in the
    /// working state now.
    pub fn step(
        &mut self,
        key: FlowKey,
        end: End,
        seg: Seg,
        now: u64,
        allows: &dyn Fn(End) -> bool,
    ) -> Result<Stepped, Refused> {
        if let Some(e) = self.entries.get_mut(&key) {
            if e.alive(now) {
                if e.may_send(end, seg) {
                    e.update(end, seg, now);
                    return Ok(Stepped::Flow);
                }
                // An echo reply this end may not send on its flow: it is sent by the end
                // that opened the flow (§4.1: a reply only from the other end), and a
                // reply can open nothing, so no rule is asked (§3.2 step 3, policy
                // draft 6).
                if seg == Seg::EchoReply {
                    return Err(Refused::CannotOpen);
                }
                // A packet this end may not send on the entry, such as a SYN from the
                // other end: if a rule lets this end open the flow, it becomes an opener.
                if allows(end) {
                    e.openers[end.i()] = true;
                    e.update(end, seg, now);
                    return Ok(Stepped::Opener);
                }
                return Err(Refused::NoRule);
            }
            self.remove(&key);
        }
        if seg == Seg::EchoReply {
            return Err(Refused::CannotOpen);
        }
        if !allows(end) {
            return Err(Refused::NoRule);
        }
        if self.per_peer.get(&key.peer).copied().unwrap_or(0) >= self.limits.per_peer {
            self.sweep(now);
            if self.per_peer.get(&key.peer).copied().unwrap_or(0) >= self.limits.per_peer {
                return Err(Refused::TableFull);
            }
        }
        if self.entries.len() >= self.limits.total {
            self.sweep(now);
            if self.entries.len() >= self.limits.total {
                self.evict();
            }
        }
        let state = match seg {
            Seg::Tcp(f) if f & tcp::SYN != 0 && f & tcp::ACK == 0 => State::Opening,
            Seg::Tcp(_) => State::Unconfirmed,
            Seg::Udp => State::UdpOne,
            Seg::EchoRequest | Seg::EchoReply => State::Echo,
        };
        let mut openers = [false; 2];
        openers[end.i()] = true;
        // If rules allow both directions when it is made, both ends are openers.
        openers[end.other().i()] = allows(end.other());
        let mut seen = [false; 2];
        seen[end.i()] = true;
        let mut fin = [false; 2];
        let mut state = state;
        if let Seg::Tcp(f) = seg {
            if f & tcp::RST != 0 {
                state = State::Closing;
            } else if f & tcp::FIN != 0 {
                fin[end.i()] = true;
            }
        }
        self.entries.insert(
            key,
            Entry {
                openers,
                made_by: end,
                state,
                extended: now,
                last_seen: now,
                seen,
                fin,
            },
        );
        *self.per_peer.entry(key.peer).or_insert(0) += 1;
        Ok(Stepped::Entry)
    }

    /// The whole table is full: the entry idle longest, of the peer holding the most.
    fn evict(&mut self) {
        let Some((&peer, _)) = self.per_peer.iter().max_by_key(|(p, n)| (**n, **p)) else {
            return;
        };
        let oldest = self
            .entries
            .iter()
            .filter(|(k, _)| k.peer == peer)
            .min_by_key(|(k, e)| (e.last_seen, **k))
            .map(|(k, _)| *k);
        if let Some(k) = oldest {
            self.remove(&k);
            self.evicted += 1;
        }
    }

    /// §4.2, when the working state changes: every entry checked again, opener by opener
    /// (`allows(key, end)`: whether a rule still lets that end open it); an opener no rule
    /// allows stops being one, and the entry stays only if an opener is left. Every entry
    /// of a peer for which `member_ok` is false (no longer a member, or suspended) goes.
    /// Returns the keys deleted, for the fragment table.
    pub fn recheck(
        &mut self,
        allows: &dyn Fn(&FlowKey, End) -> bool,
        member_ok: &dyn Fn(&PeerId) -> bool,
    ) -> Vec<FlowKey> {
        let mut gone = Vec::new();
        for (k, e) in self.entries.iter_mut() {
            if !member_ok(&k.peer) {
                gone.push(*k);
                continue;
            }
            for end in [End::Peer, End::Me] {
                if e.opener(end) && !allows(k, end) {
                    e.openers[end.i()] = false;
                }
            }
            if !e.openers[0] && !e.openers[1] {
                gone.push(*k);
            }
        }
        for k in &gone {
            self.remove(k);
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: PeerId = [0xA0; 16];
    const C: PeerId = [0xC0; 16];

    fn key(peer: PeerId, proto: FlowProto, peer_port: u16, my_port: u16) -> FlowKey {
        FlowKey {
            peer,
            proto,
            peer_addr: Ip::V4([198, 18, 0, 90]),
            peer_port,
            my_addr: Ip::V4([198, 18, 0, 10]),
            my_port,
        }
    }

    const SYN: Seg = Seg::Tcp(tcp::SYN);
    const SYNACK: Seg = Seg::Tcp(tcp::SYN | tcp::ACK);
    const ACK: Seg = Seg::Tcp(tcp::ACK);

    /// At B: only the peer (A) may open, as R1 says.
    fn peer_only(e: End) -> bool {
        e == End::Peer
    }

    fn nobody(_: End) -> bool {
        false
    }

    /// AV1 and AV9: a TCP connection through its states and lives; AN22: a SYN from the
    /// other end.
    #[test]
    fn av1_av9_tcp() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Tcp, 40000, 22);
        assert_eq!(t.step(k, End::Peer, SYN, 0, &peer_only), Ok(Stepped::Entry));
        assert_eq!(t.get(&k, 0).unwrap().state, State::Opening);
        assert!(t.get(&k, 29_999).is_some() && t.get(&k, 30_000).is_none());
        assert_eq!(
            t.step(k, End::Me, SYNACK, 1_000, &peer_only),
            Ok(Stepped::Flow)
        );
        assert_eq!(t.get(&k, 1_000).unwrap().state, State::Open);
        assert!(t.get(&k, 1_000 + 7_439_999).is_some());
        // AN22: a SYN without ACK from B on the same four ports.
        assert_eq!(
            t.step(k, End::Me, SYN, 2_000, &peer_only),
            Err(Refused::NoRule)
        );
        assert_eq!(
            t.step(
                k,
                End::Peer,
                Seg::Tcp(tcp::FIN | tcp::ACK),
                3_000,
                &peer_only
            ),
            Ok(Stepped::Flow)
        );
        assert_eq!(t.get(&k, 3_000).unwrap().state, State::Open);
        assert_eq!(
            t.step(k, End::Me, Seg::Tcp(tcp::FIN | tcp::ACK), 3_100, &peer_only),
            Ok(Stepped::Flow)
        );
        let e = t.get(&k, 3_100).unwrap();
        assert_eq!(e.state, State::Closing);
        // B's packets on a closing entry don't extend it: 10 s from A's last.
        assert!(t.get(&k, 3_000 + 9_999).is_some() && t.get(&k, 13_000).is_none());
        // An RST closes at once.
        let k2 = key(A, FlowProto::Tcp, 40001, 22);
        t.step(k2, End::Peer, SYN, 0, &peer_only).unwrap();
        t.step(k2, End::Me, Seg::Tcp(tcp::RST), 1, &peer_only)
            .unwrap();
        assert_eq!(t.get(&k2, 1).unwrap().state, State::Closing);
    }

    /// AV8: after a restart, A's next segment makes the entry unconfirmed; B's answer
    /// opens it. AN5: an ACK with no entry and no rule.
    #[test]
    fn av8_unconfirmed_and_an5() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Tcp, 40000, 22);
        t.step(k, End::Peer, ACK, 0, &peer_only).unwrap();
        assert_eq!(t.get(&k, 0).unwrap().state, State::Unconfirmed);
        assert!(t.get(&k, 299_999).is_some());
        t.step(k, End::Me, ACK, 10, &peer_only).unwrap();
        assert_eq!(t.get(&k, 10).unwrap().state, State::Open);
        let k443 = key(A, FlowProto::Tcp, 40000, 443);
        assert_eq!(
            t.step(k443, End::Peer, ACK, 0, &nobody),
            Err(Refused::NoRule)
        );
    }

    /// AN23: only the opener keeps a UDP flow alive; AN16: a reply after the entry is gone.
    #[test]
    fn an23_an16_udp() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Udp, 40000, 5005);
        t.step(k, End::Peer, Seg::Udp, 0, &peer_only).unwrap();
        assert_eq!(t.get(&k, 0).unwrap().state, State::UdpOne);
        t.step(k, End::Me, Seg::Udp, 1_000, &peer_only).unwrap();
        assert_eq!(t.get(&k, 1_000).unwrap().state, State::UdpBoth);
        // The first from B extended it; B alone every 60 s does not.
        for s in [61_000u64, 121_000, 180_999] {
            assert_eq!(
                t.step(k, End::Me, Seg::Udp, s, &peer_only),
                Ok(Stepped::Flow),
                "{s}"
            );
        }
        assert_eq!(
            t.step(k, End::Me, Seg::Udp, 181_000, &peer_only),
            Err(Refused::NoRule)
        );
    }

    /// §4.1's two lives not reached by the vectors above: a UDP flow seen one way lives
    /// 30 s from the opener's last packet, and an echo flow 30 s from its request, each
    /// extended by the opener's next.
    #[test]
    fn udp_one_way_and_echo_lives() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Udp, 40000, 5005);
        t.step(k, End::Peer, Seg::Udp, 0, &peer_only).unwrap();
        assert_eq!(t.get(&k, 0).unwrap().state, State::UdpOne);
        assert!(t.get(&k, 29_999).is_some() && t.get(&k, 30_000).is_none());
        t.step(k, End::Peer, Seg::Udp, 20_000, &peer_only).unwrap();
        assert!(t.get(&k, 49_999).is_some() && t.get(&k, 50_000).is_none());
        let e = key(A, FlowProto::Echo, 9, 9);
        t.step(e, End::Peer, Seg::EchoRequest, 0, &peer_only)
            .unwrap();
        assert!(t.get(&e, 29_999).is_some() && t.get(&e, 30_000).is_none());
    }

    /// AV3 and AN21: echo requests only from an opener, replies only from the other end.
    #[test]
    fn av3_an21_echo() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Echo, 7, 7);
        assert_eq!(
            t.step(k, End::Me, Seg::EchoReply, 0, &peer_only),
            Err(Refused::CannotOpen),
            "a reply of no flow can't open one, whatever the rules"
        );
        assert_eq!(
            t.step(k, End::Me, Seg::EchoReply, 0, &|_| true),
            Err(Refused::CannotOpen)
        );
        t.step(k, End::Peer, Seg::EchoRequest, 0, &peer_only)
            .unwrap();
        assert_eq!(
            t.step(k, End::Me, Seg::EchoReply, 1, &peer_only),
            Ok(Stepped::Flow)
        );
        assert_eq!(
            t.step(k, End::Me, Seg::EchoRequest, 2, &peer_only),
            Err(Refused::NoRule)
        );
        // Policy draft 6, §3.2 step 3: a reply from the end that opened the
        // flow belongs to the flow and may not be sent on it; it can open nothing, so it
        // is the reply-of-no-flow's outcome, whatever the rules, never "no rule".
        assert_eq!(
            t.step(k, End::Peer, Seg::EchoReply, 3, &peer_only),
            Err(Refused::CannotOpen)
        );
        assert_eq!(
            t.step(k, End::Peer, Seg::EchoReply, 3, &|_| true),
            Err(Refused::CannotOpen)
        );
        // The reply was the first packet from the other end: it extended the entry.
        assert!(t.get(&k, 30_000).is_some() && t.get(&k, 30_001).is_none());
    }

    /// AN24 and AN27: both ends openers when both are allowed at the start; a rule's removal
    /// takes one opener; the other's direction stays, replies pass, a fresh SYN from the
    /// removed one doesn't.
    #[test]
    fn an24_an27_openers() {
        let mut t = FlowTable::default();
        // At B: A:45000 -> B:22. B speaks first after a restart.
        let k = key(A, FlowProto::Tcp, 45000, 22);
        t.step(k, End::Me, ACK, 0, &|_| true).unwrap();
        let e = t.get(&k, 0).unwrap();
        assert!(e.opener(End::Me) && e.opener(End::Peer));
        // The A -> B rule goes.
        let gone = t.recheck(&|_, end| end == End::Me, &|_| true);
        assert!(gone.is_empty());
        let e = t.get(&k, 0).unwrap();
        assert!(e.opener(End::Me) && !e.opener(End::Peer));
        assert_eq!(
            t.step(k, End::Peer, ACK, 1, &|e| e == End::Me),
            Ok(Stepped::Flow)
        );
        assert_eq!(
            t.step(k, End::Peer, SYN, 2, &|e| e == End::Me),
            Err(Refused::NoRule)
        );
        // A second opener is added by a rule (§3.2 step 3's parenthesis).
        let k2 = key(A, FlowProto::Tcp, 40000, 22);
        t.step(k2, End::Peer, SYN, 0, &peer_only).unwrap();
        assert_eq!(t.step(k2, End::Me, SYN, 1, &|_| true), Ok(Stepped::Opener));
        assert!(t.get(&k2, 1).unwrap().opener(End::Me));
    }

    /// AN10 and AN11: a rule removed, or the peer gone, deletes the entry.
    #[test]
    fn an10_an11_recheck_deletes() {
        let mut t = FlowTable::default();
        let k = key(A, FlowProto::Tcp, 40000, 22);
        t.step(k, End::Peer, SYN, 0, &peer_only).unwrap();
        let kc = key(C, FlowProto::Tcp, 40000, 443);
        t.step(kc, End::Peer, SYN, 0, &peer_only).unwrap();
        assert_eq!(t.recheck(&|k, _| k.peer != A, &|_| true), vec![k]);
        assert!(t.get(&k, 0).is_none() && t.get(&kc, 0).is_some());
        assert_eq!(t.step(k, End::Peer, ACK, 1, &nobody), Err(Refused::NoRule));
        assert_eq!(t.recheck(&|_, _| true, &|p| *p != C), vec![kc]);
        assert!(t.is_empty());
    }

    /// AN12: a peer's share is full; another peer's flows are unaffected; the whole table
    /// full evicts the idle longest of the peer holding the most.
    #[test]
    fn an12_limits() {
        let mut t = FlowTable::default();
        for p in 0..8_192u16 {
            t.step(
                key(A, FlowProto::Udp, p, 5005),
                End::Peer,
                Seg::Udp,
                0,
                &peer_only,
            )
            .unwrap();
        }
        assert_eq!(
            t.step(
                key(A, FlowProto::Udp, 9_000, 5005),
                End::Peer,
                Seg::Udp,
                0,
                &peer_only
            ),
            Err(Refused::TableFull)
        );
        assert_eq!(
            t.step(
                key(C, FlowProto::Udp, 9_000, 5005),
                End::Peer,
                Seg::Udp,
                0,
                &peer_only
            ),
            Ok(Stepped::Entry)
        );
        // Once A's are dead they are swept and A opens again.
        assert_eq!(
            t.step(
                key(A, FlowProto::Udp, 9_000, 5005),
                End::Peer,
                Seg::Udp,
                30_000,
                &peer_only
            ),
            Ok(Stepped::Entry)
        );
        let mut t = FlowTable::new(Limits {
            per_peer: 4,
            total: 6,
        });
        for (i, p) in [A, A, A, C, C, A].iter().enumerate() {
            t.step(
                key(*p, FlowProto::Udp, i as u16, 1),
                End::Peer,
                Seg::Udp,
                i as u64,
                &peer_only,
            )
            .unwrap();
        }
        t.step(
            key(C, FlowProto::Udp, 99, 1),
            End::Peer,
            Seg::Udp,
            10,
            &peer_only,
        )
        .unwrap();
        assert_eq!(t.evicted, 1);
        assert!(
            t.get(&key(A, FlowProto::Udp, 0, 1), 10).is_none(),
            "A's idle longest"
        );
        assert!(t.get(&key(C, FlowProto::Udp, 3, 1), 10).is_some());
    }
}
