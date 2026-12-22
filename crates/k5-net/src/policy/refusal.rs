//! The refusal log (§6): the last 256 refusals, at most 32 of them from any one peer (a
//! peer's oldest goes first), each with the time, peer, protocol, ports, direction and
//! reason. Part of a machine's status, never on the wire.

use std::collections::{HashMap, VecDeque};

use super::PeerId;
use super::form::Dir;

/// The log's length.
pub const LEN: usize = 256;
/// The most records of one peer.
pub const PER_PEER: usize = 32;

/// Why (§6's list).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// No rule allowed the flow, while the two machines may talk (§1's `may_talk`).
    NoRule,
    /// `may_talk` is false for the peer and this machine (§1), whatever the packet (§3.2
    /// step 3, §6, policy draft 7).
    MayNotTalk,
    /// The peer is not a member.
    NotMember,
    /// The source was not the peer's (in) or this machine's (out).
    BadSource,
    /// The destination was not this machine's (in) or the peer's (out).
    BadDestination,
    /// Not TCP, UDP or ICMP.
    NotCarried,
    /// The peer's share of the flow table was full.
    TableFull,
}

impl Reason {
    /// In words, for the status.
    pub fn words(self) -> &'static str {
        match self {
            Reason::NoRule => "no rule",
            Reason::MayNotTalk => "the peer may not talk",
            Reason::NotMember => "not a member",
            Reason::BadSource => "bad source",
            Reason::BadDestination => "bad destination",
            Reason::NotCarried => "not a carried protocol",
            Reason::TableFull => "table full",
        }
    }
}

/// One refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// When, in the daemon's milliseconds.
    pub at_ms: u64,
    /// The session's peer.
    pub peer: PeerId,
    /// The IP protocol number; 0 when the packet did not pass §3.1 (policy draft 9, §6:
    /// a refusal before §3.1 or in it carries no protocol), which no packet that passed
    /// it has.
    pub proto: u8,
    /// The source and destination ports, or an echo's identifier in both; (0, 0) with a
    /// protocol of 0 (none).
    pub ports: (u16, u16),
    /// Which way.
    pub dir: Dir,
    /// Why.
    pub reason: Reason,
}

/// The log.
#[derive(Clone, Debug, Default)]
pub struct RefusalLog {
    log: VecDeque<Refusal>,
    per_peer: HashMap<PeerId, usize>,
    /// Refusals recorded since start, the ones pushed out included.
    pub recorded: u64,
}

impl RefusalLog {
    /// Records one.
    pub fn record(&mut self, r: Refusal) {
        self.recorded += 1;
        if self.per_peer.get(&r.peer).copied().unwrap_or(0) >= PER_PEER
            && let Some(i) = self.log.iter().position(|x| x.peer == r.peer)
        {
            self.log.remove(i);
            self.dec(&r.peer);
        }
        if self.log.len() >= LEN
            && let Some(old) = self.log.pop_front()
        {
            self.dec(&old.peer);
        }
        *self.per_peer.entry(r.peer).or_insert(0) += 1;
        self.log.push_back(r);
    }

    fn dec(&mut self, peer: &PeerId) {
        if let Some(n) = self.per_peer.get_mut(peer) {
            *n -= 1;
            if *n == 0 {
                self.per_peer.remove(peer);
            }
        }
    }

    /// The records, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Refusal> {
        self.log.iter()
    }

    /// How many it holds.
    pub fn len(&self) -> usize {
        self.log.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(peer: u8, port: u16) -> Refusal {
        Refusal {
            at_ms: u64::from(port),
            peer: [peer; 16],
            proto: 6,
            ports: (40000, port),
            dir: Dir::In,
            reason: Reason::NoRule,
        }
    }

    /// AN25: 10,000 refusals from C, then one from A: A's record and C's last 32.
    #[test]
    fn an25_one_peer_cannot_fill_the_log() {
        let mut l = RefusalLog::default();
        for p in 0..10_000u16 {
            l.record(r(0xC0, p));
        }
        l.record(r(0xA0, 22));
        assert_eq!(l.len(), 33);
        assert_eq!(l.iter().filter(|x| x.peer == [0xA0; 16]).count(), 1);
        let cs: Vec<u16> = l
            .iter()
            .filter(|x| x.peer == [0xC0; 16])
            .map(|x| x.ports.1)
            .collect();
        assert_eq!(cs, (9_968..10_000).collect::<Vec<_>>());
        assert_eq!(l.recorded, 10_001);
    }

    /// 256 in all, the oldest first.
    #[test]
    fn the_last_256() {
        let mut l = RefusalLog::default();
        for peer in 0..20u8 {
            for p in 0..20u16 {
                l.record(r(peer, u16::from(peer) * 100 + p));
            }
        }
        assert_eq!(l.len(), LEN);
        assert_eq!(l.iter().next().unwrap().ports.1, 7 * 100 + 4);
        assert_eq!(l.iter().last().unwrap().ports.1, 19 * 100 + 19);
    }
}
