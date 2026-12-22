//! The fragment table (§4.3). Nothing is reassembled.
//!
//! A first fragment that passed §3.2 makes an entry, keyed by (peer, source, destination,
//! identification, and IPv4's protocol field), that remembers its flow's key and
//! `hdr_end`. It lives 10 seconds; a peer holds at most 256, and when they are full its
//! oldest goes. A later fragment passes only if its key is there, its offset is at or
//! beyond `hdr_end`, and the flow's entry still exists (the caller checks that last).

use std::collections::{HashMap, VecDeque};

use super::PeerId;
use super::flow::FlowKey;
use super::form::Ip;

/// How long an entry lives, in milliseconds.
pub const LIFE_MS: u64 = 10_000;
/// Entries per peer.
pub const PER_PEER: usize = 256;

/// An entry's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragKey {
    /// The session's peer.
    pub peer: PeerId,
    /// The packet's source.
    pub src: Ip,
    /// Its destination.
    pub dst: Ip,
    /// Its identification.
    pub id: u32,
    /// IPv4's protocol field; 0 on IPv6.
    pub v4_proto: u8,
}

#[derive(Clone, Copy, Debug)]
struct FragEntry {
    flow: FlowKey,
    hdr_end: usize,
    made: u64,
}

/// Why a later fragment was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragRefused {
    /// No entry (none made, or it is 10 seconds old).
    NoEntry,
    /// Its offset is below the entry's `hdr_end`.
    Overlap,
    /// Its entry is there, but the entry of the flow it belongs to is gone (the engine's
    /// check: [`FragTable::later`] never says it).
    FlowGone,
}

/// The fragment table.
#[derive(Clone, Debug, Default)]
pub struct FragTable {
    entries: HashMap<FragKey, FragEntry>,
    order: HashMap<PeerId, VecDeque<(FragKey, u64)>>,
    /// Entries pushed out because their peer held 256.
    pub pushed_out: u64,
}

impl FragTable {
    /// A first fragment of `flow` passed at `now`.
    pub fn insert(&mut self, key: FragKey, flow: FlowKey, hdr_end: usize, now: u64) {
        let q = self.order.entry(key.peer).or_default();
        // The peer's live entries, oldest first; the queue may hold stale names.
        let live = |q: &VecDeque<(FragKey, u64)>, entries: &HashMap<FragKey, FragEntry>| {
            q.iter()
                .filter(|(k, at)| entries.get(k).is_some_and(|e| e.made == *at))
                .count()
        };
        if !self.entries.contains_key(&key) {
            while live(q, &self.entries) >= PER_PEER {
                let Some((k, at)) = q.pop_front() else { break };
                if self.entries.get(&k).is_some_and(|e| e.made == at) {
                    self.entries.remove(&k);
                    self.pushed_out += 1;
                }
            }
        }
        q.retain(|(k, _)| k != &key);
        q.push_back((key, now));
        self.entries.insert(
            key,
            FragEntry {
                flow,
                hdr_end,
                made: now,
            },
        );
    }

    /// A later fragment of `key` at `offset`, at `now`: the flow it belongs to, which the
    /// caller must find alive in the flow table.
    pub fn later(&self, key: &FragKey, offset: usize, now: u64) -> Result<FlowKey, FragRefused> {
        let e = self
            .entries
            .get(key)
            .filter(|e| now < e.made.saturating_add(LIFE_MS))
            .ok_or(FragRefused::NoEntry)?;
        if offset < e.hdr_end {
            return Err(FragRefused::Overlap);
        }
        Ok(e.flow)
    }

    /// Removes the entries 10 seconds old, and those whose flow `keep` says is gone.
    pub fn retain(&mut self, now: u64, keep: &dyn Fn(&FlowKey) -> bool) {
        self.entries
            .retain(|_, e| now < e.made.saturating_add(LIFE_MS) && keep(&e.flow));
        let entries = &self.entries;
        self.order.retain(|_, q| {
            q.retain(|(k, at)| entries.get(k).is_some_and(|e| e.made == *at));
            !q.is_empty()
        });
    }

    /// How many entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::flow::FlowProto;
    use super::*;

    const A: PeerId = [0xA0; 16];

    fn fk(port: u16) -> FlowKey {
        FlowKey {
            peer: A,
            proto: FlowProto::Udp,
            peer_addr: Ip::V4([198, 18, 0, 90]),
            peer_port: port,
            my_addr: Ip::V4([198, 18, 0, 10]),
            my_port: 5005,
        }
    }

    fn key(id: u32) -> FragKey {
        FragKey {
            peer: A,
            src: Ip::V4([198, 18, 0, 10]),
            dst: Ip::V4([198, 18, 0, 90]),
            id,
            v4_proto: 17,
        }
    }

    /// AN7: no entry; below `hdr_end`; 11 seconds after the first. AV10: in order or not.
    #[test]
    fn an7_av10() {
        let mut t = FragTable::default();
        assert_eq!(t.later(&key(1), 1480, 0), Err(FragRefused::NoEntry));
        t.insert(key(1), fk(40000), 8, 0);
        assert_eq!(t.later(&key(1), 2960, 1), Ok(fk(40000)));
        assert_eq!(t.later(&key(1), 1480, 2), Ok(fk(40000)));
        assert_eq!(t.later(&key(1), 0, 2), Err(FragRefused::Overlap));
        let mut v4p = key(1);
        v4p.v4_proto = 6;
        assert_eq!(
            t.later(&v4p, 1480, 2),
            Err(FragRefused::NoEntry),
            "the protocol is in the key"
        );
        assert_eq!(t.later(&key(1), 1480, 11_000), Err(FragRefused::NoEntry));
        // Deleted with its flow.
        t.retain(0, &|f| f.peer_port != 40000);
        assert!(t.is_empty());
    }

    /// 256 a peer; the oldest goes.
    #[test]
    fn per_peer_limit() {
        let mut t = FragTable::default();
        for id in 0..300u32 {
            t.insert(key(id), fk(1), 8, u64::from(id));
        }
        assert_eq!(t.len(), 256);
        assert_eq!(t.pushed_out, 44);
        assert!(t.later(&key(43), 8, 300).is_err());
        assert!(t.later(&key(44), 8, 300).is_ok());
        // The same key again replaces, and does not push anyone out.
        t.insert(key(299), fk(2), 16, 301);
        assert_eq!((t.len(), t.pushed_out), (256, 44));
        assert_eq!(t.later(&key(299), 8, 302), Err(FragRefused::Overlap));
    }
}
