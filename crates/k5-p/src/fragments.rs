//! The responder's two tables for INIT fragments (`spec/k5p-v1.md` §4.8): the seen-set,
//! which makes a replayed fragment worthless, and the reassembly table.
//!
//! Both are bounded, and bounded per source and per prefix, so that one sender can
//! crowd out only itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// How long a fragment's digest is remembered.
pub const SEEN_MS: u64 = 240_000;
/// The most digests remembered for one source IP address (IPv4 /32, IPv6 /64).
pub const SEEN_PER_SOURCE: usize = 256;
/// The most digests remembered for one IPv4 /24 or IPv6 /48.
pub const SEEN_PER_PREFIX: usize = 4_096;
/// The most digests remembered in all.
pub const SEEN_TOTAL: usize = 65_536;
/// How long a reassembly entry lives, from its first fragment.
pub const ENTRY_MS: u64 = 1_000;
/// The most reassembly entries for one source IP address.
pub const ENTRIES_PER_SOURCE: usize = 4;
/// The most reassembly entries for one IPv4 /24 or IPv6 /48.
pub const ENTRIES_PER_PREFIX: usize = 16;
/// The most reassembly entries in all.
pub const ENTRIES_TOTAL: usize = 4_096;

/// The two keys an address is counted under: its source IP (IPv4 /32, IPv6 /64) and its
/// prefix (IPv4 /24, IPv6 /48).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddressKeys {
    /// The source IP address: an IPv4 address whole, or the first 64 bits of an IPv6
    /// one.
    pub source: [u8; 16],
    /// The prefix: an IPv4 /24, or the first 48 bits of an IPv6 address.
    pub prefix: [u8; 16],
}

impl AddressKeys {
    /// The keys of an address given as 16 bytes in network order (IPv4 as
    /// `::ffff:a.b.c.d`).
    pub fn of(addr: &[u8; 16]) -> Self {
        let is_v4 = addr[..10] == [0u8; 10] && addr[10] == 0xff && addr[11] == 0xff;
        let mut source = *addr;
        let mut prefix = *addr;
        if is_v4 {
            prefix[15] = 0;
        } else {
            source[8..].fill(0);
            prefix[6..].fill(0);
        }
        AddressKeys { source, prefix }
    }
}

struct Seen {
    keys: AddressKeys,
    seq: u64,
    at_ms: u64,
}

/// The seen-set: a 16-byte digest of every INIT fragment that passed its MAC, for 240
/// seconds (§4.8 step 3).
///
/// A fragment whose digest is in the set is dropped. A fragment that passed its MAC is
/// always remembered: room is made by forgetting, never by refusing.
///
/// Every digest it remembers is in exactly one place of each index below, and a digest
/// it forgets or lets expire leaves all of them at once, so its memory is bounded by
/// the caps whatever arrives. Each insert costs a few lookups in maps and balanced trees
/// of at most 65,536 entries: nothing scans a table.
#[derive(Default)]
pub struct SeenSet {
    by_digest: HashMap<[u8; 16], Seen>,
    /// Every digest by (arrival time, arrival number): for expiry.
    by_time: BTreeMap<(u64, u64), [u8; 16]>,
    /// Each source's digests by arrival number, oldest first.
    per_source: HashMap<[u8; 16], BTreeMap<u64, [u8; 16]>>,
    /// Each prefix's digests by arrival number, oldest first.
    per_prefix: HashMap<[u8; 16], BTreeMap<u64, [u8; 16]>>,
    /// Every prefix by (how many digests it holds, the prefix): the one that holds the
    /// most is the last; among equals, the greatest prefix, as before.
    fullest: BTreeSet<(usize, [u8; 16])>,
    next_seq: u64,
}

impl SeenSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many digests are remembered.
    pub fn len(&self) -> usize {
        self.by_digest.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty()
    }

    fn prefix_len(&self, prefix: &[u8; 16]) -> usize {
        self.per_prefix.get(prefix).map_or(0, BTreeMap::len)
    }

    /// Forgets one digest, from every index.
    fn forget(&mut self, digest: &[u8; 16]) {
        let Some(seen) = self.by_digest.remove(digest) else {
            return;
        };
        self.by_time.remove(&(seen.at_ms, seen.seq));
        if let Some(q) = self.per_source.get_mut(&seen.keys.source) {
            q.remove(&seen.seq);
            if q.is_empty() {
                self.per_source.remove(&seen.keys.source);
            }
        }
        let prefix = seen.keys.prefix;
        let before = self.prefix_len(&prefix);
        if let Some(q) = self.per_prefix.get_mut(&prefix) {
            q.remove(&seen.seq);
            if q.is_empty() {
                self.per_prefix.remove(&prefix);
            }
        }
        self.fullest.remove(&(before, prefix));
        if before > 1 {
            self.fullest.insert((before - 1, prefix));
        }
    }

    /// Forgets the oldest digest of one source (`per_source`) or one prefix.
    fn forget_oldest_in(&mut self, per_source: bool, key: [u8; 16]) {
        let map = if per_source {
            &self.per_source
        } else {
            &self.per_prefix
        };
        if let Some((_, digest)) = map.get(&key).and_then(BTreeMap::first_key_value) {
            let digest = *digest;
            self.forget(&digest);
        }
    }

    /// Forgets every digest remembered for 240 seconds. The receive path calls it at
    /// every insert, and the machine's timer when [`SeenSet::next_expiry`] comes.
    pub fn expire(&mut self, now_ms: u64) {
        while let Some((&(at, _), &digest)) = self.by_time.first_key_value() {
            if now_ms.saturating_sub(at) < SEEN_MS {
                break;
            }
            self.forget(&digest);
        }
    }

    /// When the oldest digest is 240 seconds old, if any is remembered.
    pub fn next_expiry(&self) -> Option<u64> {
        self.by_time
            .first_key_value()
            .map(|(&(at, _), _)| at.saturating_add(SEEN_MS))
    }

    /// Records a fragment's digest. Returns `false` if it was already there: the
    /// fragment is a replay and is dropped.
    pub fn insert(&mut self, digest: [u8; 16], addr: &[u8; 16], now_ms: u64) -> bool {
        self.expire(now_ms);
        if self.by_digest.contains_key(&digest) {
            return false;
        }
        let keys = AddressKeys::of(addr);
        if self.per_source.get(&keys.source).map_or(0, BTreeMap::len) >= SEEN_PER_SOURCE {
            self.forget_oldest_in(true, keys.source);
        }
        if self.prefix_len(&keys.prefix) >= SEEN_PER_PREFIX {
            self.forget_oldest_in(false, keys.prefix);
        }
        if self.by_digest.len() >= SEEN_TOTAL {
            // Room is made in whichever prefix holds the most.
            if let Some(&(_, fullest)) = self.fullest.last() {
                self.forget_oldest_in(false, fullest);
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_digest.insert(
            digest,
            Seen {
                keys,
                seq,
                at_ms: now_ms,
            },
        );
        self.by_time.insert((now_ms, seq), digest);
        self.per_source
            .entry(keys.source)
            .or_default()
            .insert(seq, digest);
        let before = self.prefix_len(&keys.prefix);
        self.per_prefix
            .entry(keys.prefix)
            .or_default()
            .insert(seq, digest);
        self.fullest.remove(&(before, keys.prefix));
        self.fullest.insert((before + 1, keys.prefix));
        true
    }

    /// How many digests are remembered for the source IP of `addr`.
    pub fn count_for_source(&self, addr: &[u8; 16]) -> usize {
        self.per_source
            .get(&AddressKeys::of(addr).source)
            .map_or(0, BTreeMap::len)
    }

    /// How many digests are remembered for the prefix of `addr`.
    pub fn count_for_prefix(&self, addr: &[u8; 16]) -> usize {
        self.prefix_len(&AddressKeys::of(addr).prefix)
    }

    /// Whether `digest` is remembered.
    pub fn contains(&self, digest: &[u8; 16]) -> bool {
        self.by_digest.contains_key(digest)
    }

    /// How many places the set's queues and indexes hold in all, besides the digests
    /// themselves: what its memory grows with. For tests and status.
    pub fn queued(&self) -> usize {
        self.by_time.len()
            + self.per_source.values().map(BTreeMap::len).sum::<usize>()
            + self.per_prefix.values().map(BTreeMap::len).sum::<usize>()
    }
}

/// What names one INIT being reassembled: where its fragments come from, the
/// initiator's index, and the transmission number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntryKey {
    /// The source address.
    pub addr: [u8; 16],
    /// The source port.
    pub port: u16,
    /// The initiator's `sender_index`.
    pub frag_id: u32,
    /// The transmission number.
    pub msg_id: u32,
}

struct Entry {
    total: u8,
    first_ms: u64,
    seq: u64,
    keys: AddressKeys,
    parts: [Option<Vec<u8>>; 4],
}

/// The reassembly table (§4.8 steps 4 to 6).
///
/// Making an entry costs no budget. When a limit is reached the oldest entry of that
/// source, that prefix or the table is erased: a new fragment is never the one dropped.
///
/// Every entry is in exactly one place of each index below, and leaves all of them at
/// once. Each add costs a few lookups in maps and balanced trees of at most 4,096
/// entries: nothing scans the table.
#[derive(Default)]
pub struct Reassembly {
    entries: HashMap<EntryKey, Entry>,
    /// Every entry by arrival number: the oldest in the table is the first.
    by_seq: BTreeMap<u64, EntryKey>,
    /// Every entry by (first fragment's time, arrival number): for expiry.
    by_time: BTreeMap<(u64, u64), EntryKey>,
    /// Each source's entries by arrival number (at most 4).
    per_source: HashMap<[u8; 16], BTreeMap<u64, EntryKey>>,
    /// Each prefix's entries by arrival number (at most 16).
    per_prefix: HashMap<[u8; 16], BTreeMap<u64, EntryKey>>,
    next_seq: u64,
}

impl Reassembly {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries the table holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether an entry with this key is held.
    pub fn contains(&self, key: &EntryKey) -> bool {
        self.entries.contains_key(key)
    }

    /// How many places the table's indexes hold in all, besides the entries themselves:
    /// what its memory grows with. For tests and status.
    pub fn queued(&self) -> usize {
        self.by_seq.len()
            + self.by_time.len()
            + self.per_source.values().map(BTreeMap::len).sum::<usize>()
            + self.per_prefix.values().map(BTreeMap::len).sum::<usize>()
    }

    /// Erases one entry, from every index.
    fn erase(&mut self, key: &EntryKey) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.by_seq.remove(&entry.seq);
        self.by_time.remove(&(entry.first_ms, entry.seq));
        for (map, k) in [
            (&mut self.per_source, entry.keys.source),
            (&mut self.per_prefix, entry.keys.prefix),
        ] {
            if let Some(q) = map.get_mut(&k) {
                q.remove(&entry.seq);
                if q.is_empty() {
                    map.remove(&k);
                }
            }
        }
        Some(entry)
    }

    /// The oldest entry of a source, of a prefix, or (`None`) of the table.
    fn oldest(&self, of: Option<(bool, &[u8; 16])>) -> Option<EntryKey> {
        let index = match of {
            None => Some(&self.by_seq),
            Some((true, source)) => self.per_source.get(source),
            Some((false, prefix)) => self.per_prefix.get(prefix),
        };
        index.and_then(BTreeMap::first_key_value).map(|(_, k)| *k)
    }

    /// Erases every entry whose second has passed. [`Reassembly::add`] calls it, and
    /// the machine's timer when [`Reassembly::next_expiry`] comes.
    pub fn expire(&mut self, now_ms: u64) {
        while let Some((&(first, _), &key)) = self.by_time.first_key_value() {
            if now_ms.saturating_sub(first) < ENTRY_MS {
                break;
            }
            self.erase(&key);
        }
    }

    /// When the oldest entry's second ends, if the table holds any.
    pub fn next_expiry(&self) -> Option<u64> {
        self.by_time
            .first_key_value()
            .map(|(&(first, _), _)| first.saturating_add(ENTRY_MS))
    }

    /// Stores one fragment's data. Returns the joined slices when every index of its
    /// message is present, and erases the entry then.
    ///
    /// A fragment for an index already filled, or whose `total` differs from the
    /// entry's, is ignored.
    pub fn add(
        &mut self,
        key: EntryKey,
        total: u8,
        index: u8,
        data: &[u8],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        if !(2..=4).contains(&total) || index >= total {
            return None;
        }
        self.expire(now_ms);
        if !self.entries.contains_key(&key) {
            let keys = AddressKeys::of(&key.addr);
            // One erase, the first of these that applies (§4.8 step 4).
            let count = |map: &HashMap<[u8; 16], BTreeMap<u64, EntryKey>>, k: &[u8; 16]| {
                map.get(k).map_or(0, BTreeMap::len)
            };
            let victim = if count(&self.per_source, &keys.source) >= ENTRIES_PER_SOURCE {
                self.oldest(Some((true, &keys.source)))
            } else if count(&self.per_prefix, &keys.prefix) >= ENTRIES_PER_PREFIX {
                self.oldest(Some((false, &keys.prefix)))
            } else if self.entries.len() >= ENTRIES_TOTAL {
                self.oldest(None)
            } else {
                None
            };
            if let Some(victim) = victim {
                self.erase(&victim);
            }
            let seq = self.next_seq;
            self.next_seq += 1;
            self.entries.insert(
                key,
                Entry {
                    total,
                    first_ms: now_ms,
                    seq,
                    keys,
                    parts: [None, None, None, None],
                },
            );
            self.by_seq.insert(seq, key);
            self.by_time.insert((now_ms, seq), key);
            self.per_source
                .entry(keys.source)
                .or_default()
                .insert(seq, key);
            self.per_prefix
                .entry(keys.prefix)
                .or_default()
                .insert(seq, key);
        }
        let entry = self.entries.get_mut(&key)?;
        if entry.total != total {
            return None;
        }
        let slot = &mut entry.parts[usize::from(index)];
        if slot.is_none() {
            *slot = Some(data.to_vec());
        }
        let n = usize::from(total);
        if entry.parts[..n].iter().any(Option::is_none) {
            return None;
        }
        let entry = self.erase(&key)?;
        let mut whole = Vec::new();
        for part in entry.parts.into_iter().take(n).flatten() {
            whole.extend_from_slice(&part);
        }
        Some(whole)
    }
}
