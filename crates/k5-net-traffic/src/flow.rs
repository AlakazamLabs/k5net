//! The flow table and the classifier.
//!
//! **The table** has a fixed number of entries, a power of two chosen at set-up, and is
//! never resized. A flow lives in one of the [`WINDOW`] entries after the place its keyed
//! hash points to; a lookup reads all of them and nothing else, so every lookup and
//! every insertion costs at most [`WINDOW`] entry reads, however many flows there are.
//! An entry holds the flow's 64-bit keyed hash (its identity: two flows with the same
//! hash share an entry, which costs nothing but a shared class, with odds of about
//! 2^-64 per pair), not its key.
//!
//! **Eviction.** A new flow takes the first free entry of its window. If there is none,
//! it takes the entry of the window that was used least recently, **among those with no
//! packet waiting in a queue**. An entry with packets waiting is never evicted, so a
//! flow's class can't change under its own queued packets. If every entry of the window
//! has packets waiting, the new flow gets no entry: its packet goes to the bulk queue
//! and is counted ([`FlowStats::no_entry`]); its next packet tries again. (Every entry
//! with packets waiting holds at least one queued packet, so a table larger than the
//! queues together always has room somewhere; a whole window can be held only by flows
//! that hash together, which the key makes chance.)
//!
//! **The class** of a flow ([`Class`]):
//! - *deserved* now, by the design's rule: latency if the packet carries a low-delay DSCP
//!   (EF, or CS5 and above: DSCP 40 and up), or if over the last 2 seconds the flow sent
//!   under 64 kbit/s with an average packet under 256 bytes; else bulk. "The last 2
//!   seconds" is a window of four 500 ms buckets, the current one and the three before
//!   it, so between 1.5 and 2 s of history; its bytes are scaled to 2 s by the time it
//!   covers and must be under 16 000. The packet being classified is in it.
//! - A new flow starts in the class its first packet deserves.
//! - **A flow changes class only when none of its packets is waiting in a queue,** and
//!   then only (a) when a packet comes after 200 ms with none (the design's rule), or (b)
//!   when the flow has deserved the other class for 200 ms on end
//!   ([`FlowConfig::settle`]). Rule (b) is what lets a flow that
//!   never pauses, a game or a call that sends every 20 ms, or a bulk transfer that
//!   began with small packets, reach its class at all; it can be turned off. Either
//!   way, every packet of a flow goes to its flow's one queue, and a flow's class is
//!   never chosen per packet.

use crate::hash::flow_hash;
use crate::packet::{FlowKey, Inner};

/// How many entries after its hash's place a flow may live in.
pub const WINDOW: usize = 8;

/// The length of one bucket of the 2-second rate window.
pub const BUCKET_NS: u64 = 500_000_000;
/// The number of buckets in the window.
pub const BUCKETS: usize = 4;
/// The lowest DSCP that is low-delay: CS5 (40); EF is 46.
pub const LOW_DELAY_DSCP: u8 = 40;
/// Under this many bytes in the window: under 64 kbit/s over 2 seconds.
pub const LATENCY_WINDOW_BYTES: u64 = 64_000 / 8 * 2;
/// The average packet of a latency flow is under this.
pub const LATENCY_AVG_PACKET: u64 = 256;

/// A flow's class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Goes out ahead of bulk, unpaced, within its token bucket.
    Latency,
    /// Everything else.
    Bulk,
}

/// The flow table's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowConfig {
    /// Entries: rounded up to a power of two, at least [`WINDOW`].
    pub entries: usize,
    /// No packet for this long lets a flow change class (the design: 200 ms).
    pub idle_switch_ns: u64,
    /// Deserving the other class for this long lets a flow change class without a gap;
    /// `None` keeps only the design's rule (module documentation).
    pub settle: Option<u64>,
}

impl Default for FlowConfig {
    fn default() -> Self {
        FlowConfig {
            entries: 1024,
            idle_switch_ns: 200_000_000,
            settle: Some(200_000_000),
        }
    }
}

/// Counters of the table, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowStats {
    /// Packets classified.
    pub packets: u64,
    /// Flows given an entry.
    pub new_flows: u64,
    /// Entries taken from another flow (module documentation).
    pub evicted: u64,
    /// Packets whose new flow found every entry of its window with packets waiting.
    pub no_entry: u64,
    /// Class changes after a gap (the design's rule).
    pub switched_after_gap: u64,
    /// Class changes after deserving the other class for `settle`.
    pub switched_settled: u64,
    /// Entries read, in all: at most [`WINDOW`] a packet.
    pub probes: u64,
}

const NEVER: u64 = u64::MAX;

#[derive(Clone, Copy, Debug)]
struct Entry {
    /// The keyed hash with its low bit set; 0 is a free entry.
    tag: u64,
    /// The time of its last packet.
    last: u64,
    /// When it began to deserve the other class; `NEVER` if it doesn't.
    differs_since: u64,
    /// The bucket number (time / [`BUCKET_NS`]) of the newest bucket.
    slot: u64,
    bytes: [u32; BUCKETS],
    pkts: [u16; BUCKETS],
    /// Its packets waiting in a queue.
    queued: u16,
    class: Class,
    /// The round of its newest latency packet (`sched`'s round robin).
    round: u64,
}

const FREE: Entry = Entry {
    tag: 0,
    last: 0,
    differs_since: NEVER,
    slot: 0,
    bytes: [0; BUCKETS],
    pkts: [0; BUCKETS],
    queued: 0,
    class: Class::Bulk,
    round: 0,
};

impl Entry {
    /// Moves the window forward to `now`'s bucket and adds a packet of `len` bytes.
    fn count(&mut self, now: u64, len: usize) {
        let slot = now / BUCKET_NS;
        if slot > self.slot {
            let gap = (slot - self.slot).min(BUCKETS as u64);
            for k in 1..=gap {
                let b = ((self.slot + k) % BUCKETS as u64) as usize;
                self.bytes[b] = 0;
                self.pkts[b] = 0;
            }
            self.slot = slot;
        }
        // A packet stamped before the newest bucket (time is the caller's) counts in it.
        let b = (self.slot % BUCKETS as u64) as usize;
        self.bytes[b] = self.bytes[b].saturating_add(u32::try_from(len).unwrap_or(u32::MAX));
        self.pkts[b] = self.pkts[b].saturating_add(1);
    }

    /// True if the window says latency at `now` (module documentation).
    fn small_and_slow(&self, now: u64) -> bool {
        let bytes: u64 = self.bytes.iter().map(|b| u64::from(*b)).sum();
        let pkts: u64 = self.pkts.iter().map(|p| u64::from(*p)).sum();
        // The window covers the three whole buckets before this one and this one so far.
        let covered = (BUCKETS as u64 - 1) * BUCKET_NS + now % BUCKET_NS;
        let scaled_ok = u128::from(bytes) * u128::from(BUCKETS as u64 * BUCKET_NS)
            < u128::from(LATENCY_WINDOW_BYTES) * u128::from(covered.max(1));
        pkts > 0 && scaled_ok && bytes < LATENCY_AVG_PACKET * pkts
    }

    fn deserved(&self, dscp: u8, now: u64) -> Class {
        if dscp >= LOW_DELAY_DSCP || self.small_and_slow(now) {
            Class::Latency
        } else {
            Class::Bulk
        }
    }
}

/// Where a packet's flow is in the table: an entry index, or none (module
/// documentation).
pub type FlowRef = Option<u32>;

/// The flow table. See the module documentation.
pub struct FlowTable {
    cfg: FlowConfig,
    key: [u8; 16],
    entries: Box<[Entry]>,
    mask: usize,
    stats: FlowStats,
}

impl FlowTable {
    /// A table laid out as `cfg` says (all its memory, here), hashing under `key`, which
    /// should be random and secret.
    pub fn new(cfg: FlowConfig, key: [u8; 16]) -> FlowTable {
        let n = cfg.entries.max(WINDOW).next_power_of_two();
        FlowTable {
            cfg: FlowConfig { entries: n, ..cfg },
            key,
            entries: vec![FREE; n].into_boxed_slice(),
            mask: n - 1,
            stats: FlowStats::default(),
        }
    }

    /// The settings, with `entries` as rounded.
    pub fn config(&self) -> FlowConfig {
        self.cfg
    }

    /// The counters.
    pub fn stats(&self) -> FlowStats {
        self.stats
    }

    /// The bytes the table holds, all allocated by [`FlowTable::new`].
    pub fn memory(&self) -> usize {
        self.entries.len() * size_of::<Entry>()
    }

    /// Entries in use.
    pub fn used(&self) -> usize {
        self.entries.iter().filter(|e| e.tag != 0).count()
    }

    /// Finds or makes the entry of `inner`'s flow, counts a packet of `len` bytes at
    /// `now`, and returns where the flow is and its class (module documentation). A new
    /// flow starts in bulk whatever it deserves if `new_in_bulk` (the sender sets it while
    /// packets with no entry are queued in bulk, so they are not overtaken). Reads at most
    /// [`WINDOW`] entries and allocates nothing.
    pub fn classify(
        &mut self,
        now: u64,
        inner: &Inner,
        len: usize,
        new_in_bulk: bool,
    ) -> (FlowRef, Class) {
        self.stats.packets += 1;
        let tag = flow_hash(&self.key, &inner.key.words()) | 1;
        let base = tag as usize & self.mask;
        let mut free = None;
        let mut oldest: Option<(usize, u64)> = None;
        for k in 0..WINDOW {
            let i = (base + k) & self.mask;
            self.stats.probes += 1;
            let e = &self.entries[i];
            if e.tag == tag {
                let class = self.update(i, now, inner.dscp, len);
                return (Some(i as u32), class);
            }
            if e.tag == 0 {
                free.get_or_insert(i);
            } else if e.queued == 0 && oldest.is_none_or(|(_, t)| e.last < t) {
                oldest = Some((i, e.last));
            }
        }
        let i = match (free, oldest) {
            (Some(i), _) => i,
            (None, Some((i, _))) => {
                self.stats.evicted += 1;
                i
            }
            (None, None) => {
                self.stats.no_entry += 1;
                return (None, Class::Bulk);
            }
        };
        self.stats.new_flows += 1;
        let mut e = Entry {
            tag,
            last: now,
            slot: now / BUCKET_NS,
            ..FREE
        };
        e.count(now, len);
        e.class = if new_in_bulk {
            Class::Bulk
        } else {
            e.deserved(inner.dscp, now)
        };
        self.entries[i] = e;
        (Some(i as u32), e.class)
    }

    fn update(&mut self, i: usize, now: u64, dscp: u8, len: usize) -> Class {
        let cfg = self.cfg;
        let e = &mut self.entries[i];
        let idle = now.saturating_sub(e.last);
        e.count(now, len);
        e.last = e.last.max(now);
        let deserved = e.deserved(dscp, now);
        if deserved == e.class {
            e.differs_since = NEVER;
            return e.class;
        }
        if e.differs_since == NEVER {
            e.differs_since = now;
        }
        if e.queued != 0 {
            return e.class;
        }
        if idle >= cfg.idle_switch_ns {
            e.class = deserved;
            e.differs_since = NEVER;
            self.stats.switched_after_gap += 1;
        } else if cfg
            .settle
            .is_some_and(|s| now.saturating_sub(e.differs_since) >= s)
        {
            e.class = deserved;
            e.differs_since = NEVER;
            self.stats.switched_settled += 1;
        }
        e.class
    }

    /// One more packet of flow `f` is waiting in a queue.
    pub fn hold(&mut self, f: FlowRef) {
        if let Some(i) = f {
            let e = &mut self.entries[i as usize];
            e.queued = e.queued.saturating_add(1);
        }
    }

    /// One packet of flow `f` left its queue (sent or dropped).
    pub fn release(&mut self, f: FlowRef) {
        if let Some(i) = f {
            let e = &mut self.entries[i as usize];
            debug_assert!(e.queued > 0, "a release without a hold");
            e.queued = e.queued.saturating_sub(1);
        }
    }

    /// The packets of flow `f` waiting in a queue.
    pub fn queued(&self, f: FlowRef) -> u16 {
        f.map_or(0, |i| self.entries[i as usize].queued)
    }

    /// The round of flow `f`'s newest latency packet (`sched`'s round robin).
    pub(crate) fn round(&self, f: FlowRef) -> u64 {
        f.map_or(0, |i| self.entries[i as usize].round)
    }

    /// Sets the round of flow `f`'s newest latency packet.
    pub(crate) fn set_round(&mut self, f: FlowRef, round: u64) {
        if let Some(i) = f {
            self.entries[i as usize].round = round;
        }
    }

    /// The class flow `f` has now, without counting a packet.
    pub fn class_of(&self, f: FlowRef) -> Class {
        f.map_or(Class::Bulk, |i| self.entries[i as usize].class)
    }

    /// The hash tag of the flow `key` would have: for tests that need to know which
    /// flows share a window.
    pub fn tag_of(&self, key: &FlowKey) -> u64 {
        flow_hash(&self.key, &key.words()) | 1
    }

    /// The index a tag's window starts at.
    pub fn window_of(&self, tag: u64) -> usize {
        tag as usize & self.mask
    }

    /// The tag of entry `i`, 0 if free, and its last packet's time.
    pub fn entry(&self, i: usize) -> (u64, u64) {
        let e = &self.entries[i & self.mask];
        (e.tag, e.last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse;
    use crate::packet::tests::v4;

    const MS: u64 = 1_000_000;

    fn udp(sport: u16, tos: u8, len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len.saturating_sub(20)];
        payload[..2].copy_from_slice(&sport.to_be_bytes());
        payload[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4(tos, 17, 0, &payload)
    }

    fn table(settle: Option<u64>) -> FlowTable {
        FlowTable::new(
            FlowConfig {
                entries: 64,
                idle_switch_ns: 200 * MS,
                settle,
            },
            [9; 16],
        )
    }

    fn feed(t: &mut FlowTable, now: u64, p: &[u8]) -> (FlowRef, Class) {
        t.classify(now, &parse(p), p.len(), false)
    }

    #[test]
    fn a_new_flow_takes_the_class_its_first_packet_deserves() {
        let mut t = table(None);
        assert_eq!(feed(&mut t, 0, &udp(1, 0, 100)).1, Class::Latency);
        assert_eq!(feed(&mut t, 0, &udp(2, 0, 1400)).1, Class::Bulk);
        assert_eq!(
            feed(&mut t, 0, &udp(3, 46 << 2, 1400)).1,
            Class::Latency,
            "EF"
        );
        assert_eq!(
            feed(&mut t, 0, &udp(4, 40 << 2, 1400)).1,
            Class::Latency,
            "CS5"
        );
        assert_eq!(feed(&mut t, 0, &udp(5, 39 << 2, 1400)).1, Class::Bulk);
        assert_eq!(t.stats().new_flows, 5);
    }

    /// The latency rule's rate is the design's 64 kbit/s: a 64-byte UDP echo every 10 ms
    /// (92-byte IPv4 packets, 73.6 kbit/s, the perf harness's echo) is over it, so once
    /// its window fills (2 s) and the settle time has passed it is bulk, and waits in the
    /// bulk queue with the streams; the same echo every 20 ms (36.8 kbit/s) stays
    /// latency.
    #[test]
    fn an_echo_every_10_ms_is_bulk_and_every_20_ms_latency() {
        for (gap, want) in [(10, Class::Bulk), (20, Class::Latency)] {
            let mut t = table(Some(200 * MS));
            let echo = udp(1, 0, 92);
            assert_eq!(echo.len(), 92);
            let mut now = 0;
            let mut c = feed(&mut t, now, &echo).1;
            assert_eq!(c, Class::Latency, "a new small flow starts as latency");
            while now < 5_000 * MS {
                now += gap * MS;
                c = feed(&mut t, now, &echo).1;
            }
            assert_eq!(c, want, "every {gap} ms");
        }
    }

    /// The design's rule alone: a bulk flow of large packets turns small, and keeps its
    /// class while it never pauses for 200 ms; the first packet after a 200 ms gap
    /// changes it, and one after 199 ms doesn't.
    #[test]
    fn the_class_changes_after_200_ms_idle_and_not_before() {
        let mut t = table(None);
        let (f, c) = feed(&mut t, 0, &udp(1, 0, 1400));
        assert_eq!(c, Class::Bulk);
        // Small packets every 150 ms for 10 s: the window says latency after 2 s, but
        // the flow never pauses for 200 ms.
        let mut now = 0;
        for _ in 0..66 {
            now += 150 * MS;
            assert_eq!(feed(&mut t, now, &udp(1, 0, 60)), (f, Class::Bulk));
        }
        // 199 ms: not yet.
        now += 199 * MS;
        assert_eq!(feed(&mut t, now, &udp(1, 0, 60)).1, Class::Bulk);
        // 200 ms: it changes.
        now += 200 * MS;
        assert_eq!(feed(&mut t, now, &udp(1, 0, 60)).1, Class::Latency);
        assert_eq!(t.stats().switched_after_gap, 1);
        // And back: large packets keep it latency until the next gap.
        for _ in 0..40 {
            now += 10 * MS;
            assert_eq!(feed(&mut t, now, &udp(1, 0, 1400)).1, Class::Latency);
        }
        now += 200 * MS;
        assert_eq!(feed(&mut t, now, &udp(1, 0, 1400)).1, Class::Bulk);
        assert_eq!(t.stats().switched_settled, 0);
    }

    /// Rule (b): deserving the other class for 200 ms on end changes it; 199 ms doesn't,
    /// and a packet that deserves the current class again starts the count over.
    #[test]
    fn deserving_the_other_class_for_200_ms_changes_it_when_nothing_is_queued() {
        let mut t = table(Some(200 * MS));
        let (f, c) = feed(&mut t, 0, &udp(1, 0, 60));
        assert_eq!(c, Class::Latency);
        // Large packets every 10 ms: deserves bulk from the first one (at 10 ms).
        let mut now = 0;
        for _ in 0..20 {
            now += 10 * MS;
            assert_eq!(feed(&mut t, now, &udp(1, 0, 1400)).1, Class::Latency);
        }
        // 200 ms since it began to deserve bulk (at 10 ms): it changes at 210 ms.
        now += 10 * MS;
        assert_eq!(now, 210 * MS);
        assert_eq!(feed(&mut t, now, &udp(1, 0, 1400)).1, Class::Bulk);
        assert_eq!(t.stats().switched_settled, 1);
        // With a packet waiting it can't change, however long it deserves another class.
        t.hold(f);
        let mut now = 10_000 * MS;
        for _ in 0..100 {
            now += 30 * MS;
            assert_eq!(feed(&mut t, now, &udp(1, 0, 60)).1, Class::Bulk);
        }
        // Not even after a gap.
        now += 300 * MS;
        assert_eq!(feed(&mut t, now, &udp(1, 0, 60)).1, Class::Bulk);
        t.release(f);
        assert_eq!(t.queued(f), 0);
        now += 30 * MS;
        assert_eq!(feed(&mut t, now, &udp(1, 0, 60)).1, Class::Latency);
    }

    #[test]
    fn the_window_is_two_seconds_of_bytes_and_packets() {
        let mut t = table(Some(0));
        // 100-byte packets, 50 a second: 5000 bytes a second, 10 000 in the window.
        let (f, mut c) = feed(&mut t, 0, &udp(1, 0, 100));
        let mut now = 0;
        for _ in 0..200 {
            now += 20 * MS;
            c = feed(&mut t, now, &udp(1, 0, 100)).1;
        }
        assert_eq!(c, Class::Latency);
        // 100-byte packets, 100 a second: 20 000 bytes in 2 s, so bulk, whatever the
        // phase of the buckets.
        for _ in 0..400 {
            now += 10 * MS;
            c = feed(&mut t, now, &udp(1, 0, 100)).1;
        }
        assert_eq!(c, Class::Bulk);
        assert_eq!(t.queued(f), 0);
        // 300-byte packets, rarely: slow, but the average is too large.
        let mut t = table(Some(0));
        for k in 0..20 {
            c = feed(&mut t, k * 500 * MS, &udp(1, 0, 300)).1;
        }
        assert_eq!(c, Class::Bulk);
    }

    /// Eviction: a full window gives the entry used least recently among those with
    /// nothing queued; with everything queued, the packet has no entry and is bulk.
    #[test]
    fn eviction_takes_the_least_recent_entry_without_queued_packets() {
        let mut t = FlowTable::new(
            FlowConfig {
                entries: 8,
                ..FlowConfig::default()
            },
            [3; 16],
        );
        // With 8 entries every flow shares the one window.
        let mut refs = Vec::new();
        for k in 0..8u16 {
            refs.push(feed(&mut t, u64::from(k) * MS, &udp(k, 0, 100)).0);
        }
        assert_eq!(t.used(), 8);
        // Flow 0 is the oldest; hold it, so flow 1 is the one to go.
        t.hold(refs[0]);
        let (r, _) = feed(&mut t, 100 * MS, &udp(100, 0, 100));
        assert_eq!(r, refs[1]);
        assert_eq!(t.stats().evicted, 1);
        // Hold everything: no entry.
        for r in &refs {
            t.hold(*r);
        }
        let (r, c) = feed(&mut t, 200 * MS, &udp(200, 0, 100));
        assert_eq!((r, c), (None, Class::Bulk));
        assert_eq!(t.stats().no_entry, 1);
        // Flow 0 is still there, with its class.
        assert_eq!(feed(&mut t, 300 * MS, &udp(0, 0, 100)).0, refs[0]);
        // A new flow starts in bulk when told to, whatever it deserves.
        let mut t = table(None);
        let p = udp(7, 46 << 2, 60);
        assert_eq!(t.classify(0, &parse(&p), p.len(), true).1, Class::Bulk);
        assert!(t.stats().probes <= t.stats().packets * WINDOW as u64);
    }
}
