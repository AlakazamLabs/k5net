//! The two queues of one lane's sender: latency ahead of bulk, under a token
//! bucket, with small bulk queues that drop stale packets from the head; the burst cap
//! toward relayed paths (§5.1); and the pacer (§5.1), which only bulk goes through.
//!
//! # How the data loop uses it
//!
//! The module holds no packet bytes. The caller keeps each packet in a buffer of its own
//! and gives the module a `u32` handle for it with the packet ([`Traffic::enqueue`]); the
//! module reads the packet's header to classify it, and hands handles back in the order
//! to send them ([`Traffic::train`]) or as dropped ([`Traffic::pop_dropped`]). After
//! sending, the caller says how many of the train went ([`Traffic::commit`]); those not
//! sent (a full socket) stay at the front for the next train. Any other call between a
//! train and its commit counts as a commit of nothing.
//!
//! # A train
//!
//! At most `max` handles, and at most [`RELAYED_TRAIN_MAX`] toward a relayed path: a
//! size limit, never a delay. In order:
//!
//! 1. **Latency packets within the latency bucket**, unpaced. The bucket earns 10% of
//!    recent throughput a second, at least 1 Mbit/s ([`Config::latency_share_pct`],
//!    [`Config::latency_floor`]), and holds at most [`Config::latency_burst`] bytes. A
//!    packet goes if the bucket is above zero, and is charged in full (the bucket may go
//!    below zero by one packet). **Recent throughput** is the bytes this module released
//!    (committed, both classes) in the current 250 ms bucket and the three before it, so
//!    between 0.75 and 1 s of history, taken as bytes a second.
//! 2. **Bulk packets**, through the pacer when it is on. Bulk packets that have waited
//!    longer than [`Config::bulk_stale_ns`] are dropped from the head first.
//! 3. **Latency packets beyond the bucket**, only once every bulk packet is in the train,
//!    and through the pacer as bulk is. So a flow that claims latency but sends at bulk
//!    rates gets latency treatment for its bucket's worth and bulk treatment for the
//!    rest, and never delays bulk past its bucket.
//!
//! Every packet of a flow is in its flow's one queue, each queue is first in, first out,
//! and a flow changes class only with none of its packets queued (`flow`), so no flow is
//! ever reordered.
//!
//! **Nothing is held for time alone unless pacing is on:** with the pacer off, a train
//! that is shorter than `max` takes every packet queued. When the pacer holds packets
//! back, the train says when to call again ([`Train::wake`]).
//!
//! **Queue bounds.** Each queue holds at most its configured number of packets. A packet
//! for a full queue pushes that queue's oldest packet out (drop-from-head). Dropped
//! handles wait in a fixed list for [`Traffic::pop_dropped`]; if that list is full the
//! new packet is refused instead and its handle stays the caller's.
//!
//! **One latency flow can't fill the latency queue, or hold it**:
//! a latency flow that already has [`Config::latency_flow_cap`] packets waiting has its
//! new packet refused (tail drop for that flow alone), so a flow that marks bulk traffic
//! EF can't push other latency flows' packets out of the queue. And the latency queue is
//! served **round robin by flow** ([`Config::latency_round_robin`], on by default): each
//! latency packet gets a round, the flow's previous round plus one, and never below the
//! round of the last latency packet that left the queue; the queue is kept in order of
//! round (first come within a round). So a packet of a flow with nothing waiting goes
//! ahead of a flooding flow's backlog, behind at most one packet of each other flow, and
//! each flow's own packets keep their order. With it off the queue is one first-in,
//! first-out line, as before.

use crate::flow::{Class, FlowConfig, FlowRef, FlowStats, FlowTable};
use crate::pacer::{Allowance, Interval, Pacer, PacerConfig};
use crate::packet::parse;
use crate::ring::Ring;

/// The most packets in one send toward a relayed path.
pub const RELAYED_TRAIN_MAX: usize = 16;

/// The most packets in one send of `max` asked for, toward a relayed path or not.
pub fn train_limit(relayed: bool, max: usize) -> usize {
    if relayed {
        max.min(RELAYED_TRAIN_MAX)
    } else {
        max
    }
}

/// The length of one bucket of the throughput meter.
pub const METER_NS: u64 = 250_000_000;
const METER_BUCKETS: usize = 4;
const SEC: u128 = 1_000_000_000;

/// The sender's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The flow table.
    pub flows: FlowConfig,
    /// The most packets the latency queue holds.
    pub latency_cap: usize,
    /// The most packets the bulk queue holds.
    pub bulk_cap: usize,
    /// A bulk packet that has waited longer than this is stale, and dropped from the head.
    pub bulk_stale_ns: u64,
    /// The latency bucket earns this share of recent throughput, in percent (by default 10).
    pub latency_share_pct: u64,
    /// And at least this many bytes a second (by default 1 Mbit/s).
    pub latency_floor: u64,
    /// The most bytes the latency bucket holds.
    pub latency_burst: u64,
    /// The most packets one latency flow may have waiting.
    pub latency_flow_cap: u16,
    /// Serve the latency queue round robin by flow (module documentation); off, it is
    /// first in, first out.
    pub latency_round_robin: bool,
    /// The pacer's settings.
    pub pacer: PacerConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            flows: FlowConfig::default(),
            latency_cap: 64,
            bulk_cap: 256,
            bulk_stale_ns: 20_000_000,
            latency_share_pct: 10,
            latency_floor: 125_000,
            latency_burst: 64 * 1024,
            latency_flow_cap: 16,
            latency_round_robin: true,
            pacer: PacerConfig::default(),
        }
    }
}

/// One handle of a train, to send in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pick {
    /// The caller's handle.
    pub handle: u32,
    /// The packet's length.
    pub len: u32,
    /// The queue it came from.
    pub class: Class,
}

impl Pick {
    /// A placeholder, for the caller's array.
    pub const EMPTY: Pick = Pick {
        handle: 0,
        len: 0,
        class: Class::Bulk,
    };
}

/// What [`Traffic::train`] made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Train {
    /// Handles written to the caller's array.
    pub picks: usize,
    /// The pacer holds packets back: call again at this time.
    pub wake: Option<u64>,
}

/// A packet the module did not take (counted): its handle is still the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Counters of a sender, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Packets queued as latency.
    pub queued_latency: u64,
    /// Packets queued as bulk.
    pub queued_bulk: u64,
    /// Latency packets sent within the bucket.
    pub sent_latency: u64,
    /// Bulk packets sent.
    pub sent_bulk: u64,
    /// Latency packets sent beyond the bucket.
    pub sent_beyond: u64,
    /// Bulk packets dropped from the head as stale.
    pub dropped_stale: u64,
    /// Packets pushed out of a full latency queue.
    pub dropped_latency_full: u64,
    /// Packets pushed out of a full bulk queue.
    pub dropped_bulk_full: u64,
    /// Packets refused because the dropped list was full.
    pub refused: u64,
    /// Bulk packets dropped from the head to make room ([`Traffic::drop_bulk_head`]).
    pub dropped_bulk_head: u64,
    /// Latency packets refused because their flow had `latency_flow_cap` waiting.
    pub refused_flow_cap: u64,
    /// Trains made.
    pub trains: u64,
    /// Trains cut short by the pacer.
    pub paced: u64,
}

#[derive(Clone, Copy, Debug)]
struct Item {
    handle: u32,
    len: u32,
    flow: FlowRef,
    at: u64,
    /// A latency packet's round (module documentation); 0 in bulk.
    round: u64,
}

const NO_ITEM: Item = Item {
    handle: 0,
    len: 0,
    flow: None,
    at: 0,
    round: 0,
};

/// One lane's sender. See the module documentation.
pub struct Traffic {
    cfg: Config,
    flows: FlowTable,
    lat: Ring<Item>,
    bulk: Ring<Item>,
    dropped: Ring<u32>,
    /// Queued packets with no flow entry (`flow`): while there are any, new flows start
    /// in bulk, where those packets are, so none of them is overtaken.
    orphans: usize,
    tokens: i64,
    /// The round of the last latency packet that left the queue.
    round: u64,
    refilled: u64,
    meter_slot: u64,
    meter: [u64; METER_BUCKETS],
    pacer: Pacer,
    relayed: bool,
    /// The last train: latency within the bucket, bulk, latency beyond it.
    pending: Option<(usize, usize, usize)>,
    stats: Stats,
}

impl Traffic {
    /// A sender laid out as `cfg` says, with all its memory allocated here, hashing flows
    /// under `key` (random and secret).
    pub fn new(cfg: Config, key: [u8; 16]) -> Traffic {
        let lat = Ring::new(cfg.latency_cap, NO_ITEM);
        let bulk = Ring::new(cfg.bulk_cap, NO_ITEM);
        let dropped = Ring::new(lat.capacity() + bulk.capacity(), 0);
        let cfg = Config {
            latency_cap: lat.capacity(),
            bulk_cap: bulk.capacity(),
            ..cfg
        };
        Traffic {
            flows: FlowTable::new(cfg.flows, key),
            cfg,
            lat,
            bulk,
            dropped,
            orphans: 0,
            tokens: i64::try_from(cfg.latency_burst).unwrap_or(i64::MAX),
            round: 0,
            refilled: 0,
            meter_slot: 0,
            meter: [0; METER_BUCKETS],
            pacer: Pacer::with_config(cfg.pacer),
            relayed: false,
            pending: None,
            stats: Stats::default(),
        }
    }

    /// The settings, as rounded.
    pub fn config(&self) -> Config {
        Config {
            flows: self.flows.config(),
            ..self.cfg
        }
    }

    /// The counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The flow table's counters.
    pub fn flow_stats(&self) -> FlowStats {
        self.flows.stats()
    }

    /// The flow table.
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// The pacer of the path in use.
    pub fn pacer(&self) -> &Pacer {
        &self.pacer
    }

    /// The bytes it holds, all allocated by [`Traffic::new`].
    pub fn memory(&self) -> usize {
        self.flows.memory() + self.lat.bytes() + self.bulk.bytes() + self.dropped.bytes()
    }

    /// Packets queued, latency and bulk.
    pub fn queued(&self) -> (usize, usize) {
        (self.lat.len(), self.bulk.len())
    }

    /// Dropped handles not yet taken.
    pub fn dropped_waiting(&self) -> usize {
        self.dropped.len()
    }

    /// The path in use is relayed (trains of at most [`RELAYED_TRAIN_MAX`]) or not.
    pub fn set_relayed(&mut self, relayed: bool) {
        self.relayed = relayed;
    }

    /// New settings for the pacer, from now on ([`Pacer::set_config`]).
    pub fn set_pacer(&mut self, cfg: PacerConfig) {
        self.cfg.pacer = cfg;
        self.pacer.set_config(cfg);
    }

    /// The path in use changed: its pacer starts over, off.
    pub fn path_changed(&mut self, relayed: bool) {
        self.relayed = relayed;
        self.pacer.reset();
    }

    /// The far side's `rx_rate` for the path in use arrived ([`Pacer::on_rate`]).
    pub fn on_rate(&mut self, now: u64, rx_rate: u32) {
        self.pacer.on_rate(now, rx_rate);
    }

    /// An interval between two lane records of the path in use's lane arrived
    /// ([`Pacer::on_interval`]).
    pub fn on_interval(&mut self, now: u64, i: Interval) {
        self.pacer.on_interval(now, i);
    }

    /// Takes packet `pkt` (an inner IP packet; only its header is read), whose buffer is
    /// the caller's `handle`, at `now`. Returns its flow's class, or [`Refused`]. May push
    /// a queued packet out (module documentation).
    pub fn enqueue(&mut self, now: u64, pkt: &[u8], handle: u32) -> Result<Class, Refused> {
        self.pending = None;
        let inner = parse(pkt);
        let (f, class) = self
            .flows
            .classify(now, &inner, pkt.len(), self.orphans > 0);
        if class == Class::Latency && self.flows.queued(f) >= self.cfg.latency_flow_cap {
            self.stats.refused_flow_cap += 1;
            return Err(Refused);
        }
        let full = match class {
            Class::Latency => self.lat.is_full(),
            Class::Bulk => self.bulk.is_full(),
        };
        if full {
            if self.dropped.is_full() {
                self.stats.refused += 1;
                return Err(Refused);
            }
            let old = match class {
                Class::Latency => {
                    self.stats.dropped_latency_full += 1;
                    let old = self.lat.pop();
                    if let Some(o) = old {
                        self.round = self.round.max(o.round);
                    }
                    old
                }
                Class::Bulk => {
                    self.stats.dropped_bulk_full += 1;
                    self.bulk.pop()
                }
            };
            if let Some(old) = old {
                self.leave(old);
                self.dropped.push(old.handle);
            }
        }
        let mut item = Item {
            handle,
            len: u32::try_from(pkt.len()).unwrap_or(u32::MAX),
            flow: f,
            at: now,
            round: 0,
        };
        let pushed = match class {
            Class::Latency => {
                self.stats.queued_latency += 1;
                if self.cfg.latency_round_robin {
                    item.round = if self.flows.queued(f) > 0 {
                        self.round.max(self.flows.round(f).saturating_add(1))
                    } else {
                        self.round
                    };
                    self.flows.set_round(f, item.round);
                    // After every packet of a round no later than its own (at most
                    // `latency_cap` moves).
                    let mut k = self.lat.len();
                    while k > 0 && self.lat.get(k - 1).is_some_and(|x| x.round > item.round) {
                        k -= 1;
                    }
                    self.lat.insert(k, item)
                } else {
                    self.lat.push(item)
                }
            }
            Class::Bulk => {
                self.stats.queued_bulk += 1;
                self.bulk.push(item)
            }
        };
        debug_assert!(pushed, "room was made");
        self.flows.hold(f);
        if f.is_none() {
            self.orphans += 1;
        }
        Ok(class)
    }

    /// A queued packet left its queue (sent or dropped).
    fn leave(&mut self, it: Item) {
        self.flows.release(it.flow);
        if it.flow.is_none() {
            self.orphans -= 1;
        }
    }

    /// Drops up to `n` bulk packets from the head of the bulk queue, oldest first, and
    /// returns how many: their handles go to the dropped list ([`pop_dropped`]), which
    /// must have room (it stops when that list is full). The caller's own bound on its
    /// queue: a reader that keeps its device drained drops here, from the head, rather
    /// than let the device's queue fill. Never latency packets.
    ///
    /// [`pop_dropped`]: Traffic::pop_dropped
    pub fn drop_bulk_head(&mut self, n: usize) -> usize {
        self.pending = None;
        let mut k = 0;
        while k < n && !self.dropped.is_full() {
            let Some(h) = self.bulk.pop() else { break };
            self.leave(h);
            self.dropped.push(h.handle);
            self.stats.dropped_bulk_head += 1;
            k += 1;
        }
        k
    }

    /// Renames every queued handle by `f` (the caller moved its buffers): `f` gives each
    /// handle's new name. A handle `f` maps to `None` is dropped from its queue without
    /// a trace in the dropped list (the caller freed it already). Any pending train is
    /// forgotten: make the next one after this.
    pub fn remap(&mut self, mut f: impl FnMut(u32) -> Option<u32>) {
        self.pending = None;
        let mut gone = false;
        for q in [&mut self.lat, &mut self.bulk] {
            q.for_each_mut(|it| match f(it.handle) {
                Some(h) => it.handle = h,
                None => {
                    it.handle = u32::MAX;
                    gone = true;
                }
            });
        }
        if gone {
            for q in 0..2 {
                let len = if q == 0 {
                    self.lat.len()
                } else {
                    self.bulk.len()
                };
                for _ in 0..len {
                    let it = if q == 0 {
                        self.lat.pop()
                    } else {
                        self.bulk.pop()
                    };
                    let Some(it) = it else { break };
                    if it.handle == u32::MAX {
                        self.leave(it);
                    } else if q == 0 {
                        self.lat.push(it);
                    } else {
                        self.bulk.push(it);
                    }
                }
            }
        }
        for _ in 0..self.dropped.len() {
            if let Some(h) = self.dropped.pop()
                && let Some(n) = f(h)
            {
                self.dropped.push(n);
            }
        }
    }

    /// Takes a dropped handle back, if there is one. Call until `None` each pass.
    pub fn pop_dropped(&mut self) -> Option<u32> {
        self.dropped.pop()
    }

    fn meter_roll(&mut self, now: u64) {
        let slot = now / METER_NS;
        if slot > self.meter_slot {
            let gap = (slot - self.meter_slot).min(METER_BUCKETS as u64);
            for k in 1..=gap {
                self.meter[((self.meter_slot + k) % METER_BUCKETS as u64) as usize] = 0;
            }
            self.meter_slot = slot;
        }
    }

    /// Recent throughput, in bytes a second (module documentation).
    pub fn throughput(&mut self, now: u64) -> u64 {
        self.meter_roll(now);
        self.meter.iter().sum()
    }

    /// The latency bucket's rate now, in bytes a second.
    pub fn latency_rate(&mut self, now: u64) -> u64 {
        (self.throughput(now) * self.cfg.latency_share_pct / 100).max(self.cfg.latency_floor)
    }

    fn refill(&mut self, now: u64) {
        let rate = self.latency_rate(now);
        let depth = i64::try_from(self.cfg.latency_burst).unwrap_or(i64::MAX);
        let dt = now.saturating_sub(self.refilled);
        let add = u128::from(rate) * u128::from(dt) / SEC;
        if add == 0 {
            if self.tokens >= depth {
                self.refilled = now;
            }
            return;
        }
        let add = i64::try_from(add).unwrap_or(i64::MAX);
        self.tokens = self.tokens.saturating_add(add).min(depth);
        if self.tokens == depth {
            self.refilled = now;
        } else {
            self.refilled += (add as u128 * SEC / u128::from(rate)) as u64;
        }
    }

    /// Writes the next train into `out` (module documentation): at most `max` handles,
    /// at most `out.len()`, and at most [`RELAYED_TRAIN_MAX`] toward a relayed path.
    /// Follow it with [`Traffic::commit`].
    pub fn train(&mut self, now: u64, max: usize, out: &mut [Pick]) -> Train {
        self.train_with(now, max, usize::MAX, out)
    }

    /// [`train`](Self::train) with at most `bulk_max` bulk packets in it: 0 sends only
    /// latency packets (the caller's socket is full, and bulk waits in its queue, where
    /// it can still be dropped from the head). A train cut short by `bulk_max` asks for
    /// no wake-up: only the pacer's cut does.
    pub fn train_with(&mut self, now: u64, max: usize, bulk_max: usize, out: &mut [Pick]) -> Train {
        self.pending = None;
        self.stats.trains += 1;
        let limit = train_limit(self.relayed, max).min(out.len());
        // Stale bulk leaves from the head.
        while let Some(h) = self.bulk.get(0) {
            if now.saturating_sub(h.at) <= self.cfg.bulk_stale_ns || self.dropped.is_full() {
                break;
            }
            self.bulk.pop();
            self.leave(h);
            self.dropped.push(h.handle);
            self.stats.dropped_stale += 1;
        }
        self.refill(now);
        let mut n = 0;
        // 1. Latency within the bucket.
        let mut tokens = self.tokens;
        let mut a = 0;
        while n < limit && tokens > 0 {
            let Some(it) = self.lat.get(a) else { break };
            out[n] = Pick {
                handle: it.handle,
                len: it.len,
                class: Class::Latency,
            };
            tokens -= i64::from(it.len);
            a += 1;
            n += 1;
        }
        // 2. Bulk, through the pacer.
        let mut budget = match self.pacer.allowance(now) {
            Allowance::Unlimited => u64::MAX,
            Allowance::Bytes(b) => b,
            Allowance::WaitUntil(_) => 0,
        };
        let mut paced_bytes = 0u64;
        let mut b = 0;
        while n < limit && budget > 0 && b < bulk_max {
            let Some(it) = self.bulk.get(b) else { break };
            out[n] = Pick {
                handle: it.handle,
                len: it.len,
                class: Class::Bulk,
            };
            budget = budget.saturating_sub(u64::from(it.len));
            paced_bytes += u64::from(it.len);
            b += 1;
            n += 1;
        }
        // 3. Latency beyond the bucket, once all bulk is in the train.
        let mut c = 0;
        if b == self.bulk.len() {
            while n < limit && budget > 0 {
                let Some(it) = self.lat.get(a + c) else { break };
                out[n] = Pick {
                    handle: it.handle,
                    len: it.len,
                    class: Class::Latency,
                };
                budget = budget.saturating_sub(u64::from(it.len));
                paced_bytes += u64::from(it.len);
                c += 1;
                n += 1;
            }
        }
        let capped = b == bulk_max && self.bulk.len() > b;
        let waiting = self.bulk.len() > b || self.lat.len() > a + c;
        let wake = if n < limit && waiting && !capped {
            self.stats.paced += 1;
            Some(self.pacer.wake_after(now, paced_bytes))
        } else {
            None
        };
        self.pacer.held(wake.is_some());
        self.pending = Some((a, b, c));
        Train { picks: n, wake }
    }

    /// The first `sent` handles of the last train were sent at `now`; the rest stay at the
    /// front of their queues.
    pub fn commit(&mut self, now: u64, sent: usize) {
        let Some((a, b, c)) = self.pending.take() else {
            return;
        };
        let mut left = sent.min(a + b + c);
        self.meter_roll(now);
        let slot = (self.meter_slot % METER_BUCKETS as u64) as usize;
        for (k, count) in [a, b, c].into_iter().enumerate() {
            let take = left.min(count);
            left -= take;
            for _ in 0..take {
                let it = if k == 1 {
                    self.bulk.pop()
                } else {
                    self.lat.pop()
                };
                let Some(it) = it else { break };
                if k != 1 {
                    self.round = self.round.max(it.round);
                }
                self.leave(it);
                let len = u64::from(it.len);
                self.meter[slot] += len;
                self.pacer.on_sent(now, 1);
                match k {
                    0 => {
                        self.tokens = self.tokens.saturating_sub(len as i64);
                        self.stats.sent_latency += 1;
                    }
                    1 => {
                        self.pacer.spend(len);
                        self.stats.sent_bulk += 1;
                    }
                    _ => {
                        self.pacer.spend(len);
                        self.stats.sent_beyond += 1;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::v4;

    const MS: u64 = 1_000_000;

    fn udp(sport: u16, tos: u8, len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len - 20];
        payload[..2].copy_from_slice(&sport.to_be_bytes());
        payload[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4(tos, 17, 0, &payload)
    }

    fn drain(t: &mut Traffic, now: u64, max: usize) -> (Vec<Pick>, Train) {
        let mut out = [Pick::EMPTY; 256];
        let tr = t.train(now, max, &mut out);
        t.commit(now, tr.picks);
        (out[..tr.picks].to_vec(), tr)
    }

    /// The drained reader's three calls: a train with no bulk while the socket is full,
    /// bulk dropped from the head, and handles renamed after the caller moved its
    /// buffers.
    #[test]
    fn latency_only_trains_head_drops_and_renamed_handles() {
        let mut t = Traffic::new(Config::default(), [1; 16]);
        for h in 0..6 {
            assert_eq!(t.enqueue(0, &udp(1, 0, 1400), h), Ok(Class::Bulk));
        }
        assert_eq!(t.enqueue(0, &udp(2, 0, 80), 100), Ok(Class::Latency));
        // Socket full: latency only, and no wake-up asked for.
        let mut out = [Pick::EMPTY; 16];
        let tr = t.train_with(0, 16, 0, &mut out);
        assert_eq!((tr.picks, tr.wake), (1, None));
        assert_eq!(out[0].handle, 100);
        t.commit(0, tr.picks);
        assert_eq!(t.queued(), (0, 6));
        // The two oldest bulk packets leave from the head.
        assert_eq!(t.drop_bulk_head(2), 2);
        assert_eq!(
            [t.pop_dropped(), t.pop_dropped(), t.pop_dropped()],
            [Some(0), Some(1), None]
        );
        assert_eq!(t.stats().dropped_bulk_head, 2);
        // Renamed: 2..6 become 0..4, except 3, which the caller freed.
        t.remap(|h| (h != 3).then(|| h - 2));
        assert_eq!(t.queued(), (0, 3));
        let mut out = [Pick::EMPTY; 16];
        let tr = t.train_with(0, 16, 2, &mut out);
        let got: Vec<u32> = out[..tr.picks].iter().map(|p| p.handle).collect();
        assert_eq!(got, [0, 2], "at most 2 bulk, in order, 3 gone");
        assert_eq!(tr.wake, None, "cut by bulk_max, not by the pacer");
        t.commit(0, tr.picks);
        let (picks, _) = drain(&mut t, 0, 16);
        assert_eq!(picks.iter().map(|p| p.handle).collect::<Vec<_>>(), [3]);
        assert_eq!(t.queued(), (0, 0));
        assert_eq!(t.drop_bulk_head(5), 0, "nothing left to drop");
    }

    #[test]
    fn latency_goes_first_and_nothing_waits_when_unpaced() {
        let mut t = Traffic::new(Config::default(), [1; 16]);
        for h in 0..5 {
            assert_eq!(t.enqueue(0, &udp(1, 0, 1400), h), Ok(Class::Bulk));
        }
        assert_eq!(t.enqueue(0, &udp(2, 0, 80), 100), Ok(Class::Latency));
        let (picks, tr) = drain(&mut t, 0, 64);
        let order: Vec<u32> = picks.iter().map(|p| p.handle).collect();
        assert_eq!(order, [100, 0, 1, 2, 3, 4]);
        assert_eq!(tr.wake, None);
        assert_eq!(t.queued(), (0, 0));
    }

    #[test]
    fn the_burst_cap_toward_a_relayed_path_is_16_a_send() {
        let mut t = Traffic::new(Config::default(), [1; 16]);
        for h in 0..40 {
            t.enqueue(0, &udp(1, 0, 1400), h).unwrap();
        }
        t.set_relayed(true);
        let (p, tr) = drain(&mut t, 0, 64);
        assert_eq!((p.len(), tr.wake), (16, None), "a size limit, not a delay");
        t.set_relayed(false);
        let (p, _) = drain(&mut t, 0, 64);
        assert_eq!(p.len(), 24);
        assert_eq!(train_limit(true, 8), 8);
        assert_eq!(train_limit(true, 128), 16);
        assert_eq!(train_limit(false, 128), 128);
    }

    #[test]
    fn unsent_picks_stay_at_the_front() {
        let mut t = Traffic::new(Config::default(), [1; 16]);
        for h in 0..10 {
            t.enqueue(0, &udp(1, 0, 1400), h).unwrap();
        }
        let mut out = [Pick::EMPTY; 16];
        let tr = t.train(0, 16, &mut out);
        assert_eq!(tr.picks, 10);
        t.commit(0, 3);
        let (p, _) = drain(&mut t, 0, 16);
        assert_eq!(p[0].handle, 3);
        assert_eq!(p.len(), 7);
        // A train not committed is a commit of nothing.
        t.enqueue(0, &udp(1, 0, 1400), 50).unwrap();
        let tr = t.train(0, 16, &mut out);
        assert_eq!(tr.picks, 1);
        t.enqueue(0, &udp(1, 0, 1400), 51).unwrap();
        let (p, _) = drain(&mut t, 0, 16);
        assert_eq!(p.iter().map(|p| p.handle).collect::<Vec<_>>(), [50, 51]);
    }

    #[test]
    fn stale_bulk_and_overflow_leave_from_the_head() {
        let cfg = Config {
            bulk_cap: 4,
            ..Config::default()
        };
        let mut t = Traffic::new(cfg, [1; 16]);
        for h in 0..6 {
            t.enqueue(h as u64 * MS, &udp(1, 0, 1400), h).unwrap();
        }
        // Drop-from-head: 0 and 1 were pushed out.
        assert_eq!(
            (t.pop_dropped(), t.pop_dropped(), t.pop_dropped()),
            (Some(0), Some(1), None)
        );
        assert_eq!(t.stats().dropped_bulk_full, 2);
        // At 23 ms, packets queued at 2 ms (21 ms ago) are stale; 3 ms is 20 ms: not.
        let (p, _) = drain(&mut t, 23 * MS, 64);
        assert_eq!(p.iter().map(|p| p.handle).collect::<Vec<_>>(), [3, 4, 5]);
        assert_eq!(t.pop_dropped(), Some(2));
        assert_eq!(t.stats().dropped_stale, 1);
    }

    #[test]
    fn one_latency_flow_cannot_fill_the_latency_queue() {
        let mut t = Traffic::new(Config::default(), [1; 16]);
        for h in 0..16 {
            assert_eq!(t.enqueue(0, &udp(1, 46 << 2, 1400), h), Ok(Class::Latency));
        }
        assert_eq!(t.enqueue(0, &udp(1, 46 << 2, 1400), 16), Err(Refused));
        assert_eq!(t.stats().refused_flow_cap, 1);
        // Another latency flow still gets in.
        assert_eq!(t.enqueue(0, &udp(2, 0, 80), 100), Ok(Class::Latency));
        let (p, _) = drain(&mut t, 0, 64);
        assert_eq!(p.len(), 17);
        // And goes after one packet of the flood, not after all 16 (round robin).
        assert_eq!(p[1].handle, 100);
    }

    /// Round robin among latency flows. A flooding EF flow's backlog doesn't hold
    /// the queue: another flow's packet goes after at most one of the flood's, and each
    /// flow keeps its own order. Off, the queue is first in, first out.
    #[test]
    fn latency_flows_take_turns() {
        for rr in [true, false] {
            let cfg = Config {
                latency_round_robin: rr,
                ..Config::default()
            };
            let mut t = Traffic::new(cfg, [1; 16]);
            for h in 0..10 {
                assert_eq!(t.enqueue(0, &udp(1, 46 << 2, 1400), h), Ok(Class::Latency));
            }
            assert_eq!(t.enqueue(0, &udp(2, 0, 80), 100), Ok(Class::Latency));
            assert_eq!(t.enqueue(0, &udp(2, 0, 80), 101), Ok(Class::Latency));
            assert_eq!(t.enqueue(0, &udp(3, 0, 80), 200), Ok(Class::Latency));
            let (p, _) = drain(&mut t, 0, 64);
            let order: Vec<u32> = p.iter().map(|p| p.handle).collect();
            if rr {
                // Rounds: the flood 0..9, flow 2 at 0 and 1, flow 3 at 0.
                assert_eq!(order, [0, 100, 200, 1, 101, 2, 3, 4, 5, 6, 7, 8, 9]);
            } else {
                assert_eq!(order, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 100, 101, 200]);
            }
            // A flow that arrives once the queue has moved on joins the current round.
            for h in 300..305 {
                t.enqueue(MS, &udp(1, 46 << 2, 1400), h).unwrap();
            }
            t.enqueue(MS, &udp(4, 0, 80), 400).unwrap();
            let (p, _) = drain(&mut t, MS, 64);
            let order: Vec<u32> = p.iter().map(|p| p.handle).collect();
            if rr {
                assert_eq!(order, [300, 400, 301, 302, 303, 304]);
            } else {
                assert_eq!(order, [300, 301, 302, 303, 304, 400]);
            }
        }
    }

    /// Pacing on: bulk waits for the pacer, latency doesn't, and the train says when to
    /// come back.
    #[test]
    fn with_pacing_on_bulk_waits_and_latency_does_not() {
        let cfg = Config {
            pacer: PacerConfig::ON,
            ..Config::default()
        };
        let mut t = Traffic::new(cfg, [1; 16]);
        let mut sent = 0;
        for k in 0..3u64 {
            // 1000 packets sent and 10% lost each half second.
            for h in 0..1000 {
                t.enqueue(k * 500 * MS, &udp(1, 0, 1400), h).unwrap();
                let (p, _) = drain(&mut t, k * 500 * MS, 1);
                sent += p.len() as u64;
            }
            t.on_rate(k * 500 * MS, 100_000);
            t.on_interval(
                k * 500 * MS,
                Interval {
                    sent: 1000,
                    delivered: 900,
                },
            );
        }
        assert_eq!(sent, 3000);
        assert!(t.pacer().is_on());
        assert_eq!(t.pacer().rate(), Some(200_000));
        let now = 1500 * MS;
        for h in 0..40 {
            t.enqueue(now, &udp(1, 0, 1400), h).unwrap();
        }
        t.enqueue(now, &udp(9, 0, 80), 999).unwrap();
        let (p, tr) = drain(&mut t, now, 64);
        assert_eq!(p[0].handle, 999, "latency first, unpaced");
        // 16 KiB of quantum: 12 packets of 1400 (the last goes past it).
        assert_eq!(p.len(), 1 + 12);
        let wake = tr.wake.expect("the pacer holds the rest");
        assert!(wake > now);
        let (p, _) = drain(&mut t, now, 64);
        assert_eq!(p.len(), 0, "nothing before the wake time");
        let (p, _) = drain(&mut t, wake, 64);
        assert!(!p.is_empty());
    }
}
