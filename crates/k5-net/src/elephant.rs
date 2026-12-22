//! Elephant splitting (`spec/k5p-v1.md` §7, "Helper cores"): when one flow
//! fills its lane's batches, batch after batch, the lane's thread (the home) has helper
//! threads seal most of each batch beside it.
//!
//! One batch's run of packets for one peer, in send order, is cut into contiguous parts,
//! one for each helper and the last for the home. Under the lane's handle guard
//! (`k5p::handle::TxGuard`, one lock a batch) the home reserves one block of counters
//! (`SealBlock`) for each helper's part, in order; then the helpers seal their parts from
//! their blocks on their own threads ([`k5net_io::lend::Helpers`]) while the home seals
//! its own part through the guard, whose counters come after every block's. So the run's
//! counters rise in send order, and the home sends it in that order.
//!
//! The rules of `k5p::handle` this keeps:
//!
//! - **At most 4 blocks of a lane out** (the loop's rule 6): one block for each helper, at
//!   most 3 helpers, and every block is dropped before [`seal_split`] returns (used up,
//!   refused, or with counters left, which are never used: they count as sent in k5-p,
//!   rule 4, and are reported as `burned`). [`Report::max_out`] says how many were out.
//! - **A block's packets reach the receiver before 8192 later packets of the lane**
//!   (contract 7): a block holds at most [`BLOCK_MAX`] counters, the run is sealed at once
//!   and sent by the home as soon as [`seal_split`] returns, and nothing parks a block.
//! - **1 second** (rule 2): a block is sealed from at once; one past its deadline refuses
//!   (counted as refused, never sent).
//! - **The guard is held for one batch** (contract 2): it is moved into the home's share
//!   and dropped there, before the home waits for the helpers.
//!
//! [`Watch`] says when a lane carries an elephant; [`top_flow`] is its busiest flow's
//! count in a batch. [`seal_run`] seals a run through the guard alone (no helper).

use k5net_io::lend::Helpers;
use k5net_traffic::FlowKey;
use k5p::handle::{BLOCK_MAX, BlockError, SealBlock, SealRefused, TxGuard};
use k5p::wire::Class;
use k5p_crypto::Provider;

/// The most helpers a lane may have: with the home's guard, 4 sealers, and at most 4
/// blocks of a lane out (`k5p::handle`, rule 6).
pub const MAX_HELPERS: usize = 3;

/// The fewest packets a part is given: a run shorter than this times the sealers is
/// sealed by the home alone (the hand-over costs more than it saves).
pub const MIN_PART: usize = 16;

/// When a lane is carrying an elephant: its last `need` batches were all full, and one
/// flow had at least `share_pct` per cent of their packets.
#[derive(Clone, Copy, Debug)]
pub struct Watch {
    full_in_a_row: u32,
    /// Batches in a row that must be full.
    pub need: u32,
    /// The share of one flow, in per cent.
    pub share_pct: u32,
}

impl Default for Watch {
    fn default() -> Self {
        Watch {
            full_in_a_row: 0,
            need: 8,
            share_pct: 75,
        }
    }
}

impl Watch {
    /// Whether a batch of `len` packets of `capacity` is full: only then does its busiest
    /// flow matter ([`top_flow`] need not be counted otherwise).
    pub fn is_full(len: usize, capacity: usize) -> bool {
        len >= capacity && capacity > 0
    }

    /// One batch: `len` packets of a batch of `capacity`, of which `top` from its
    /// busiest flow. True while the lane carries an elephant.
    pub fn batch(&mut self, len: usize, capacity: usize, top: usize) -> bool {
        let one_flow = top * 100 >= len * self.share_pct as usize;
        if Self::is_full(len, capacity) && one_flow {
            self.full_in_a_row = self.full_in_a_row.saturating_add(1);
        } else {
            self.full_in_a_row = 0;
        }
        self.full_in_a_row >= self.need
    }
}

/// How many of `n` packets belong to their busiest flow, if one flow has more than half
/// of them (a majority vote, two passes, nothing kept); otherwise a count below half,
/// which no share above 50 per cent passes. `key(i)` is packet `i`'s flow.
pub fn top_flow(n: usize, key: impl Fn(usize) -> FlowKey) -> usize {
    let mut cand = None;
    let mut votes = 0usize;
    for i in 0..n {
        let k = key(i);
        if votes == 0 {
            cand = Some(k);
            votes = 1;
        } else if cand == Some(k) {
            votes += 1;
        } else {
            votes -= 1;
        }
    }
    let Some(c) = cand else { return 0 };
    (0..n).filter(|&i| key(i) == c).count()
}

/// A run of one batch's packets to seal, in send order: packet `i` is slot `slots[i]` of
/// `slab` (`slot` bytes a slot, slot `s` at `s * slot`), its first `lens[i]` bytes (a
/// header, the padded plaintext, a tag).
pub struct Run<'a> {
    /// The batch's slots, end to end (`TxBatch::slots_mut`).
    pub slab: &'a mut [u8],
    /// Bytes a slot.
    pub slot: usize,
    /// The run's slots, in send order.
    pub slots: &'a [u32],
    /// Each one's wire length.
    pub lens: &'a [u32],
}

/// What became of one packet of a run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Outcome {
    /// Sealed with this counter: send it.
    Sealed(u64),
    /// Not sealed, and left as it was: the handle is gone or at its last phase
    /// (`SealRefused::Gone`, `NeedsHandshake`), so give it to the endpoint.
    #[default]
    Endpoint,
    /// Not sealed: refused (by the guard or a block). Drop it.
    Refused,
}

/// What [`seal_run`] or [`seal_split`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Packets sealed.
    pub sealed: usize,
    /// Of those, by helpers from blocks.
    pub by_helpers: usize,
    /// Blocks reserved.
    pub blocks: u32,
    /// The most blocks of the lane out at once in this call.
    pub max_out: u32,
    /// Counters of those blocks left unused: never used again, and counted as sent by
    /// k5-p (`k5p::handle`, rule 4).
    pub burned: u64,
    /// Packets refused.
    pub refused: usize,
    /// Packets to give to the endpoint.
    pub endpoint: usize,
}

impl Report {
    fn tally(&mut self, out: &[Outcome]) {
        for o in out {
            match o {
                Outcome::Sealed(_) => self.sealed += 1,
                Outcome::Refused => self.refused += 1,
                Outcome::Endpoint => self.endpoint += 1,
            }
        }
    }
}

/// The wire packet of slot `s` in `region`, whose first slot is `base`.
fn packet(region: &mut [u8], slot: usize, base: usize, s: u32, len: u32) -> &mut [u8] {
    let at = (s as usize - base) * slot;
    &mut region[at..at + len as usize]
}

/// Seals packets `slots`/`lens` of `region` (whose first slot is `base`) through the
/// guard, in order, into `out`. A refusal that says the handle is done (`Gone`,
/// `NeedsHandshake`) leaves that packet and the rest for the endpoint.
#[allow(clippy::too_many_arguments)]
fn seal_with_guard<P: Provider>(
    guard: &mut TxGuard<'_>,
    p: &P,
    region: &mut [u8],
    slot: usize,
    base: usize,
    slots: &[u32],
    lens: &[u32],
    now_ms: u64,
    out: &mut [Outcome],
) {
    for (i, (&s, &len)) in slots.iter().zip(lens).enumerate() {
        match guard.seal_in_place(p, Class::Ip, packet(region, slot, base, s, len), now_ms) {
            Ok(c) => out[i] = Outcome::Sealed(c),
            Err(SealRefused::Gone | SealRefused::NeedsHandshake) => {
                out[i..].fill(Outcome::Endpoint);
                return;
            }
            Err(SealRefused::NotAllowed | SealRefused::Crypto | SealRefused::BlockSize) => {
                out[i] = Outcome::Refused;
            }
        }
    }
}

/// Seals `run` through `guard` alone, in send order (no helper). `out[i]` is packet
/// `i`'s outcome (`out` at least as long as the run).
pub fn seal_run<P: Provider>(
    guard: &mut TxGuard<'_>,
    p: &P,
    run: Run<'_>,
    now_ms: u64,
    out: &mut [Outcome],
) -> Report {
    let n = run.slots.len();
    let out = &mut out[..n];
    seal_with_guard(
        guard, p, run.slab, run.slot, 0, run.slots, run.lens, now_ms, out,
    );
    let mut r = Report::default();
    r.tally(out);
    r
}

/// One helper's share of a split run.
#[derive(Default)]
struct Part<'a> {
    block: Option<SealBlock>,
    region: &'a mut [u8],
    base: usize,
    slots: &'a [u32],
    lens: &'a [u32],
    out: &'a mut [Outcome],
    slot: usize,
    /// Counters the block had left when the part was done.
    left: u32,
}

impl Part<'_> {
    /// Seals the part from its block, on a helper's thread; a block that refuses
    /// refuses the rest of the part. The block is dropped here, so its key reference
    /// goes as soon as the part is done.
    fn seal<P: Provider>(&mut self, p: &P, now_ms: u64) {
        let Some(mut block) = self.block.take() else {
            return;
        };
        let mut dead = false;
        for (i, (&s, &len)) in self.slots.iter().zip(self.lens).enumerate() {
            if dead {
                self.out[i] = Outcome::Refused;
                continue;
            }
            let pkt = packet(self.region, self.slot, self.base, s, len);
            match block.seal_in_place(p, pkt, now_ms) {
                Ok(c) => self.out[i] = Outcome::Sealed(c),
                Err(
                    BlockError::Gone
                    | BlockError::Expired
                    | BlockError::UsedUp
                    | BlockError::Unpadded
                    | BlockError::Crypto,
                ) => {
                    self.out[i] = Outcome::Refused;
                    dead = true;
                }
            }
        }
        self.left = block.remaining();
    }
}

/// Seals `run` with `helpers` beside the home: one block of counters for each helper's
/// part, reserved in order under `guard`, then the helpers seal their parts while the
/// home seals the last part through `guard` (module documentation). `out[i]` is packet
/// `i`'s outcome.
///
/// The run's slots must rise (so the parts are disjoint stretches of the slab) and the
/// run must give each sealer at least [`MIN_PART`] packets; otherwise, or if no block
/// can be reserved, the home seals it all through the guard ([`seal_run`]). A
/// reservation refused part way leaves the rest of the run to the home.
pub fn seal_split<P: Provider + Sync>(
    helpers: &mut Helpers,
    mut guard: TxGuard<'_>,
    p: &P,
    run: Run<'_>,
    now_ms: u64,
    out: &mut [Outcome],
) -> Report {
    let n = run.slots.len();
    let sealers = helpers.len().min(MAX_HELPERS) + 1;
    let rising = run.slots.windows(2).all(|w| w[0] < w[1]);
    if sealers == 1 || !rising || n < sealers * MIN_PART {
        return seal_run(&mut guard, p, run, now_ms, out);
    }
    // At most a block's worth a helper; the home takes whatever the helpers don't.
    let per = n.div_ceil(sealers).min(BLOCK_MAX as usize);
    // The blocks, in order: helper h's part is positions h * per .. (h + 1) * per.
    let mut blocks: [Option<SealBlock>; MAX_HELPERS] = Default::default();
    let mut reserved = 0;
    for (h, b) in blocks.iter_mut().enumerate().take(sealers - 1) {
        let len = per.min(n - h * per) as u32;
        match guard.reserve(p, Class::Ip, len, now_ms) {
            Ok(block) => {
                *b = Some(block);
                reserved += 1;
            }
            Err(_) => break,
        }
    }
    if reserved == 0 {
        return seal_run(&mut guard, p, run, now_ms, out);
    }
    // The parts' stretches of the slab, in order, each from its first slot to its last;
    // then the home's, from the first position no block covers.
    let Run {
        slab,
        slot,
        slots,
        lens,
    } = run;
    let out = &mut out[..n];
    let mut parts: [Part<'_>; MAX_HELPERS] = Default::default();
    let mut rest: &mut [u8] = slab;
    let mut rest_out: &mut [Outcome] = out;
    let mut base = 0usize;
    for (h, part) in parts.iter_mut().enumerate().take(reserved) {
        let (a, b) = (h * per, ((h + 1) * per).min(n));
        let (first, last) = (slots[a] as usize, slots[b - 1] as usize + 1);
        let (_, r) = std::mem::take(&mut rest).split_at_mut((first - base) * slot);
        let (region, r) = r.split_at_mut((last - first) * slot);
        rest = r;
        base = last;
        let (o, ro) = std::mem::take(&mut rest_out).split_at_mut(b - a);
        rest_out = ro;
        *part = Part {
            block: blocks[h].take(),
            region,
            base: first,
            slots: &slots[a..b],
            lens: &lens[a..b],
            out: o,
            slot,
            left: 0,
        };
    }
    let home_from = reserved * per;
    let home_slots = &slots[home_from..];
    let home_lens = &lens[home_from..];
    let home_first = home_slots[0] as usize;
    let (_, home_region) = rest.split_at_mut((home_first - base) * slot);
    let home_out = rest_out;
    let ho = &mut *home_out;
    let home = move || {
        seal_with_guard(
            &mut guard,
            p,
            home_region,
            slot,
            home_first,
            home_slots,
            home_lens,
            now_ms,
            ho,
        );
        // Contract 2: the guard goes before the home waits for the helpers.
        drop(guard);
    };
    {
        let [p0, p1, p2] = &mut parts;
        let mut f0 = || p0.seal(p, now_ms);
        let mut f1 = || p1.seal(p, now_ms);
        let mut f2 = || p2.seal(p, now_ms);
        let mut jobs: [&mut (dyn FnMut() + Send); MAX_HELPERS] = [&mut f0, &mut f1, &mut f2];
        helpers.run(&mut jobs[..reserved], home);
    }
    let mut r = Report {
        blocks: reserved as u32,
        max_out: reserved as u32,
        ..Report::default()
    };
    for part in &parts[..reserved] {
        r.burned += u64::from(part.left);
        r.by_helpers += part
            .out
            .iter()
            .filter(|o| matches!(o, Outcome::Sealed(_)))
            .count();
        r.tally(&part.out[..]);
    }
    r.tally(home_out);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watch_needs_full_batches_of_one_flow_in_a_row() {
        let mut w = Watch::default();
        for i in 0..7 {
            assert!(!w.batch(512, 512, 500), "batch {i}");
        }
        assert!(w.batch(512, 512, 500), "the eighth full batch of one flow");
        assert!(!w.batch(511, 512, 511), "a batch not full starts over");
        for _ in 0..7 {
            assert!(!w.batch(512, 512, 500));
        }
        assert!(!w.batch(512, 512, 100), "many flows: no elephant");
    }

    fn key(port: u16) -> FlowKey {
        FlowKey {
            sport: port,
            ..FlowKey::UNPARSED
        }
    }

    #[test]
    fn the_top_flow_is_counted_when_it_has_most() {
        let ports = [1u16, 2, 1, 1, 3, 1, 1, 2, 1, 1];
        assert_eq!(top_flow(ports.len(), |i| key(ports[i])), 7);
        assert_eq!(top_flow(0, |_| key(0)), 0);
        // No majority: whatever is counted is at most half.
        let even = [1u16, 2, 3, 4, 1, 2, 3, 4];
        assert!(top_flow(even.len(), |i| key(even[i])) * 2 <= even.len());
    }
}
