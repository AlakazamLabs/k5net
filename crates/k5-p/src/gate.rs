//! The real gate: the duplicate filter, the budgets and the load rule
//! (`spec/k5p-v1.md` §4.6, and §4.1 steps 4 and 7).
//!
//! The responder asks it twice for each INIT: before any public-key work, and once the
//! principal is known. It decides; it does no cryptography and sees no key.
//!
//! What it guarantees is the specification's LK2: a recorded INIT, replayed from
//! anywhere, spends nothing of anyone's for as long as its entry is remembered; a
//! principal's budgets are spent only by INITs made with that principal's key; and no
//! table being full turns a real peer away.

use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::fragments::AddressKeys;
use crate::responder::{After, Before, Gate, InitFacts, Source};

/// How long an `E_i` is remembered: the longest a `mac2` stays valid.
pub const FILTER_MS: u64 = 240_000;
/// The most entries the filter holds for one principal.
pub const FILTER_PER_PRINCIPAL: usize = 64;
/// How many times an INIT is answered for its first source, the first answer included.
pub const ANSWERS_FIRST: u8 = 8;
/// How many times it is answered for all other sources together.
pub const ANSWERS_OTHER: u8 = 8;
/// The most buckets one level of the source budget holds.
pub const SOURCE_BUCKETS: usize = 65_536;
/// The most (principal, address) buckets of the verified budget.
pub const VERIFIED_TOTAL: usize = 4_096;
/// The most verified buckets of one principal.
pub const VERIFIED_PER_PRINCIPAL: usize = 8;
/// The handshake queue length above which the responder is under load.
pub const LOAD_QUEUE: usize = 64;
/// How long "under load" lasts after its cause has gone.
pub const LOAD_HOLD_MS: u64 = 2_000;
/// `LOAD_RATE` until a measurement replaces it: INITs a second.
pub const LOAD_RATE_DEFAULT: u32 = 1_000;

/// The gate's bounds. The specification's values are [`Limits::SPEC`]; a real gate
/// always has those. Other values exist only so that a test can run the gate at the
/// small bounds an exhaustive check can cover (the `test-hooks` feature).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Filter entries per principal.
    pub filter_per_principal: usize,
    /// Answers for an entry's first source, the first answer included.
    pub answers_first: u8,
    /// Answers for all other sources together.
    pub answers_other: u8,
    /// The depth of each of a principal's two budgets, and how many tokens it gains a
    /// second.
    pub principal_depth: u32,
    /// The same for the three lower levels of the source budget: address, prefix, IPv6 /32.
    pub source_depths: [u32; 3],
}

impl Limits {
    /// The specification's bounds (§4.6).
    pub const SPEC: Limits = Limits {
        filter_per_principal: FILTER_PER_PRINCIPAL,
        answers_first: ANSWERS_FIRST,
        answers_other: ANSWERS_OTHER,
        principal_depth: 5,
        source_depths: [20, 80, 320],
    };
}

/// A token bucket. Tokens are counted in thousandths.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    milli: u64,
    at_ms: u64,
}

/// A bucket's depth and how many tokens it gains a second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rate {
    depth: u32,
    per_second: u32,
}

impl Rate {
    fn full(self) -> u64 {
        u64::from(self.depth) * 1_000
    }

    /// The first instant at which `bucket` is full again: it gains `per_second`
    /// thousandths a millisecond. `None` if it never refills.
    fn full_at(self, bucket: &Bucket) -> Option<u64> {
        let missing = self.full().saturating_sub(bucket.milli);
        if missing == 0 {
            return Some(bucket.at_ms);
        }
        let per_ms = u64::from(self.per_second);
        if per_ms == 0 {
            return None;
        }
        Some(bucket.at_ms.saturating_add(missing.div_ceil(per_ms)))
    }

    /// What `bucket` holds at `now_ms`, in thousandths; a missing bucket is full.
    fn level(self, bucket: Option<&Bucket>, now_ms: u64) -> u64 {
        match bucket {
            None => self.full(),
            Some(b) => {
                let gained = now_ms
                    .saturating_sub(b.at_ms)
                    .saturating_mul(u64::from(self.per_second));
                self.full().min(b.milli.saturating_add(gained))
            }
        }
    }
}

/// One level of the source budget.
///
/// Beside the buckets, every bucket that refills is indexed by the instant it is full
/// again, so a full bucket is found, and every full bucket forgotten, without a scan.
struct Level {
    rate: Rate,
    buckets: HashMap<[u8; 16], Bucket>,
    /// (the instant it is full again, the key) of every bucket that refills.
    full_at: BTreeSet<(u64, [u8; 16])>,
}

impl Level {
    fn new(depth: u32, per_second: u32) -> Self {
        Level {
            rate: Rate { depth, per_second },
            buckets: HashMap::new(),
            full_at: BTreeSet::new(),
        }
    }

    fn tokens(&self, key: &[u8; 16], now_ms: u64) -> u64 {
        self.rate.level(self.buckets.get(key), now_ms)
    }

    /// A bucket that is full at `now_ms`, if the table holds one.
    fn a_full_one(&self, now_ms: u64) -> Option<[u8; 16]> {
        self.full_at
            .first()
            .filter(|(at, _)| *at <= now_ms)
            .map(|(_, k)| *k)
    }

    fn remove(&mut self, key: &[u8; 16]) {
        if let Some(b) = self.buckets.remove(key)
            && let Some(at) = self.rate.full_at(&b)
        {
            self.full_at.remove(&(at, *key));
        }
    }

    /// Whether one token can be taken for `key`: it has one, and if it needs a new
    /// bucket there is room, or a full bucket to forget in its place.
    fn can_take(&self, key: &[u8; 16], now_ms: u64) -> bool {
        if self.tokens(key, now_ms) < 1_000 {
            return false;
        }
        self.buckets.contains_key(key)
            || self.buckets.len() < SOURCE_BUCKETS
            || self.a_full_one(now_ms).is_some()
    }

    fn take(&mut self, key: &[u8; 16], now_ms: u64) {
        let left = self.tokens(key, now_ms).saturating_sub(1_000);
        if !self.buckets.contains_key(key) && self.buckets.len() >= SOURCE_BUCKETS {
            // A full bucket is the same as no bucket: forget one to make room.
            if let Some(k) = self.a_full_one(now_ms) {
                self.remove(&k);
            }
        }
        self.remove(key);
        let bucket = Bucket {
            milli: left,
            at_ms: now_ms,
        };
        if let Some(at) = self.rate.full_at(&bucket) {
            self.full_at.insert((at, *key));
        }
        self.buckets.insert(*key, bucket);
    }

    /// The first instant a bucket of this level is full again.
    fn next_full(&self) -> Option<u64> {
        self.full_at.first().map(|(at, _)| *at)
    }

    /// Forgets every bucket that is full again, the oldest first: each costs one step
    /// of the index, and a bucket that is not full is never looked at.
    fn forget_full(&mut self, now_ms: u64) {
        while let Some(k) = self.a_full_one(now_ms) {
            self.remove(&k);
        }
    }
}

/// The keys an address has at each level of the source budget, from the top down.
fn source_keys(addr: &[u8; 16]) -> [Option<[u8; 16]>; 4] {
    let keys = AddressKeys::of(addr);
    let is_v4 = addr[..10] == [0u8; 10] && addr[10] == 0xff && addr[11] == 0xff;
    let v6_32 = (!is_v4).then(|| {
        let mut k = *addr;
        k[4..].fill(0);
        k
    });
    [Some([0u8; 16]), v6_32, Some(keys.prefix), Some(keys.source)]
}

/// The source budget: four levels, each a table of buckets (§4.6).
///
/// An INIT needs a token at every level its address falls in, and takes one from each
/// or from none. Levels are checked from the top down, and a bucket is made at a level
/// only after every level above it has paid.
pub struct SourceBudget {
    /// Everything; IPv6 /32; IPv4 /24 or IPv6 /48; IPv4 /32 or IPv6 /64.
    levels: [Level; 4],
}

impl SourceBudget {
    /// A budget whose top level allows `load_rate` INITs a second.
    pub fn new(load_rate: u32) -> Self {
        Self::with_depths(load_rate, Limits::SPEC.source_depths)
    }

    /// Each level gains half its depth a second, as in the specification's table; the top
    /// level's depth and refill are both `load_rate`.
    fn with_depths(load_rate: u32, depths: [u32; 3]) -> Self {
        SourceBudget {
            levels: [
                Level::new(load_rate, load_rate),
                Level::new(depths[2], depths[2] / 2),
                Level::new(depths[1], depths[1] / 2),
                Level::new(depths[0], depths[0] / 2),
            ],
        }
    }

    /// Takes one token at every level for `addr`, or none. Returns whether it did.
    pub fn take(&mut self, addr: &[u8; 16], now_ms: u64) -> bool {
        let keys = source_keys(addr);
        for (level, key) in self.levels.iter().zip(&keys) {
            if let Some(key) = key
                && !level.can_take(key, now_ms)
            {
                return false;
            }
        }
        for (level, key) in self.levels.iter_mut().zip(&keys) {
            if let Some(key) = key {
                level.take(key, now_ms);
            }
        }
        true
    }

    /// The tokens `addr` has at each level it falls in, from the top down: everything,
    /// IPv6 /32 (absent for IPv4), the prefix, the address.
    pub fn tokens(&self, addr: &[u8; 16], now_ms: u64) -> [Option<f64>; 4] {
        let keys = source_keys(addr);
        let mut out = [None; 4];
        for (i, (level, key)) in self.levels.iter().zip(&keys).enumerate() {
            out[i] = key
                .as_ref()
                .map(|k| level.tokens(k, now_ms) as f64 / 1_000.0);
        }
        out
    }

    /// How many buckets each level holds, from the top down.
    pub fn buckets(&self) -> [usize; 4] {
        [
            self.levels[0].buckets.len(),
            self.levels[1].buckets.len(),
            self.levels[2].buckets.len(),
            self.levels[3].buckets.len(),
        ]
    }

    /// The first instant a bucket of any level is full again: when
    /// [`SourceBudget::forget_full`] next has one to forget.
    pub fn next_full(&self) -> Option<u64> {
        self.levels.iter().filter_map(Level::next_full).min()
    }

    /// Forgets every bucket that is full again. A full bucket is the same as no bucket,
    /// so this changes nothing but the memory used.
    pub fn forget_full(&mut self, now_ms: u64) {
        for level in &mut self.levels {
            level.forget_full(now_ms);
        }
    }
}

struct Entry {
    digest: [u8; 16],
    principal: [u8; 16],
    first: Source,
    first_answers: u8,
    other_answers: u8,
    at_ms: u64,
}

struct Verified {
    bucket: Bucket,
    used_ms: u64,
}

/// What the gate has done, for status pages and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GateCounters {
    /// INITs that went on to public-key work (step 5), repeats included.
    pub opened: u64,
    /// Repeats that went on to step 5.
    pub repeats_opened: u64,
    /// Repeats dropped at step 4: the answers owed to their source were used up.
    pub repeats_dropped: u64,
    /// Cookie replies ordered at step 4 (under load, no valid `mac2`).
    pub cookie_replies_load: u64,
    /// INITs dropped at step 4 by the source budget.
    pub source_drops: u64,
    /// INITs dropped at step 7 because the filter holds their `E_i` with other bytes.
    pub reused_ephemeral_drops: u64,
    /// INITs dropped at step 7 by the verified budget.
    pub verified_drops: u64,
    /// Cookie replies ordered at step 7 (the unverified budget was empty).
    pub cookie_replies_unverified: u64,
}

/// The gate of §4.6.
pub struct RealGate {
    limits: Limits,
    load_rate: u32,
    source: SourceBudget,
    entries: HashMap<[u8; 32], Entry>,
    /// Each principal's `E_i` values, oldest first.
    per_principal: HashMap<[u8; 16], VecDeque<[u8; 32]>>,
    /// Every `E_i` in the order it was entered, with the time: for expiry and the total.
    order: VecDeque<(u64, [u8; 32])>,
    unverified: HashMap<[u8; 16], Bucket>,
    verified: HashMap<([u8; 16], [u8; 16]), Verified>,
    queue_len: usize,
    /// When each INIT of the last second passed step 4.
    passed: VecDeque<u64>,
    load_until_ms: u64,
    counters: GateCounters,
}

impl RealGate {
    /// A gate with `LOAD_RATE` at its default.
    pub fn new() -> Self {
        Self::with_load_rate(LOAD_RATE_DEFAULT)
    }

    /// A gate with a measured `LOAD_RATE`: half of the INIT rate one core handles.
    pub fn with_load_rate(load_rate: u32) -> Self {
        Self::build(load_rate, Limits::SPEC)
    }

    /// A gate with other bounds than the specification's. **For tests only:** it exists
    /// under the `test-hooks` feature, so that the gate can be run at the small bounds
    /// an exhaustive check covers.
    #[cfg(feature = "test-hooks")]
    pub fn with_limits(load_rate: u32, limits: Limits) -> Self {
        Self::build(load_rate, limits)
    }

    fn build(load_rate: u32, limits: Limits) -> Self {
        RealGate {
            limits,
            load_rate,
            source: SourceBudget::with_depths(load_rate, limits.source_depths),
            entries: HashMap::new(),
            per_principal: HashMap::new(),
            order: VecDeque::new(),
            unverified: HashMap::new(),
            verified: HashMap::new(),
            queue_len: 0,
            passed: VecDeque::new(),
            load_until_ms: 0,
            counters: GateCounters::default(),
        }
    }

    /// Each of a principal's two budgets: as deep as it gains tokens a second.
    fn principal_rate(&self) -> Rate {
        Rate {
            depth: self.limits.principal_depth,
            per_second: self.limits.principal_depth,
        }
    }

    /// Says how many INITs wait in the caller's handshake queue.
    pub fn set_queue_len(&mut self, len: usize) {
        self.queue_len = len;
    }

    /// What the gate has done so far.
    pub fn counters(&self) -> GateCounters {
        self.counters
    }

    /// How many `E_i` values the filter remembers.
    pub fn filter_len(&self) -> usize {
        self.entries.len()
    }

    /// How many `E_i` values the filter remembers for one principal.
    pub fn filter_len_for(&self, principal: &[u8; 16]) -> usize {
        self.per_principal.get(principal).map_or(0, VecDeque::len)
    }

    /// How many times of passing step 4 are kept for the load rule: what that queue's
    /// memory grows with. For tests and status.
    pub fn passed_len(&self) -> usize {
        self.passed.len()
    }

    /// The source budget, to read its tokens and table sizes.
    pub fn source(&self) -> &SourceBudget {
        &self.source
    }

    /// The tokens of a principal's unverified budget.
    pub fn unverified_tokens(&self, principal: &[u8; 16], now_ms: u64) -> f64 {
        self.principal_rate()
            .level(self.unverified.get(principal), now_ms) as f64
            / 1_000.0
    }

    /// The tokens of the verified budget of a principal at a source address.
    pub fn verified_tokens(&self, principal: &[u8; 16], addr: &[u8; 16], now_ms: u64) -> f64 {
        let key = (*principal, AddressKeys::of(addr).source);
        self.principal_rate()
            .level(self.verified.get(&key).map(|v| &v.bucket), now_ms) as f64
            / 1_000.0
    }

    /// Whether the responder is under load at `now_ms`: more than 64 INITs waiting, or
    /// more than `LOAD_RATE` passed step 4 in the last second, and for 2 seconds after.
    pub fn under_load(&mut self, now_ms: u64) -> bool {
        self.drop_old_passes(now_ms);
        if self.queue_len > LOAD_QUEUE || self.passed.len() > self.load_rate as usize {
            self.load_until_ms = now_ms + LOAD_HOLD_MS;
        }
        now_ms < self.load_until_ms
    }

    fn forget(&mut self, e_i: &[u8; 32]) {
        if let Some(entry) = self.entries.remove(e_i)
            && let Some(list) = self.per_principal.get_mut(&entry.principal)
        {
            list.retain(|e| e != e_i);
            if list.is_empty() {
                self.per_principal.remove(&entry.principal);
            }
        }
    }

    /// Forgets what is 240 seconds old.
    fn expire_filter(&mut self, now_ms: u64) {
        while let Some(&(at, e_i)) = self.order.front() {
            if now_ms.saturating_sub(at) < FILTER_MS {
                break;
            }
            self.order.pop_front();
            // The entry may have been pushed out and the E_i entered again since.
            if self.entries.get(&e_i).is_some_and(|e| e.at_ms == at) {
                self.forget(&e_i);
            }
        }
    }

    /// Keeps the time of an INIT that passed step 4, for the load rule.
    ///
    /// The rule asks only whether more than `LOAD_RATE` passed in the last second, so
    /// the newest `LOAD_RATE + 1` times answer it exactly (on a clock that never goes
    /// back): more than `LOAD_RATE` passed in the second before `now` exactly when the
    /// oldest of the newest `LOAD_RATE + 1` did. Times a second old go now too. The
    /// queue's length is bounded here, whatever arrives and whether or not anything
    /// asks [`RealGate::under_load`].
    fn passed_step_4(&mut self, now_ms: u64) {
        self.drop_old_passes(now_ms);
        if self.passed.len() > self.load_rate as usize {
            self.passed.pop_front();
        }
        self.passed.push_back(now_ms);
        self.counters.opened += 1;
    }

    fn drop_old_passes(&mut self, now_ms: u64) {
        while self
            .passed
            .front()
            .is_some_and(|t| now_ms.saturating_sub(*t) >= 1_000)
        {
            self.passed.pop_front();
        }
    }

    fn take_verified(&mut self, principal: &[u8; 16], addr: &[u8; 16], now_ms: u64) -> bool {
        let key = (*principal, AddressKeys::of(addr).source);
        let level = self
            .principal_rate()
            .level(self.verified.get(&key).map(|v| &v.bucket), now_ms);
        if level < 1_000 {
            return false;
        }
        if !self.verified.contains_key(&key) {
            // New entries are full; the least recently used makes room, first among
            // this principal's own, then among all.
            let mine: Vec<_> = self
                .verified
                .iter()
                .filter(|(k, _)| &k.0 == principal)
                .map(|(k, v)| (*k, v.used_ms))
                .collect();
            if mine.len() >= VERIFIED_PER_PRINCIPAL
                && let Some((oldest, _)) = mine.iter().min_by_key(|(_, used)| *used)
            {
                self.verified.remove(oldest);
            }
            if self.verified.len() >= VERIFIED_TOTAL
                && let Some(oldest) = self
                    .verified
                    .iter()
                    .min_by_key(|(_, v)| v.used_ms)
                    .map(|(k, _)| *k)
            {
                self.verified.remove(&oldest);
            }
        }
        self.verified.insert(
            key,
            Verified {
                bucket: Bucket {
                    milli: level - 1_000,
                    at_ms: now_ms,
                },
                used_ms: now_ms,
            },
        );
        true
    }

    fn take_unverified(&mut self, principal: &[u8; 16], now_ms: u64) -> bool {
        let level = self
            .principal_rate()
            .level(self.unverified.get(principal), now_ms);
        if level < 1_000 {
            return false;
        }
        self.unverified.insert(
            *principal,
            Bucket {
                milli: level - 1_000,
                at_ms: now_ms,
            },
        );
        true
    }

    fn enter(&mut self, facts: &InitFacts, principal: &[u8; 16], now_ms: u64) {
        // The oldest of THIS principal is evicted at its 64. There is no other limit: an
        // entry never leaves for another principal's INIT (§4.6, §11 LK2).
        if self.filter_len_for(principal) >= self.limits.filter_per_principal
            && let Some(oldest) = self
                .per_principal
                .get(principal)
                .and_then(|l| l.front().copied())
        {
            self.forget(&oldest);
        }
        self.entries.insert(
            facts.e_i,
            Entry {
                digest: facts.digest,
                principal: *principal,
                first: facts.source,
                // The answer about to be sent is the first source's first.
                first_answers: 1,
                other_answers: 0,
                at_ms: now_ms,
            },
        );
        self.per_principal
            .entry(*principal)
            .or_default()
            .push_back(facts.e_i);
        self.order.push_back((now_ms, facts.e_i));
    }
}

impl Default for RealGate {
    fn default() -> Self {
        Self::new()
    }
}

impl Gate for RealGate {
    /// The filter's 240 seconds, the source budget's full buckets (§4.6: forgotten the
    /// moment they are full again; the endpoint's timer is that moment here), and the
    /// load rule's times a second old.
    fn expire(&mut self, now_ms: u64) {
        self.expire_filter(now_ms);
        self.source.forget_full(now_ms);
        self.drop_old_passes(now_ms);
    }

    /// The first instant a source bucket is full again (§4.6: "forgotten the moment it is
    /// full again"), and the filter's oldest entry's 240 seconds. The load rule's times
    /// have none: their queue is bounded by the code, and any tick drops the old ones.
    fn next_deadline(&self) -> Option<u64> {
        let filter = self
            .order
            .front()
            .map(|(at, _)| at.saturating_add(FILTER_MS));
        [self.source.next_full(), filter]
            .into_iter()
            .flatten()
            .min()
    }

    fn before(&mut self, facts: &InitFacts, now_ms: u64) -> Before {
        self.expire_filter(now_ms);
        let limits = self.limits;
        if let Some(entry) = self.entries.get(&facts.e_i)
            && entry.digest == facts.digest
        {
            // A repeat: no budget of any kind is charged. It goes on if the answers
            // owed to its source aren't used up, and is dropped here if they are.
            let owed = if entry.first == facts.source {
                entry.first_answers < limits.answers_first
            } else {
                entry.other_answers < limits.answers_other
            };
            if !owed {
                self.counters.repeats_dropped += 1;
                return Before::Drop;
            }
            self.counters.repeats_opened += 1;
            self.passed_step_4(now_ms);
            return Before::Open { repeat: true };
        }
        // A new E_i, or a remembered one with other bytes (which is not a repeat of
        // anything): the load rule and the source budget, like any new INIT.
        if !facts.mac2_ok {
            if self.under_load(now_ms) {
                self.counters.cookie_replies_load += 1;
                return Before::CookieReply;
            }
        } else if !self.source.take(&facts.source.addr, now_ms) {
            self.counters.source_drops += 1;
            return Before::Drop;
        }
        self.passed_step_4(now_ms);
        Before::Open { repeat: false }
    }

    fn after(
        &mut self,
        facts: &InitFacts,
        principal: &[u8; 16],
        repeat: bool,
        now_ms: u64,
    ) -> After {
        if let Some(entry) = self.entries.get_mut(&facts.e_i) {
            if repeat && entry.digest == facts.digest {
                // Nothing is charged: count the answer for its source.
                if entry.first == facts.source {
                    entry.first_answers = entry.first_answers.saturating_add(1);
                } else {
                    entry.other_answers = entry.other_answers.saturating_add(1);
                }
                return After::Answer;
            }
            // The filter holds this E_i with other bytes: an honest peer never sends
            // two different INITs with one ephemeral key.
            self.counters.reused_ephemeral_drops += 1;
            return After::Drop;
        }
        if facts.mac2_ok {
            if !self.take_verified(principal, &facts.source.addr, now_ms) {
                self.counters.verified_drops += 1;
                return After::Drop;
            }
        } else if !self.take_unverified(principal, now_ms) {
            self.counters.cookie_replies_unverified += 1;
            return After::CookieReply;
        }
        self.enter(facts, principal, now_ms);
        After::Answer
    }
}
