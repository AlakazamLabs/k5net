//! One lane of a session, in one direction: sealing and opening transport packets, the
//! key update and the replay window (`spec/k5p-v1.md` §6 and §7).
//!
//! Nothing here reads a clock. Every call that depends on time takes `now_ms`, a count
//! of milliseconds from the caller's continuous clock.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use k5p_crypto::{AeadAlg, CryptoError, Provider, TAG_LEN, Zeroizing};
use zeroize::Zeroize;

use crate::keys::{LaneKey, Secret, lane_key_for, next_lane_secret, transport_nonce};
use crate::wire::{Class, TRANSPORT_HEADER_LEN, TransportHeader};

/// How many counters the replay window covers (§6).
pub const REPLAY_WINDOW: u64 = 8192;
/// A sender leaves a phase after this many packets (§7).
pub const PHASE_MAX_PACKETS: u64 = 1 << 22;
/// A sender leaves a phase this long after the phase's first packet (§7).
pub const PHASE_MAX_MS: u64 = 60_000;
/// A sender that would reach this phase starts a new handshake instead (§7).
pub const PHASE_LIMIT: u16 = 250;
/// The previous key is erased this long after the first packet under the current one
/// (§7).
pub const PREVIOUS_KEY_MS: u64 = 3_000;
/// The previous key is erased after this many packets under the current one (§7).
pub const PREVIOUS_KEY_PACKETS: u64 = 8192;
/// The depth of the forward budget, and its refill per second (§7).
pub const FORWARD_BUDGET: u32 = 16;
/// How many phases beyond the next one the look-ahead covers: `p + 2` to `p + 5` (§7).
pub const LOOK_AHEAD: usize = 4;
/// The most counters one block for a helper core holds: blocks sealed by several helpers
/// reach the wire interleaved, and four of these stay inside the receiver's window of
/// [`REPLAY_WINDOW`].
pub const BLOCK_MAX: u32 = 1024;
/// A block seals nothing this long or more after it was reserved (rule 2).
pub const BLOCK_MS: u64 = 1_000;

/// The sliding replay window of one lane and direction (§6).
///
/// It is over the counter alone and is not reset by a key update. A packet is checked
/// against it only after its tag has verified.
#[derive(Clone)]
pub struct ReplayWindow {
    hi: Option<u64>,
    bits: Box<[u64; (REPLAY_WINDOW / 64) as usize]>,
    /// How many counters it has taken in all.
    total: u64,
    /// The marks, oldest first (`None` after the last one).
    marks: [Option<MarkSlot>; MARKS],
    /// The counter of the oldest mark the window has not yet moved past, or `u64::MAX`:
    /// the one comparison an advancing packet pays.
    watch: u64,
}

/// How many marks a lane keeps: at one every 50 ms, 400 ms of them.
pub const MARKS: usize = 8;

#[derive(Clone, Copy)]
struct MarkSlot {
    counter: u64,
    /// The count at or below `counter`, taken when the window moved past it.
    frozen: Option<u64>,
}

/// A counter that was once the highest accepted on a lane, and how many counters at or
/// below it have been accepted (`k5p-paths-v1.md` §7.3, draft 14: a lane record's
/// `settled` and `count`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    /// The counter that was the highest when the mark was made.
    pub counter: u64,
    /// How many counters at or below it have been accepted.
    pub count: u64,
    /// Whether the window has moved past it (it is more than 8191 below the highest):
    /// nothing at or below it is accepted any more, so `count` can't change.
    pub is_final: bool,
}

/// What one lane and direction has accepted (`k5p-paths-v1.md` §7.3, its lane records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The highest counter accepted, if any.
    pub highest: Option<u64>,
    /// How many counters have been accepted in all (each counter once).
    pub total: u64,
    /// How many of them are above the counter asked about: `None` if none was asked
    /// about, or if it is more than 8191 below `highest` (the window no longer covers
    /// what lies above it). So the count at or below that counter is `total - above`.
    pub above: Option<u64>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// An empty window: nothing received yet.
    pub fn new() -> Self {
        ReplayWindow {
            hi: None,
            bits: Box::new([0u64; (REPLAY_WINDOW / 64) as usize]),
            total: 0,
            marks: [None; MARKS],
            watch: u64::MAX,
        }
    }

    /// Marks the highest counter accepted so far, and returns it: `None` if nothing has
    /// been accepted. A second mark at the same counter adds nothing. With [`MARKS`]
    /// marks held, the oldest goes.
    pub fn mark(&mut self) -> Option<u64> {
        let hi = self.hi?;
        let held = self.marks.iter().flatten().count();
        if held > 0 && self.marks[held - 1].is_some_and(|m| m.counter == hi) {
            return Some(hi);
        }
        let slot = MarkSlot {
            counter: hi,
            frozen: None,
        };
        if held == MARKS {
            self.marks.rotate_left(1);
            self.marks[MARKS - 1] = Some(slot);
        } else {
            self.marks[held] = Some(slot);
        }
        self.set_watch();
        Some(hi)
    }

    /// The marks, oldest first, each with its count as it stands now.
    pub fn marks(&self) -> [Option<Mark>; MARKS] {
        let mut out = [None; MARKS];
        for (o, m) in out.iter_mut().zip(self.marks.iter().flatten()) {
            // A mark not yet frozen is inside the window, so what lies above it is known.
            let count = m.frozen.or_else(|| {
                self.accepted_above(m.counter)
                    .map(|above| self.total - above)
            });
            *o = count.map(|count| Mark {
                counter: m.counter,
                count,
                is_final: m.frozen.is_some(),
            });
        }
        out
    }

    fn set_watch(&mut self) {
        self.watch = self
            .marks
            .iter()
            .flatten()
            .find(|m| m.frozen.is_none())
            .map_or(u64::MAX, |m| m.counter);
    }

    /// The window is about to move to `new_hi`: every mark it then no longer covers gets
    /// its count now, while the window still says what lies above it.
    fn freeze_marks_before(&mut self, new_hi: u64) {
        let mut marks = self.marks;
        for m in marks.iter_mut().flatten() {
            if m.frozen.is_none() && new_hi.saturating_sub(m.counter) >= REPLAY_WINDOW {
                // Still inside the window at this moment, so `above` is known.
                let above = self.accepted_above(m.counter).unwrap_or(0);
                m.frozen = Some(self.total - above);
            }
        }
        self.marks = marks;
        self.set_watch();
    }

    /// What it has accepted, and how many of those counters are above `above` if one is
    /// given (read in one go, so the three agree).
    pub fn accepted(&self, above: Option<u64>) -> Accepted {
        Accepted {
            highest: self.hi,
            total: self.total,
            above: above.and_then(|c| self.accepted_above(c)),
        }
    }

    /// How many counters above `counter` it has accepted: `None` if `counter` is more than
    /// 8191 below the highest.
    pub fn accepted_above(&self, counter: u64) -> Option<u64> {
        let Some(hi) = self.hi else {
            return Some(0);
        };
        if counter >= hi {
            return Some(0);
        }
        // Counters counter + 1 ..= hi, all inside the window.
        let n = hi - counter;
        if n >= REPLAY_WINDOW {
            return None;
        }
        let mut bit = (counter + 1) % REPLAY_WINDOW;
        let (mut left, mut total) = (n, 0u64);
        while left > 0 {
            let (word, off) = ((bit / 64) as usize, bit % 64);
            let take = (64 - off).min(left);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << off
            };
            total += u64::from((self.bits[word] & mask).count_ones());
            left -= take;
            bit = (bit + take) % REPLAY_WINDOW;
        }
        Some(total)
    }

    /// The highest counter accepted so far.
    pub fn highest(&self) -> Option<u64> {
        self.hi
    }

    fn slot(counter: u64) -> (usize, u64) {
        let bit = counter % REPLAY_WINDOW;
        ((bit / 64) as usize, 1u64 << (bit % 64))
    }

    /// Whether `counter` is new: above the window's top, or inside the window and not
    /// yet seen.
    pub fn is_new(&self, counter: u64) -> bool {
        match self.hi {
            None => true,
            Some(hi) if counter > hi => true,
            Some(hi) if hi - counter >= REPLAY_WINDOW => false,
            Some(_) => {
                let (word, mask) = Self::slot(counter);
                self.bits[word] & mask == 0
            }
        }
    }

    /// Records `counter` as received. Returns whether it was new; a counter that was
    /// not new changes nothing.
    pub fn accept(&mut self, counter: u64) -> bool {
        if !self.is_new(counter) {
            return false;
        }
        match self.hi {
            Some(hi) if counter <= hi => {}
            Some(hi) => {
                if counter.saturating_sub(self.watch) >= REPLAY_WINDOW {
                    self.freeze_marks_before(counter);
                }
                // Clear the slots the window moves over.
                let steps = counter - hi;
                if steps >= REPLAY_WINDOW {
                    self.bits.fill(0);
                } else {
                    for c in (hi + 1)..=counter {
                        let (word, mask) = Self::slot(c);
                        self.bits[word] &= !mask;
                    }
                }
                self.hi = Some(counter);
            }
            None => self.hi = Some(counter),
        }
        let (word, mask) = Self::slot(counter);
        self.bits[word] |= mask;
        self.total += 1;
        true
    }
}

/// Why a lane refused to seal a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The lane has reached the last phase a session may use; a new handshake is needed
    /// (§7).
    NeedsHandshake,
    /// The plaintext is not a whole number of 16-byte blocks (§6).
    Unpadded,
    /// The provider refused a derivation.
    Crypto,
}

impl From<CryptoError> for SendError {
    fn from(_: CryptoError) -> Self {
        SendError::Crypto
    }
}

/// The sending side of one lane (§7, "Sender").
///
/// The key of the current phase is shared with the blocks reserved under it
/// ([`reserve`](Self::reserve)); it is wiped when the lane has moved on and the last
/// block holding it is dropped (§7: "the key of phase `p` is erased when the last block
/// handed out under it has been sealed").
pub struct SendLane {
    alg: AeadAlg,
    lane: u8,
    ls: Secret,
    key: Arc<LaneKey>,
    phase: u16,
    next_counter: u64,
    sent_in_phase: u64,
    phase_started_ms: Option<u64>,
    /// Test hook: the phase is spent, as if 60 s had passed (INTEROP.md `HAND PHASE`).
    #[cfg(feature = "test-hooks")]
    spent_by_hand: bool,
}

impl SendLane {
    /// A lane at phase 0 whose first packet will have `first_counter`.
    ///
    /// `first_counter` is 1 for the initiator's lane 0, whose counter 0 is CONF (§4.5),
    /// and 0 for every other lane and direction.
    pub fn new<P: Provider>(
        p: &P,
        alg: AeadAlg,
        lane: u8,
        ls: Secret,
        first_counter: u64,
    ) -> Result<Self, CryptoError> {
        let key = Arc::new(lane_key_for(p, alg, &ls)?);
        Ok(SendLane {
            alg,
            lane,
            ls,
            key,
            phase: 0,
            next_counter: first_counter,
            sent_in_phase: 0,
            phase_started_ms: None,
            #[cfg(feature = "test-hooks")]
            spent_by_hand: false,
        })
    }

    /// Test hook: the lane moves to its next phase at its next packet, as if 60 s had
    /// passed (§7).
    #[cfg(feature = "test-hooks")]
    pub fn spend_phase(&mut self) {
        self.spent_by_hand = true;
    }

    /// Test hook: what the lane holds, in INTEROP.md §3.8's words: its one lane secret
    /// and its current key.
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Vec<String> {
        let (l, p) = (self.lane, self.phase);
        vec![format!("send{l}:ls{p}"), format!("key{l}s:{p}")]
    }

    /// The phase the next packet will be sealed in, unless that packet moves it on.
    pub fn phase(&self) -> u16 {
        self.phase
    }

    /// The counter the next packet will have.
    pub fn next_counter(&self) -> u64 {
        self.next_counter
    }

    /// The key and IV of the current phase, for CONF's tag (§4.5) and for tests.
    pub fn current_key(&self) -> &LaneKey {
        &self.key
    }

    /// How many packets have been sealed (or reserved in blocks) in the current phase.
    pub fn sent_in_phase(&self) -> u64 {
        self.sent_in_phase
    }

    /// The lane's number.
    pub fn lane(&self) -> u8 {
        self.lane
    }

    /// The suite's AEAD.
    pub fn alg(&self) -> AeadAlg {
        self.alg
    }

    /// The current phase's key, shared: what a block holds.
    pub(crate) fn shared_key(&self) -> &Arc<LaneKey> {
        &self.key
    }

    fn phase_is_spent(&self, now_ms: u64) -> bool {
        #[cfg(feature = "test-hooks")]
        if self.spent_by_hand {
            return true;
        }
        self.sent_in_phase >= PHASE_MAX_PACKETS
            || self
                .phase_started_ms
                .is_some_and(|start| now_ms.saturating_sub(start) >= PHASE_MAX_MS)
    }

    /// Moves to the next phase by hand. A running sender never needs this: [`seal`]
    /// moves on by §7's rule. It exists for test vectors.
    ///
    /// [`seal`]: SendLane::seal
    pub fn advance<P: Provider>(&mut self, p: &P) -> Result<(), SendError> {
        if self.phase + 1 >= PHASE_LIMIT {
            return Err(SendError::NeedsHandshake);
        }
        // The old lane secret is replaced, and so erased, at once.
        self.ls = next_lane_secret(p, &self.ls)?;
        // The old phase's key goes when the last block holding it does.
        self.key = Arc::new(lane_key_for(p, self.alg, &self.ls)?);
        self.phase += 1;
        self.sent_in_phase = 0;
        self.phase_started_ms = None;
        #[cfg(feature = "test-hooks")]
        {
            self.spent_by_hand = false;
        }
        Ok(())
    }

    /// Seals one packet into a new vector. `plaintext` must already be padded to a
    /// multiple of 16 bytes (an empty plaintext is a keepalive or an ACK).
    ///
    /// The same as [`seal_in_place`](Self::seal_in_place), which a data path uses.
    pub fn seal<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        probe: bool,
        receiver_index: u32,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, SendError> {
        let mut out = vec![0u8; TRANSPORT_HEADER_LEN + plaintext.len() + TAG_LEN];
        out[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + plaintext.len()]
            .copy_from_slice(plaintext);
        match self.seal_in_place(p, class, probe, receiver_index, &mut out, now_ms) {
            Ok(()) => Ok(out),
            Err(e) => {
                out.zeroize();
                Err(e)
            }
        }
    }

    /// Seals one packet where it lies. `packet` is the whole transport packet: its
    /// first 16 bytes are written with the header, the bytes after them up to the last
    /// 16 hold the plaintext (already padded to a multiple of 16 bytes; none for a
    /// keepalive or an ACK) and are encrypted in place, and the last 16 are written
    /// with the tag. Nothing is allocated.
    ///
    /// The phase moves on first if the current one has carried 2^22 packets or is 60
    /// seconds old; the counter is never reset. On an error `packet` is left as it was.
    pub fn seal_in_place<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        probe: bool,
        receiver_index: u32,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<(), SendError> {
        if packet.len() < TRANSPORT_HEADER_LEN + TAG_LEN
            || !(packet.len() - TRANSPORT_HEADER_LEN - TAG_LEN).is_multiple_of(16)
        {
            return Err(SendError::Unpadded);
        }
        if self.phase_is_spent(now_ms) {
            self.advance(p)?;
        }
        let counter = self.next_counter;
        let header = TransportHeader {
            class,
            probe,
            lane: self.lane,
            phase: (self.phase % 256) as u8,
            receiver_index,
            counter,
        }
        .encode();
        let (head, rest) = packet.split_at_mut(TRANSPORT_HEADER_LEN);
        let (body, tag_out) = rest.split_at_mut(rest.len() - TAG_LEN);
        head.copy_from_slice(&header);
        let nonce = transport_nonce(&self.key.iv, counter);
        let tag = self.key.seal(p, self.alg, &nonce, &header, body)?;
        tag_out.copy_from_slice(&tag);
        self.next_counter += 1;
        self.sent_in_phase += 1;
        self.phase_started_ms.get_or_insert(now_ms);
        Ok(())
    }

    /// Reserves `n` consecutive counters (1 to [`BLOCK_MAX`]) for a block that seals until
    /// `now_ms + BLOCK_MS` (§7, "Helper cores"; the design's section 4, rules 1 to 4).
    ///
    /// If the phase would reach 60 seconds before the block's deadline, or 2^22 packets
    /// inside the block, the phase moves on first, so the block is all one phase and no
    /// packet of a phase is sealed 60 seconds or more after the phase's first. The
    /// counters count as sent: for the 2^22 limit and the phase's start time. A counter
    /// the block leaves unused is never used again.
    pub fn reserve<P: Provider>(
        &mut self,
        p: &P,
        n: u32,
        now_ms: u64,
    ) -> Result<Reserved, SendError> {
        let deadline = now_ms + BLOCK_MS;
        let ends_inside = self
            .phase_started_ms
            .is_some_and(|start| deadline > start + PHASE_MAX_MS);
        if self.phase_is_spent(now_ms)
            || self.sent_in_phase + u64::from(n) > PHASE_MAX_PACKETS
            || ends_inside
        {
            self.advance(p)?;
        }
        let first = self.next_counter;
        self.next_counter += u64::from(n);
        self.sent_in_phase += u64::from(n);
        self.phase_started_ms.get_or_insert(now_ms);
        Ok(Reserved {
            key: Arc::clone(&self.key),
            phase: (self.phase % 256) as u8,
            first,
            deadline_ms: deadline,
        })
    }
}

/// What [`SendLane::reserve`] hands out: the phase's key, shared, its phase byte, the
/// first counter, and the instant from which nothing may be sealed under it.
pub struct Reserved {
    /// The phase's key.
    pub key: Arc<LaneKey>,
    /// The phase byte.
    pub phase: u8,
    /// The first counter of the block.
    pub first: u64,
    /// The block seals nothing at or after this instant.
    pub deadline_ms: u64,
}

/// Why a lane dropped a packet it was asked to open (§6, §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvDrop {
    /// The phase byte is outside `p − 1 … p + 5`, or names a previous key that has been
    /// erased. Dropped before any cryptography.
    Phase,
    /// A packet for a phase beyond the next one whose counter is not above every
    /// counter seen. Dropped before any cryptography.
    Stale,
    /// A packet for a phase beyond the next one, with the forward budget empty.
    /// Dropped before any cryptography.
    Budget,
    /// The tag did not verify. The session counts these (§7, "Limits").
    Auth,
    /// The tag verified and the counter was already seen or is below the window.
    Replay,
    /// The provider refused a derivation.
    Crypto,
}

impl From<CryptoError> for RecvDrop {
    fn from(_: CryptoError) -> Self {
        RecvDrop::Crypto
    }
}

struct Ahead {
    ls: Secret,
    key: LaneKey,
}

/// Which of a receiving lane's keys a packet's phase names.
#[derive(Clone, Copy)]
enum Which {
    Current,
    Previous,
    Next,
    Ahead(usize),
}

/// The receiving side of one lane (§7, "Receiver").
pub struct RecvLane {
    alg: AeadAlg,
    phase: u8,
    current: LaneKey,
    previous: Option<LaneKey>,
    /// The lane secret and key of phase `p + 1`, always held.
    next: Ahead,
    /// Phases `p + 2 … p + 5`, derived the first time one is needed and kept until the
    /// phase moves.
    look_ahead: Option<Vec<Ahead>>,
    window: ReplayWindow,
    /// When the first packet authenticated under the current key, and how many have.
    current_first_ms: Option<u64>,
    current_count: u64,
    /// The forward budget in thousandths of a token.
    budget_milli: u32,
    budget_at_ms: u64,
    /// AEAD attempts made, and how many of them failed on the tag (§7: at most one
    /// attempt a packet; the failure count is touched only when a tag fails).
    aead_attempts: u64,
    tag_failures: u64,
    /// [`previous_erase_at`](Self::previous_erase_at) as the lane last left it, readable
    /// without the lane's lock ([`NO_ERASE_DUE`] when no previous key is held). The lane
    /// writes it wherever the previous key or the current key's first instant changes,
    /// and when it is dropped.
    erase_at: Arc<AtomicU64>,
}

/// What [`RecvLane::erase_signal`] reads when the lane holds no previous key, or is gone.
pub const NO_ERASE_DUE: u64 = u64::MAX;

impl Drop for RecvLane {
    fn drop(&mut self) {
        // An erased lane has no key left to erase by the clock.
        self.erase_at.store(NO_ERASE_DUE, Ordering::Release);
    }
}

impl RecvLane {
    /// A lane at phase 0, from that lane and direction's phase-0 secret.
    pub fn new<P: Provider>(
        p: &P,
        alg: AeadAlg,
        ls: Secret,
        now_ms: u64,
    ) -> Result<Self, CryptoError> {
        let current = lane_key_for(p, alg, &ls)?;
        let next_ls = next_lane_secret(p, &ls)?;
        let next_key = lane_key_for(p, alg, &next_ls)?;
        Ok(RecvLane {
            alg,
            phase: 0,
            current,
            previous: None,
            next: Ahead {
                ls: next_ls,
                key: next_key,
            },
            look_ahead: None,
            window: ReplayWindow::new(),
            current_first_ms: None,
            current_count: 0,
            budget_milli: FORWARD_BUDGET * 1000,
            budget_at_ms: now_ms,
            aead_attempts: 0,
            tag_failures: 0,
            erase_at: Arc::new(AtomicU64::new(NO_ERASE_DUE)),
        })
    }

    /// The instant [`previous_erase_at`](Self::previous_erase_at) gives, kept current by
    /// the lane and read by its owner's timer without taking the lane's lock. The value
    /// is a hint for when to look: the erasure itself is done under the lock, by
    /// [`expire_previous`](Self::expire_previous).
    ///
    /// **A value read is a snapshot.** A packet opened on another thread a moment later
    /// can move the phase and so make an instant where there was none, or an earlier
    /// one; nothing wakes the reader. (Reading under the lane's lock was no different:
    /// a read that finished before that packet's open began was as stale.) So the
    /// reader must not sleep on what it read for longer than the owner's tick: see
    /// contract 1 of [`crate::handle`], which is what erases the key on time.
    pub fn erase_signal(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.erase_at)
    }

    fn publish_erase_at(&self) {
        self.erase_at.store(
            self.previous_erase_at().unwrap_or(NO_ERASE_DUE),
            Ordering::Release,
        );
    }

    /// The current phase, modulo 256.
    pub fn phase(&self) -> u8 {
        self.phase
    }

    /// Whether the previous phase's key is still held.
    pub fn has_previous_key(&self) -> bool {
        self.previous.is_some()
    }

    /// Test hook: what the lane holds, in INTEROP.md §3.8's words: a key for its current
    /// phase, the previous one's while kept, and a lane secret and key for each phase
    /// above (the next, and the look-ahead once derived). `lane` is its number.
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self, lane: u8) -> Vec<String> {
        let p = u32::from(self.phase);
        let mut words = vec![format!("key{lane}r:{p}")];
        if self.previous.is_some() && p > 0 {
            words.push(format!("key{lane}r:{}", p - 1));
        }
        let above = 1 + self.look_ahead.as_ref().map_or(0, Vec::len);
        for q in p + 1..=p + above as u32 {
            words.push(format!("recv{lane}:ls{q}"));
            words.push(format!("key{lane}r:{q}"));
        }
        words
    }

    /// The key and IV of the current phase, for CONF's tag (§4.5) and for tests.
    pub fn current_key(&self) -> &LaneKey {
        &self.current
    }

    /// Records a counter as received without a packet: the responder does this for
    /// counter 0 of lane 0, which CONF used (§4.5).
    pub fn mark_received(&mut self, counter: u64) {
        self.window.accept(counter);
    }

    /// Marks the highest counter accepted so far ([`ReplayWindow::mark`]).
    pub fn mark(&mut self) -> Option<u64> {
        self.window.mark()
    }

    /// The marks, oldest first ([`ReplayWindow::marks`]).
    pub fn marks(&self) -> [Option<Mark>; MARKS] {
        self.window.marks()
    }

    /// The highest counter that has authenticated on the lane.
    pub fn highest(&self) -> Option<u64> {
        self.window.highest()
    }

    /// What the lane has accepted, and how many counters above `above` (see
    /// [`ReplayWindow::accepted`]).
    pub fn accepted(&self, above: Option<u64>) -> Accepted {
        self.window.accepted(above)
    }

    /// The whole tokens the forward budget holds at `now_ms` (§7: at most 16, 16 a
    /// second). Reads only.
    pub fn forward_tokens(&self, now_ms: u64) -> u32 {
        let elapsed = now_ms.saturating_sub(self.budget_at_ms);
        let refill = elapsed.saturating_mul(u64::from(FORWARD_BUDGET));
        let full = u64::from(FORWARD_BUDGET) * 1000;
        ((u64::from(self.budget_milli) + refill).min(full) / 1000) as u32
    }

    /// How many AEAD attempts this lane has made.
    pub fn aead_attempts(&self) -> u64 {
        self.aead_attempts
    }

    /// How many of those attempts failed on the tag.
    pub fn tag_failures(&self) -> u64 {
        self.tag_failures
    }

    fn take_forward_token(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.budget_at_ms);
        self.budget_at_ms = now_ms;
        let refill = elapsed.saturating_mul(u64::from(FORWARD_BUDGET));
        let full = u64::from(FORWARD_BUDGET) * 1000;
        self.budget_milli = (u64::from(self.budget_milli) + refill).min(full) as u32;
        if self.budget_milli >= 1000 {
            self.budget_milli -= 1000;
            true
        } else {
            false
        }
    }

    fn ensure_look_ahead<P: Provider>(&mut self, p: &P) -> Result<(), CryptoError> {
        if self.look_ahead.is_some() {
            return Ok(());
        }
        let mut list = Vec::with_capacity(LOOK_AHEAD);
        let mut ls = next_lane_secret(p, &self.next.ls)?;
        for _ in 0..LOOK_AHEAD {
            let key = lane_key_for(p, self.alg, &ls)?;
            let following = next_lane_secret(p, &ls)?;
            list.push(Ahead { ls, key });
            ls = following;
        }
        self.look_ahead = Some(list);
        Ok(())
    }

    /// One AEAD attempt, in place: on success the plaintext is in `sealed`, before the
    /// tag. On a tag that fails, `sealed` is not to be used.
    fn try_open<P: Provider>(
        p: &P,
        alg: AeadAlg,
        key: &LaneKey,
        header: &TransportHeader,
        aad: &[u8],
        sealed: &mut [u8],
    ) -> Result<usize, RecvDrop> {
        if sealed.len() < TAG_LEN {
            return Err(RecvDrop::Auth);
        }
        let (ct, tag) = sealed.split_at_mut(sealed.len() - TAG_LEN);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| RecvDrop::Auth)?;
        let nonce = transport_nonce(&key.iv, header.counter);
        key.open(p, alg, &nonce, aad, ct, tag)
            .map_err(|_| RecvDrop::Auth)?;
        Ok(ct.len())
    }

    /// The key a packet's phase names, after the checks §7 makes before any cryptography.
    fn key_for<P: Provider>(
        &mut self,
        p: &P,
        header: &TransportHeader,
        now_ms: u64,
    ) -> Result<Which, RecvDrop> {
        let ahead = header.phase.wrapping_sub(self.phase);
        match ahead {
            0 => Ok(Which::Current),
            255 if self.previous.is_some() => Ok(Which::Previous),
            255 => Err(RecvDrop::Phase),
            1 => Ok(Which::Next),
            2..=5 => {
                // A whole phase was lost (§7). Nothing is computed for a packet that
                // could not be new, or when the budget is empty.
                if self.window.highest().is_some_and(|hi| header.counter <= hi) {
                    return Err(RecvDrop::Stale);
                }
                if !self.take_forward_token(now_ms) {
                    return Err(RecvDrop::Budget);
                }
                self.ensure_look_ahead(p)?;
                Ok(Which::Ahead(usize::from(ahead) - 2))
            }
            _ => Err(RecvDrop::Phase),
        }
    }

    fn key_of(&self, which: Which) -> Option<&LaneKey> {
        match which {
            Which::Current => Some(&self.current),
            Which::Previous => self.previous.as_ref(),
            Which::Next => Some(&self.next.key),
            Which::Ahead(i) => self
                .look_ahead
                .as_ref()
                .and_then(|l| l.get(i))
                .map(|a| &a.key),
        }
    }

    /// Opens one packet of this lane into a new vector. `aad` is the packet's first 16
    /// bytes as they arrived and `sealed` everything after them.
    ///
    /// The same as [`open_in_place`](Self::open_in_place), which a data path uses.
    pub fn open<P: Provider>(
        &mut self,
        p: &P,
        header: &TransportHeader,
        aad: &[u8],
        sealed: &[u8],
        now_ms: u64,
    ) -> Result<Zeroizing<Vec<u8>>, RecvDrop> {
        let mut plain = Zeroizing::new(sealed.to_vec());
        let len = self.open_in_place(p, header, aad, &mut plain, now_ms)?;
        plain.truncate(len);
        Ok(plain)
    }

    /// Opens one packet of this lane where it lies. `aad` is the packet's first 16
    /// bytes as they arrived and `sealed` everything after them: on success the
    /// plaintext is the first bytes of `sealed`, and its length is returned. Nothing is
    /// allocated unless a whole phase was lost and the look-ahead has to be derived.
    ///
    /// The order is the specification's: the phase decides the key before any
    /// cryptography; one AEAD attempt is made; the replay window is consulted only
    /// after the tag has verified; and only a packet that passes both moves the phase.
    ///
    /// On an error `sealed` holds nothing to use: untouched if no attempt was made,
    /// whatever the provider left if the tag failed, and zeros if the packet was a
    /// replay. On success the plaintext stays in the caller's buffer, and erasing it
    /// when done is the caller's to do.
    pub fn open_in_place<P: Provider>(
        &mut self,
        p: &P,
        header: &TransportHeader,
        aad: &[u8],
        sealed: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, RecvDrop> {
        self.open_unless(p, header, aad, sealed, now_ms, |_| false)
            .map(|len| len.unwrap_or(0))
    }

    /// [`open_in_place`](Self::open_in_place), except that a packet whose tag verifies
    /// and whose plaintext `hand_back` picks is put back as it arrived and not taken:
    /// it is sealed again in place under the same key and nonce (which gives the same
    /// bytes), and neither the replay window, nor the phase, nor the count of packets
    /// under the current key changes. `Ok(None)` then. What it did cost is kept: the
    /// AEAD attempt is counted, and a forward-budget token, if one was taken, stays
    /// spent.
    ///
    /// A lane handle uses it for lane 0, whose control frames are the endpoint's and
    /// can only be told apart from IP packets after decryption (design section 3.4,
    /// contract 4).
    pub(crate) fn open_unless<P: Provider>(
        &mut self,
        p: &P,
        header: &TransportHeader,
        aad: &[u8],
        sealed: &mut [u8],
        now_ms: u64,
        hand_back: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<usize>, RecvDrop> {
        self.expire_previous(now_ms);
        let ahead = header.phase.wrapping_sub(self.phase);
        let which = self.key_for(p, header, now_ms)?;
        let tried = match self.key_of(which) {
            Some(key) => Self::try_open(p, self.alg, key, header, aad, sealed),
            None => Err(RecvDrop::Crypto),
        };
        // One attempt was made, whatever came of it; a tag that failed is counted.
        self.aead_attempts += 1;
        let len = match tried {
            Ok(len) => len,
            Err(e) => {
                if e == RecvDrop::Auth {
                    self.tag_failures += 1;
                }
                hook!(ahead_failed(matches!(which, Which::Ahead(_))));
                return Err(e);
            }
        };
        if hand_back(&sealed[..len]) {
            let key = self.key_of(which).ok_or(RecvDrop::Crypto)?;
            let nonce = transport_nonce(&key.iv, header.counter);
            let (body, tag) = sealed.split_at_mut(len);
            let again = match key.seal(p, self.alg, &nonce, aad, body) {
                Ok(tag) => tag,
                Err(_) => {
                    // Not put back: nothing opened is left where it lay.
                    body.zeroize();
                    return Err(RecvDrop::Crypto);
                }
            };
            debug_assert_eq!(&again[..], &tag[..TAG_LEN], "the same key and nonce");
            tag[..TAG_LEN].copy_from_slice(&again);
            return Ok(None);
        }
        if !self.window.accept(header.counter) {
            sealed[..len].zeroize();
            return Err(RecvDrop::Replay);
        }
        match ahead {
            0 => self.note_current_packet(now_ms),
            1..=5 => {
                if let Err(e) = self.move_to(p, ahead) {
                    sealed[..len].zeroize();
                    return Err(e);
                }
                self.note_current_packet(now_ms);
            }
            _ => {}
        }
        Ok(Some(len))
    }

    /// When the previous key is due to be erased by the clock: 3 seconds after the
    /// first packet authenticated under the current one (§7). `None` when no previous
    /// key is held. The owner of the lane has a timer for this instant and calls
    /// [`expire_previous`](Self::expire_previous) then, so that the key leaves memory on
    /// time even when nothing arrives.
    pub fn previous_erase_at(&self) -> Option<u64> {
        self.previous.as_ref()?;
        self.current_first_ms.map(|first| first + PREVIOUS_KEY_MS)
    }

    /// §7: the previous key is erased 3 seconds after the first packet authenticated
    /// under the current one, whatever arrives or doesn't in between. Called by the
    /// owner's timer, and before any packet is looked at, so a late packet of the
    /// previous phase finds no key.
    pub fn expire_previous(&mut self, now_ms: u64) {
        if self.previous.is_some()
            && self
                .current_first_ms
                .is_some_and(|first| now_ms.saturating_sub(first) >= PREVIOUS_KEY_MS)
        {
            self.previous = None;
            self.publish_erase_at();
        }
    }

    fn note_current_packet(&mut self, now_ms: u64) {
        let first = *self.current_first_ms.get_or_insert(now_ms);
        self.current_count += 1;
        if self.previous.is_some()
            && (now_ms.saturating_sub(first) >= PREVIOUS_KEY_MS
                || self.current_count >= PREVIOUS_KEY_PACKETS)
        {
            self.previous = None;
        }
        // Only while a previous key is held does anything here move the instant.
        if self.previous.is_some() || self.erase_at.load(Ordering::Relaxed) != NO_ERASE_DUE {
            self.publish_erase_at();
        }
    }

    /// Makes phase `p + ahead` current. The phase below it becomes previous and
    /// everything older is erased.
    fn move_to<P: Provider>(&mut self, p: &P, ahead: u8) -> Result<(), RecvDrop> {
        let alg = self.alg;
        let fresh_next = |p: &P, ls: &Secret| -> Result<Ahead, CryptoError> {
            let next_ls = next_lane_secret(p, ls)?;
            let key = lane_key_for(p, alg, &next_ls)?;
            Ok(Ahead { ls: next_ls, key })
        };
        if ahead == 1 {
            let new_next = fresh_next(p, &self.next.ls)?;
            let became_current = core::mem::replace(&mut self.next, new_next);
            let old_current = core::mem::replace(&mut self.current, became_current.key);
            self.previous = Some(old_current);
        } else {
            let mut list = self.look_ahead.take().ok_or(RecvDrop::Crypto)?;
            let at = usize::from(ahead) - 2;
            // The phase below the new one: the old `next` for `p + 2`, else the entry
            // before it in the look-ahead.
            let new_next = fresh_next(p, &list[at].ls)?;
            let chosen = list.swap_remove(at);
            let below = if at == 0 {
                core::mem::replace(&mut self.next, new_next).key
            } else {
                let b = list.swap_remove(at - 1);
                self.next = new_next;
                b.key
            };
            self.current = chosen.key;
            self.previous = Some(below);
        }
        self.look_ahead = None;
        self.phase = self.phase.wrapping_add(ahead);
        self.current_first_ms = None;
        self.current_count = 0;
        self.publish_erase_at();
        Ok(())
    }
}
