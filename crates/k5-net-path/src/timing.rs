//! The numbers of `spec/k5p-paths-v1.md`, and the two pieces of arithmetic on them: the
//! probing schedule (§3) and the round-trip estimator (§6). Every time is in
//! milliseconds of the caller's continuous clock.

/// A request is outstanding this long (§2).
pub const OUTSTANDING_MS: u64 = 3_000;
/// The `rto` of a path with no measurement yet (§4).
pub const RTO_INITIAL_MS: u64 = 500;
/// `rto`'s floor (§6).
pub const RTO_MIN_MS: u64 = 25;
/// `rto`'s ceiling (§6).
pub const RTO_MAX_MS: u64 = 3_000;
/// The gap between a Suspect path's requests is `rto / 2`, and at least this (§4).
pub const SUSPECT_GAP_MIN_MS: u64 = 50;
/// A Suspect path goes back to Probing after `max(3 rto, this)` (§4).
pub const SUSPECT_FOR_MIN_MS: u64 = 1_000;
/// A direct path silent this long is not trusted alone to carry data (§4, §6).
pub const SILENT_MS: u64 = 30_000;
/// A session has traffic if an IP packet crossed it within this (§6).
pub const TRAFFIC_MS: u64 = 60_000;
/// Every Validated path is measured this often while there is traffic (§6).
pub const MEASURE_MS: u64 = 5_000;
/// The path in use is probed this often if nothing authenticated on it meanwhile (§6).
pub const IN_USE_MS: u64 = 1_000;
/// A path that needs keepalives gets one when nothing was sent on it for this (§6).
pub const KEEPALIVE_MS: u64 = 25_000;
/// The budget's window (§3).
pub const BUDGET_WINDOW_MS: u64 = 60_000;
/// Requests to one IP in any window, for the whole machine (§3).
pub const BUDGET_REQUESTS: usize = 64;
/// A list is sent at most this often (§7.1), and acted on at most this often.
pub const CAND_EVERY_MS: u64 = 5_000;
/// A list's resends, after it was sent (§7.1).
pub const CAND_RESEND_MS: [u64; 3] = [1_000, 2_000, 4_000];
/// After those three, a `CAND` is resent this often while the session has traffic, until
/// acknowledged (§7.1, d7).
pub const CAND_RESEND_LATE_MS: u64 = 60_000;
/// Paths made from one list are made this far apart (§7.1).
pub const CAND_STAGGER_MS: u64 = 20;
/// A report is sent this often (§7.3).
pub const REPORT_EVERY_MS: u64 = 500;
/// Hysteresis within a rank: the other path must be better for this long (§5).
pub const SAME_RANK_FOR_MS: u64 = 3_000;
/// Hysteresis across ranks: the better-ranked path must have been Validated this long.
pub const BETTER_RANK_FOR_MS: u64 = 1_000;
/// Reports over this long decide whether a path loses most of what it carries (§5).
pub const LOSS_WINDOW_MS: u64 = 3_000;
/// The fewest packets sent in that window for the rule to apply (§5).
pub const LOSS_MIN_SENT: u64 = 20;
/// A path that loses most of what it carries is ranked last this long (§5).
pub const LOSS_DEMOTE_MS: u64 = 60_000;
/// Loss above 2 % over this window counts as 50 ms of round-trip time (§7.3).
pub const LOSS_SLOW_WINDOW_MS: u64 = 5_000;
/// What that loss adds to the round-trip time used for choosing (§7.3).
pub const LOSS_SLOW_PENALTY_MS: u64 = 50;
/// A hint is kept this long (§9).
pub const HINT_KEEP_MS: u64 = 30 * 24 * 3_600_000;
/// A hint younger than this is sent an INIT even while a relayed path exists (§9).
pub const HINT_FRESH_MS: u64 = 10 * 60_000;
/// A path MTU size is retried this often (§8).
pub const MTU_RETRY_MS: u64 = 1_000;
/// Tries per size (§8).
pub const MTU_TRIES: u8 = 3;
/// A size that failed is not tried again on the path for this long (§8).
pub const MTU_BLOCK_MS: u64 = 600_000;

/// The path sizes, smallest first (§8): each 32 plus a multiple of 16.
pub const LADDER: [usize; 6] = [1232, 1408, 1440, 1472, 4000, 8944];
/// A new direct path's size (§8).
pub const SIZE_INITIAL: usize = 1232;
/// The size below which the floor applies (§8): 1280 inner bytes plus 32.
pub const FLOOR: usize = 1312;
/// The size whose failure sets K5P's `small_path` mark (§8, K5P §4.8).
pub const SMALL_PATH_SIZE: usize = 1408;

/// The probing schedule (§3): the gap before request number `n` (counted from 0) on a
/// path in Probing. Request 0 goes when the path is made; 1 and 2 go 0.3 s apart; then
/// gaps of 1, 2, 4, 8, 16 and 32 seconds; then 60 seconds for ever.
pub fn schedule_gap(n: u32) -> u64 {
    match n {
        0 => 0,
        1 | 2 => 300,
        3..=8 => 1_000 << (n - 3),
        _ => 60_000,
    }
}

/// Where the schedule restarts after a Suspect path fails (§4): at its 1-second gap.
pub const SCHEDULE_RESTART: u32 = 3;

/// Round-trip time as RFC 6298 keeps it (§6): α = 1/8, β = 1/4, the first sample sets
/// `srtt` and half of it `rttvar`, `rto = srtt + 4 rttvar` clamped to 25 ms … 3 s.
///
/// Kept in microseconds, so integer division loses at most a microsecond a step; `rto`
/// is rounded up to a whole millisecond.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rtt {
    srtt_us: Option<u64>,
    rttvar_us: u64,
}

impl Rtt {
    /// Takes one sample, in milliseconds.
    pub fn sample(&mut self, ms: u64) {
        let r = ms.saturating_mul(1_000);
        match self.srtt_us {
            None => {
                self.srtt_us = Some(r);
                self.rttvar_us = r / 2;
            }
            Some(s) => {
                // rttvar first, with the old srtt (RFC 6298 §2.3).
                self.rttvar_us = (3 * self.rttvar_us + s.abs_diff(r)) / 4;
                self.srtt_us = Some((7 * s + r) / 8);
            }
        }
    }

    /// The smoothed round-trip time in milliseconds (rounded down), if measured.
    pub fn srtt_ms(&self) -> Option<u64> {
        self.srtt_us.map(|s| s / 1_000)
    }

    /// `srtt` in microseconds, if measured.
    pub fn srtt_us(&self) -> Option<u64> {
        self.srtt_us
    }

    /// `rttvar` in microseconds.
    pub fn rttvar_us(&self) -> u64 {
        self.rttvar_us
    }

    /// The retransmission timeout in milliseconds: 500 with no measurement.
    pub fn rto_ms(&self) -> u64 {
        match self.srtt_us {
            None => RTO_INITIAL_MS,
            Some(s) => (s + 4 * self.rttvar_us)
                .div_ceil(1_000)
                .clamp(RTO_MIN_MS, RTO_MAX_MS),
        }
    }
}

/// The next ladder size above `size`, no larger than `max`.
pub fn ladder_above(size: usize, max: usize) -> Option<usize> {
    LADDER.iter().copied().find(|s| *s > size && *s <= max)
}

/// The next ladder size below `size` (the smallest stays the smallest).
pub fn ladder_below(size: usize) -> usize {
    LADDER
        .iter()
        .rev()
        .copied()
        .find(|s| *s < size)
        .unwrap_or(LADDER[0])
}

/// The largest inner packet a path of size `size` carries (§8): `size − 32`, and never
/// below 1280 (the floor).
pub fn inner_max(size: usize) -> usize {
    size.max(FLOOR) - 32
}
