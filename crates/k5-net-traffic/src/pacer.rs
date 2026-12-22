//! Pacing on evidence only ("Bursts, and pacing only on evidence"), as a
//! state machine with no I/O: time goes in as nanoseconds, and "send up to N bytes now"
//! or "wake me at T" comes out.
//!
//! **The evidence** is the far side's lane records (`spec/k5p-paths-v1.md` §7.3, draft
//! 10), taken by counter ([`crate::evidence`]): between two lane records of one lane,
//! the packets this machine put on the wire with counters in between, and how many of
//! them the far side accepted. The caller gives the pacer each such interval
//! ([`Pacer::on_interval`]), and each `rx_rate` the far side reported for the path in use
//! ([`Pacer::on_rate`]). The loss of an interval is `1 - delivered / sent`, never below
//! zero. Nothing in it depends on a clock or on the path's delay: draft 9's comparison of
//! what was sent and what was counted by time was wrong by the delay's swing over the
//! interval, several per cent of a second's packets on
//! Wi-Fi, so pacing turned on with nothing lost. An interval in which nothing was sent
//! says nothing.
//!
//! **On.** Pacing is off when the pacer is made. It turns on at the first interval at
//! which the intervals in a row that showed loss above 0.5% cover a full second
//! ([`HOLD_NS`]): from the arrival of the lane record before the first lossy one to now.
//! With reports twice a second that is the second lossy interval in a row, at most 1.5 s
//! after the loss began. One stray loss shows in one interval at most, and does nothing.
//! **An interval counts as lossy only if at least [`MIN_EVIDENCE`] packets were sent in
//! it:** with fewer, one lost packet is percents, so such an interval says nothing for
//! turning on, and it ends a run of lossy ones. It still counts as clean, so a trickle
//! doesn't keep pacing on.
//!
//! **The rate** while on is twice the largest `rx_rate` reported in the last
//! [`RATE_WINDOW_NS`] ([`RATE_FACTOR`]), at least
//! [`MIN_RATE`] (so a path whose far side counted nothing still moves). It is taken again
//! at every rate and every interval while on. The largest of 10 s, not the latest: after a quiet second
//! the latest report says only what the sender had to send, and a transfer that starts
//! then would be held at twice that, doubling a report at a time. The pacer's bucket holds
//! [`PacerConfig::bucket_ns`] at that rate, at least [`QUANTUM_MIN`] ([`quantum_for`]).
//! Lengths are the caller's (the data loop's inner packets); `rx_rate` counts UDP
//! payload bytes, so the rate leaves room for K5P's header and tag as well.
//!
//! **The bucket must outlast the caller's wake-ups.** Credit beyond the bucket is lost, so
//! a caller that comes back later than the bucket lasts sends less than the rate. The
//! data loop's clock and waits are whole milliseconds, so a wake asked for in 1 ms comes
//! 1 to 2 ms later: with a bucket of 1 ms the pacer gave 0.81 of its rate in
//! `tests/sim.rs`, and between two Macs on Wi-Fi it lost up to 13.6% of its credit at
//! the bucket's edge while packets waited (`two_mac pacing`, setting `on:1`). With 4 ms,
//! all of the rate in the simulation, and none lost on the Macs (`on:4`). So the bucket
//! is [`BUCKET_NS`], 4 ms.
//!
//! **By default** ([`PacerConfig::default`], [`PacerConfig::ON`]) the pacer paces on the
//! evidence. [`PacerConfig::LOGGED`] (for measurement) keeps the evidence and the
//! counters but never holds anything back ([`Pacer::is_on`] stays false;
//! [`Pacer::evidence_on`] says what pacing would be). From paths draft 9 until the lane
//! records, the default was the logged one, because the evidence by time was noise.
//!
//! **What it counts** ([`PacerStats`]): the time it held back, the credit it earned and
//! sent while on, and the credit it lost at the bucket's edge while packets waited; and,
//! per interval, a record of the evidence ([`ReportLog`], the last [`LOG`] of them).
//!
//! **Off** (not settled): at the first report at which the
//! intervals in a row that showed loss at or below 0.5% cover a full second, the mirror
//! of "on"; or when no interval has come for [`STALE_NS`] (no evidence, no pacing); or at
//! [`Pacer::reset`] (the path in use changed).

/// Loss above this many parts per million is lossy: 0.5%.
pub const LOSS_PPM: u64 = 5_000;
/// Lossy (or clean) reports in a row must cover this long to turn pacing on (or off).
pub const HOLD_NS: u64 = 1_000_000_000;
/// No interval for this long turns pacing off.
pub const STALE_NS: u64 = 2_000_000_000;
/// The rate is this many times the far side's delivery rate.
pub const RATE_FACTOR: u64 = 2;
/// The lowest pacing rate, in bytes a second: 1 Mbit/s.
pub const MIN_RATE: u64 = 125_000;
/// The smallest quantum, in bytes.
pub const QUANTUM_MIN: u64 = 16 * 1024;
/// The bucket by default: this long at the rate.
pub const BUCKET_NS: u64 = 4_000_000;
/// Intervals kept in the log.
pub const LOG: usize = 32;
/// An interval counts toward turning pacing on only with at least this many packets sent
/// in it.
pub const MIN_EVIDENCE: u64 = 200;
/// The rate is taken from the largest `rx_rate` reported in this long.
pub const RATE_WINDOW_NS: u64 = 10_000_000_000;
/// Rates kept for the rate's window (reports come twice a second: 20 in 10 s).
pub const RATES: usize = 32;

const NEVER: u64 = u64::MAX;
const SEC: u128 = 1_000_000_000;

/// A bucket of a millisecond at `rate` bytes a second, at least [`QUANTUM_MIN`].
pub fn quantum(rate: u64) -> u64 {
    quantum_for(rate, 1_000_000)
}

/// The pacer's bucket at `rate` bytes a second: `bucket_ns` at that rate, at least
/// [`QUANTUM_MIN`].
pub fn quantum_for(rate: u64, bucket_ns: u64) -> u64 {
    let q = u128::from(rate) * u128::from(bucket_ns) / SEC;
    u64::try_from(q).unwrap_or(u64::MAX).max(QUANTUM_MIN)
}

/// How a pacer works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacerConfig {
    /// Pacing may turn on. Off (the default): the evidence is still taken, counted and
    /// logged, and nothing is held back.
    pub enabled: bool,
    /// The bucket: this long at the rate (module documentation).
    pub bucket_ns: u64,
}

impl PacerConfig {
    /// For measurement: the evidence logged, nothing held back.
    pub const LOGGED: PacerConfig = PacerConfig {
        enabled: false,
        bucket_ns: BUCKET_NS,
    };
    /// Pacing on the evidence, with the default bucket: the default.
    pub const ON: PacerConfig = PacerConfig {
        enabled: true,
        bucket_ns: BUCKET_NS,
    };

    /// What the setting is, in words, for status and doctor.
    pub fn mode(&self) -> &'static str {
        if self.enabled {
            "paces on the evidence"
        } else {
            "evidence logged, nothing held back"
        }
    }
}

impl Default for PacerConfig {
    fn default() -> Self {
        PacerConfig::ON
    }
}

/// One interval as the pacer took it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportLog {
    /// Its number: [`PacerStats::reports`] once it was taken.
    pub seq: u64,
    /// When it arrived.
    pub at: u64,
    /// Packets put on the wire in it, by counter.
    pub sent: u64,
    /// Packets the far side accepted of them.
    pub rx: u64,
    /// Packets given to [`Pacer::on_sent`] since the interval before (by time, not
    /// counter: for a look only).
    pub sent_now: u64,
    /// The interval's loss, parts per million (`u64::MAX`: no evidence).
    pub loss_ppm: u64,
    /// The latest `rx_rate`.
    pub rx_rate: u32,
    /// Pacing by the evidence after it ([`Pacer::evidence_on`]).
    pub on: bool,
    /// The rate after it while on, bytes a second (0 while off).
    pub rate: u64,
}

/// One interval between two lane records of the path in use's lane (`spec/k5p-paths-v1.md`
/// §7.3): what this machine put on the wire with counters in it, and what the far side
/// accepted of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interval {
    /// Packets put on the wire.
    pub sent: u64,
    /// Packets the far side accepted of them.
    pub delivered: u64,
}

/// What may be sent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowance {
    /// Pacing is off: anything.
    Unlimited,
    /// Up to this many bytes (the last packet may go past it).
    Bytes(u64),
    /// Nothing until this time.
    WaitUntil(u64),
}

/// Counters of a pacer, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacerStats {
    /// Intervals taken.
    pub reports: u64,
    /// Intervals that showed loss above 0.5% with at least [`MIN_EVIDENCE`] packets sent
    /// in them.
    pub lossy: u64,
    /// Times pacing turned on.
    pub turned_on: u64,
    /// Times it turned off after a clean second.
    pub turned_off: u64,
    /// Times it turned off because intervals stopped.
    pub expired: u64,
    /// Nanoseconds pacing was on (by the evidence, enabled or not).
    pub on_ns: u64,
    /// Bytes of credit earned while on.
    pub earned: u64,
    /// Bytes spent while on.
    pub spent: u64,
    /// Bytes of credit lost at the bucket's edge while packets were held back.
    pub forfeited: u64,
}

/// The pacer of one path. See the module documentation.
#[derive(Clone, Debug)]
pub struct Pacer {
    /// Packets given to [`Pacer::on_sent`].
    sent: u64,
    /// When the last interval arrived.
    prev_at: Option<u64>,
    lossy_since: u64,
    clean_since: u64,
    last_report: u64,
    last_loss_ppm: Option<u64>,
    on: bool,
    rate: u64,
    tokens: i64,
    refilled: u64,
    /// The caller has packets the pacer held back ([`Pacer::held`]).
    holding: bool,
    /// The last time `on_ns` was brought up to.
    ticked: u64,
    /// `sent` at the last interval.
    sent_at_report: u64,
    /// (arrival, `rx_rate`) of the latest rates, for the rate's window; `rates_n` of
    /// them, the newest at `rates_next - 1`.
    rates: [(u64, u32); RATES],
    rates_next: usize,
    rates_n: usize,
    latest_rate: u32,
    cfg: PacerConfig,
    log: [ReportLog; LOG],
    stats: PacerStats,
}

impl Default for Pacer {
    fn default() -> Self {
        Pacer::new()
    }
}

impl Pacer {
    /// A pacer that is off and has no evidence, with the default settings (pacing on the
    /// evidence: [`PacerConfig::ON`]).
    pub const fn new() -> Pacer {
        Pacer::with_config(PacerConfig::ON)
    }

    /// A pacer that is off and has no evidence.
    pub const fn with_config(cfg: PacerConfig) -> Pacer {
        Pacer {
            sent: 0,
            prev_at: None,
            lossy_since: NEVER,
            clean_since: NEVER,
            last_report: 0,
            last_loss_ppm: None,
            on: false,
            rate: 0,
            tokens: 0,
            refilled: 0,
            holding: false,
            ticked: 0,
            sent_at_report: 0,
            rates: [(0, 0); RATES],
            rates_next: 0,
            rates_n: 0,
            latest_rate: 0,
            cfg,
            log: [ReportLog {
                seq: 0,
                at: 0,
                sent: 0,
                rx: 0,
                sent_now: 0,
                loss_ppm: 0,
                rx_rate: 0,
                on: false,
                rate: 0,
            }; LOG],
            stats: PacerStats {
                reports: 0,
                lossy: 0,
                turned_on: 0,
                turned_off: 0,
                expired: 0,
                on_ns: 0,
                earned: 0,
                spent: 0,
                forfeited: 0,
            },
        }
    }

    /// Back to off with no evidence, keeping the settings, the counters and the log: the
    /// path in use changed.
    pub fn reset(&mut self) {
        let (cfg, stats, log) = (self.cfg, self.stats, self.log);
        *self = Pacer::with_config(cfg);
        self.stats = stats;
        self.log = log;
    }

    /// The settings.
    pub fn config(&self) -> PacerConfig {
        self.cfg
    }

    /// New settings, from now on: the evidence is kept; the bucket is cut to the new
    /// size.
    pub fn set_config(&mut self, cfg: PacerConfig) {
        self.cfg = cfg;
        if self.on {
            self.tokens = self.tokens.min(self.quantum() as i64);
        }
    }

    /// True while pacing is on: by the evidence, and enabled.
    pub fn is_on(&self) -> bool {
        self.on && self.cfg.enabled
    }

    /// True while the evidence says to pace, enabled or not.
    pub fn evidence_on(&self) -> bool {
        self.on
    }

    /// The pacing rate in bytes a second while on.
    pub fn rate(&self) -> Option<u64> {
        self.is_on().then_some(self.rate)
    }

    /// The intervals taken, oldest first: at most the last [`LOG`].
    pub fn log(&self) -> impl Iterator<Item = &ReportLog> + '_ {
        let n = self.stats.reports.min(LOG as u64);
        (self.stats.reports - n..self.stats.reports).map(|k| &self.log[(k % LOG as u64) as usize])
    }

    fn quantum(&self) -> u64 {
        quantum_for(self.rate, self.cfg.bucket_ns)
    }

    /// Brings the time on up to `now`.
    fn tick(&mut self, now: u64) {
        if self.on && now > self.ticked {
            self.stats.on_ns += now - self.ticked;
        }
        self.ticked = self.ticked.max(now);
    }

    /// The loss of the last interval that had any, in parts per million.
    pub fn last_loss_ppm(&self) -> Option<u64> {
        self.last_loss_ppm
    }

    /// The counters.
    pub fn stats(&self) -> PacerStats {
        self.stats
    }

    /// `packets` more were sent on the path at `now` (for the log only: the evidence is
    /// by counter).
    pub fn on_sent(&mut self, _now: u64, packets: u64) {
        self.sent = self.sent.wrapping_add(packets);
    }

    /// The far side reported `rx_rate` (bytes a second over its last second) for the path
    /// in use, at `now`: kept for the rate's window ([`RATE_WINDOW_NS`]).
    pub fn on_rate(&mut self, now: u64, rx_rate: u32) {
        self.tick(now);
        self.rates[self.rates_next] = (now, rx_rate);
        self.rates_next = (self.rates_next + 1) % RATES;
        self.rates_n = (self.rates_n + 1).min(RATES);
        self.latest_rate = rx_rate;
        if self.on {
            self.refill(now);
            self.rate = self.best_rate(now);
            self.tokens = self.tokens.min(self.quantum() as i64);
        }
    }

    /// An interval between two lane records arrived at `now` (module documentation).
    pub fn on_interval(&mut self, now: u64, i: Interval) {
        self.tick(now);
        self.stats.reports += 1;
        self.last_report = now;
        let mut entry = ReportLog {
            seq: self.stats.reports,
            at: now,
            sent: i.sent,
            rx: i.delivered,
            sent_now: self.sent.wrapping_sub(self.sent_at_report),
            loss_ppm: u64::MAX,
            rx_rate: self.latest_rate,
            on: false,
            rate: 0,
        };
        self.sent_at_report = self.sent;
        let t0 = self.prev_at.replace(now).unwrap_or(now);
        self.judge(now, t0, i, &mut entry);
        entry.on = self.on;
        entry.rate = if self.on { self.rate } else { 0 };
        self.log[((self.stats.reports - 1) % LOG as u64) as usize] = entry;
    }

    fn judge(&mut self, now: u64, t0: u64, i: Interval, entry: &mut ReportLog) {
        let ds = i.sent;
        // Nothing sent in the interval (`ds` = 0) says nothing.
        if let Some(ppm) = ds
            .saturating_sub(i.delivered)
            .saturating_mul(1_000_000)
            .checked_div(ds)
        {
            entry.loss_ppm = ppm;
            self.last_loss_ppm = Some(ppm);
            // With too few packets an interval is not lossy, whatever it showed: it ends
            // a lossy run and counts as clean (module documentation).
            if ppm > LOSS_PPM && ds >= MIN_EVIDENCE {
                self.stats.lossy += 1;
                self.clean_since = NEVER;
                if self.lossy_since == NEVER {
                    self.lossy_since = t0;
                }
                if !self.on && now.saturating_sub(self.lossy_since) >= HOLD_NS {
                    self.on = true;
                    self.stats.turned_on += 1;
                    self.rate = self.best_rate(now);
                    self.tokens = self.quantum() as i64;
                    self.refilled = now;
                    self.holding = false;
                }
            } else {
                self.lossy_since = NEVER;
                if self.clean_since == NEVER {
                    self.clean_since = t0;
                }
                if self.on && now.saturating_sub(self.clean_since) >= HOLD_NS {
                    self.on = false;
                    self.stats.turned_off += 1;
                }
            }
        }
        if self.on {
            self.refill(now);
            self.rate = self.best_rate(now);
            self.tokens = self.tokens.min(self.quantum() as i64);
        }
    }

    /// Twice the largest `rx_rate` reported in the last [`RATE_WINDOW_NS`], at least
    /// [`MIN_RATE`].
    fn best_rate(&self, now: u64) -> u64 {
        let best = (0..self.rates_n)
            .map(|k| self.rates[(self.rates_next + RATES - 1 - k) % RATES])
            .filter(|(at, _)| now.saturating_sub(*at) <= RATE_WINDOW_NS)
            .map(|(_, r)| u64::from(r))
            .max()
            .unwrap_or(0);
        (best * RATE_FACTOR).max(MIN_RATE)
    }

    fn expire(&mut self, now: u64) {
        self.tick(now);
        if self.on && now.saturating_sub(self.last_report) > STALE_NS {
            self.on = false;
            self.stats.expired += 1;
            self.lossy_since = NEVER;
            self.clean_since = NEVER;
        }
    }

    fn refill(&mut self, now: u64) {
        let q = self.quantum() as i64;
        let dt = now.saturating_sub(self.refilled);
        let add = u128::from(self.rate) * u128::from(dt) / SEC;
        if add == 0 {
            return;
        }
        let add = i64::try_from(add).unwrap_or(i64::MAX);
        let full = self.tokens.saturating_add(add);
        self.tokens = full.min(q);
        self.stats.earned = self.stats.earned.saturating_add(add as u64);
        if self.holding {
            self.stats.forfeited = self
                .stats
                .forfeited
                .saturating_add(full.saturating_sub(q).max(0) as u64);
        }
        if self.tokens == q {
            self.refilled = now;
        } else {
            // Keep the part of a byte not yet earned.
            self.refilled += (add as u128 * SEC / u128::from(self.rate)) as u64;
        }
    }

    /// What may be sent at `now`.
    pub fn allowance(&mut self, now: u64) -> Allowance {
        self.expire(now);
        if !self.is_on() {
            return Allowance::Unlimited;
        }
        self.refill(now);
        if self.tokens > 0 {
            Allowance::Bytes(self.tokens as u64)
        } else {
            Allowance::WaitUntil(self.wake_after(now, 0))
        }
    }

    /// When the bucket holds a byte again, if `bytes` more were spent at `now`.
    pub fn wake_after(&self, now: u64, bytes: u64) -> u64 {
        if !self.is_on() || self.rate == 0 {
            return now;
        }
        let after = self
            .tokens
            .saturating_sub(bytes.min(i64::MAX as u64) as i64);
        let owed = 1 - i128::from(after.min(0));
        let owed = owed.max(1) as u128;
        now.saturating_add((owed * SEC).div_ceil(u128::from(self.rate)) as u64)
    }

    /// `bytes` were sent under the pacer.
    pub fn spend(&mut self, bytes: u64) {
        if self.is_on() {
            self.tokens = self
                .tokens
                .saturating_sub(i64::try_from(bytes).unwrap_or(i64::MAX));
            self.stats.spent = self.stats.spent.saturating_add(bytes);
        }
    }

    /// Whether the caller holds packets back for the pacer now (its last train was cut
    /// by it): credit lost at the bucket's edge meanwhile is counted
    /// ([`PacerStats::forfeited`]).
    pub fn held(&mut self, holding: bool) {
        self.holding = holding && self.is_on();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// Sends `n` packets and takes an interval with `n - lost` of them delivered, and a
    /// rate, at `now`.
    fn step(p: &mut Pacer, now: u64, rx_total: &mut u64, n: u64, lost: u64, rate: u32) {
        p.on_sent(now, n);
        *rx_total += n - lost;
        p.on_rate(now, rate);
        p.on_interval(
            now,
            Interval {
                sent: n,
                delivered: n - lost,
            },
        );
    }

    /// The default paces on the evidence (the lane records); the logged setting takes
    /// the evidence and holds nothing back.
    #[test]
    fn the_default_paces_and_the_logged_setting_holds_nothing_back() {
        assert_eq!(PacerConfig::default(), PacerConfig::ON);
        assert!(PacerConfig::default().enabled);
        assert_eq!(Pacer::new().config(), PacerConfig::ON);
        for (cfg, paces) in [(PacerConfig::ON, true), (PacerConfig::LOGGED, false)] {
            let mut p = Pacer::with_config(cfg);
            let mut rx = 0;
            for k in 0..4 {
                step(&mut p, k * 500 * MS, &mut rx, 1000, 100, 1_000_000);
            }
            assert!(p.evidence_on());
            assert_eq!(p.is_on(), paces);
            assert_eq!(
                p.allowance(1500 * MS) == Allowance::Unlimited,
                !paces,
                "{cfg:?}"
            );
            assert_eq!(p.log().count(), 4);
        }
    }

    #[test]
    fn off_at_first_and_one_lossy_interval_does_nothing() {
        let mut p = Pacer::with_config(PacerConfig::ON);
        assert_eq!(p.allowance(0), Allowance::Unlimited);
        let mut rx = 0;
        step(&mut p, 0, &mut rx, 0, 0, 0);
        step(&mut p, 500 * MS, &mut rx, 1000, 0, 1_000_000);
        step(&mut p, 1000 * MS, &mut rx, 1000, 100, 1_000_000);
        assert!(!p.is_on());
        for k in 3..20 {
            step(&mut p, k * 500 * MS, &mut rx, 1000, 0, 1_000_000);
        }
        assert!(!p.is_on());
        assert_eq!(p.stats().lossy, 1);
        // Exactly 0.5% is not above it.
        let mut p = Pacer::with_config(PacerConfig::ON);
        let mut rx = 0;
        for k in 0..10 {
            step(&mut p, k * 500 * MS, &mut rx, 1000, 5, 1_000_000);
        }
        assert!(!p.is_on());
    }

    /// A pacer with a bucket of 1 ms.
    fn one_ms() -> Pacer {
        Pacer::with_config(PacerConfig {
            enabled: true,
            bucket_ns: MS,
        })
    }

    #[test]
    fn loss_for_a_full_second_turns_it_on_at_twice_the_delivery_rate() {
        let mut p = one_ms();
        let mut rx = 0;
        step(&mut p, 0, &mut rx, 0, 0, 0);
        step(&mut p, 500 * MS, &mut rx, 1000, 0, 0);
        // Lossy from 500 ms on.
        step(&mut p, 1000 * MS, &mut rx, 1000, 10, 3_000_000);
        assert!(!p.is_on(), "half a second of loss");
        step(&mut p, 1500 * MS, &mut rx, 1000, 10, 3_000_000);
        assert!(p.is_on(), "a full second of loss");
        assert_eq!(p.rate(), Some(6_000_000));
        // The bucket starts with a quantum: 6000 bytes, so 16 KiB.
        assert_eq!(p.allowance(1500 * MS), Allowance::Bytes(QUANTUM_MIN));
        p.spend(QUANTUM_MIN);
        // Then it earns 6000 bytes a millisecond.
        assert_eq!(
            p.allowance(1500 * MS),
            Allowance::WaitUntil(1500 * MS + 1_000 / 6 + 1)
        );
        assert_eq!(p.allowance(1501 * MS), Allowance::Bytes(6000));
        // A report of a lower delivery rate doesn't lower it: twice the largest of the
        // last 10 s.
        step(&mut p, 2000 * MS, &mut rx, 1000, 10, 1_000_000);
        assert_eq!(p.rate(), Some(6_000_000));
        // A clean second turns it off: one clean report is half.
        step(&mut p, 2500 * MS, &mut rx, 1000, 0, 1_000_000);
        assert!(p.is_on());
        step(&mut p, 3000 * MS, &mut rx, 1000, 0, 1_000_000);
        assert!(!p.is_on());
        assert_eq!(p.allowance(3000 * MS), Allowance::Unlimited);
        assert_eq!((p.stats().turned_on, p.stats().turned_off), (1, 1));
    }

    #[test]
    fn no_reports_for_two_seconds_turns_it_off_and_the_floor_holds() {
        let mut p = Pacer::with_config(PacerConfig::ON);
        let mut rx = 0;
        for k in 0..4 {
            step(&mut p, k * 500 * MS, &mut rx, 1000, 1000, 0);
        }
        assert!(p.is_on());
        assert_eq!(p.rate(), Some(MIN_RATE), "nothing delivered: the floor");
        assert!(matches!(p.allowance(3500 * MS), Allowance::Bytes(_)));
        assert_eq!(p.allowance(3501 * MS), Allowance::Unlimited);
        assert_eq!(p.stats().expired, 1);
        // Nothing sent in an interval: no evidence either way; more delivered than sent
        // is no loss.
        let mut p = Pacer::new();
        p.on_interval(0, Interval::default());
        assert_eq!(p.last_loss_ppm(), None);
        p.on_interval(
            MS,
            Interval {
                sent: 10,
                delivered: 12,
            },
        );
        assert_eq!(p.last_loss_ppm(), Some(0));
        // A reset forgets.
        p.reset();
        assert!(!p.is_on() && p.stats().reports == 2);
    }

    /// Off (for measurement): the evidence is taken, counted and logged, and nothing is
    /// held back; turned on again, it paces at once on the evidence it kept.
    #[test]
    fn off_takes_the_evidence_and_holds_nothing_back() {
        let mut p = Pacer::with_config(PacerConfig {
            enabled: false,
            bucket_ns: MS,
        });
        let mut rx = 0;
        for k in 0..4 {
            step(&mut p, k * 500 * MS, &mut rx, 1000, 100, 1_000_000);
        }
        assert!(p.evidence_on() && !p.is_on());
        assert_eq!(p.rate(), None);
        assert_eq!(p.allowance(1500 * MS), Allowance::Unlimited);
        p.spend(1 << 20);
        assert_eq!(p.stats().spent, 0);
        assert_eq!(p.stats().turned_on, 1);
        let last = p.log().last().copied().unwrap();
        assert_eq!((last.sent, last.rx, last.loss_ppm), (1000, 900, 100_000));
        assert!(last.on && last.rate == 2_000_000);
        p.set_config(PacerConfig {
            enabled: true,
            bucket_ns: MS,
        });
        assert!(p.is_on());
        assert_eq!(p.allowance(1500 * MS), Allowance::Bytes(QUANTUM_MIN));
    }

    /// The rate is twice the largest delivery rate of the last 10 s: it holds through
    /// reports of less, and the window lets an old high one go.
    #[test]
    fn the_rate_is_twice_the_largest_delivery_of_the_last_ten_seconds() {
        let mut p = Pacer::with_config(PacerConfig::ON);
        let mut rx = 0;
        step(&mut p, 0, &mut rx, 0, 0, 0);
        step(&mut p, 500 * MS, &mut rx, 1000, 0, 5_000_000);
        step(&mut p, 1000 * MS, &mut rx, 1000, 20, 4_000_000);
        step(&mut p, 1500 * MS, &mut rx, 1000, 20, 4_000_000);
        assert!(p.is_on());
        assert_eq!(p.rate(), Some(10_000_000), "the 5 MB/s of 500 ms");
        // A quiet stretch: reports of little, loss going on.
        let mut t = 2000;
        while t <= 10_500 {
            step(&mut p, t * MS, &mut rx, 1000, 20, 100_000);
            assert_eq!(p.rate(), Some(10_000_000), "at {t} ms");
            t += 500;
        }
        // 500 ms is more than 10 s ago at 11 s: the largest is now 4 MB/s.
        step(&mut p, 11_000 * MS, &mut rx, 1000, 20, 100_000);
        assert_eq!(p.rate(), Some(8_000_000));
    }

    /// An interval with fewer than [`MIN_EVIDENCE`] packets sent is not lossy, whatever
    /// it shows: a trickle never turns pacing on, and counts as clean.
    #[test]
    fn a_trickle_never_turns_it_on() {
        let mut p = Pacer::with_config(PacerConfig::ON);
        let mut rx = 0;
        for k in 0..40 {
            // 199 packets a half second, a tenth of them lost.
            step(&mut p, k * 500 * MS, &mut rx, MIN_EVIDENCE - 1, 20, 10_000);
        }
        assert!(!p.is_on() && !p.evidence_on());
        assert_eq!((p.stats().lossy, p.stats().turned_on), (0, 0));
        assert_eq!(p.last_loss_ppm(), Some(20 * 1_000_000 / (MIN_EVIDENCE - 1)));
        // 200 is enough.
        let mut p = Pacer::with_config(PacerConfig::ON);
        for k in 0..4 {
            step(&mut p, k * 500 * MS, &mut rx, MIN_EVIDENCE, 20, 10_000);
        }
        assert!(p.is_on());
        // On, a trickle's lossy intervals count as clean: off after a second of them.
        for k in 4..7 {
            step(&mut p, k * 500 * MS, &mut rx, 10, 5, 10_000);
        }
        assert!(!p.is_on());
    }

    /// The log keeps the last [`LOG`] reports, oldest first, through a reset; the first
    /// report and one after a restart say nothing about loss.
    #[test]
    fn the_log_keeps_the_last_reports() {
        let mut p = Pacer::new();
        let mut rx = 0;
        for k in 0..40u64 {
            step(&mut p, k * 500 * MS, &mut rx, 10 + k, 0, 7);
        }
        let log: Vec<ReportLog> = p.log().copied().collect();
        assert_eq!(log.len(), LOG);
        assert_eq!(log[0].seq, 40 - LOG as u64 + 1);
        assert_eq!(log[LOG - 1].seq, 40);
        assert_eq!(log[LOG - 1].at, 39 * 500 * MS);
        assert_eq!((log[LOG - 1].sent, log[LOG - 1].rx), (49, 49));
        assert_eq!(log[LOG - 1].sent_now, 49);
        assert_eq!(log[LOG - 1].loss_ppm, 0);
        p.reset();
        assert_eq!(p.log().count(), LOG);
        p.on_interval(20 * SEC as u64, Interval::default());
        assert_eq!(p.log().last().unwrap().loss_ppm, u64::MAX, "no evidence");
        let mut q = Pacer::new();
        assert_eq!(q.log().count(), 0);
        q.on_interval(0, Interval::default());
        assert_eq!(q.log().count(), 1);
    }

    /// Credit lost at the bucket's edge is counted while the caller holds packets back,
    /// and not while it has nothing waiting; time on and bytes spent are counted.
    #[test]
    fn credit_lost_at_the_edge_is_counted_while_packets_wait() {
        let mut p = one_ms();
        let mut rx = 0;
        for k in 0..4 {
            step(&mut p, k * 500 * MS, &mut rx, 1000, 100, 16_000_000);
        }
        // On at 32 MB/s: a bucket of 32,000 bytes.
        assert_eq!(p.rate(), Some(32_000_000));
        let t = 1500 * MS;
        let Allowance::Bytes(b) = p.allowance(t) else {
            panic!()
        };
        assert_eq!(b, 32_000);
        let s0 = p.stats();
        p.spend(b);
        p.held(true);
        // Back 3 ms later: 96,000 earned, 64,000 of it past the edge.
        assert_eq!(p.allowance(t + 3 * MS), Allowance::Bytes(32_000));
        assert_eq!(p.stats().forfeited, 64_000);
        p.spend(32_000);
        p.held(false);
        assert!(matches!(p.allowance(t + 6 * MS), Allowance::Bytes(32_000)));
        let s1 = p.stats();
        assert_eq!(s1.forfeited, 64_000, "nothing waited");
        assert_eq!(s1.spent - s0.spent, 64_000);
        assert_eq!(s1.earned - s0.earned, 32_000 * 6);
        assert_eq!(s1.on_ns - s0.on_ns, 6 * MS);
        // A deeper bucket keeps it.
        p.set_config(PacerConfig {
            enabled: true,
            bucket_ns: 4 * MS,
        });
        p.spend(32_000);
        p.held(true);
        assert_eq!(p.allowance(t + 9 * MS), Allowance::Bytes(96_000));
        assert_eq!(p.stats().forfeited, 64_000);
    }
}
