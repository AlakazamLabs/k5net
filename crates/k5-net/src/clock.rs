//! The daemon's clock: K5P's continuous clock (`spec/k5p-v1.md` §5, control §0), in
//! milliseconds since the process started.
//!
//! It counts the time the machine is asleep or suspended (Linux `CLOCK_BOOTTIME`, macOS
//! `mach_continuous_time`, `k5net_io`'s `continuous`), which `std::time::Instant` does
//! not (`CLOCK_MONOTONIC` on Linux, `CLOCK_UPTIME_RAW` on macOS): a lease, a hold or a
//! key's age that stopped while a laptop slept would run long by the time asleep. Time
//! powered off is not counted: the zero is this process's start, so every restart begins
//! again at 0 (the spec's "until it restarts").
//!
//! **One base for the whole process** ([`Clock::process`]): every lane, the control
//! socket, the metrics and the control plane read the same clock, so a time one of them
//! gives k5-p means the same to the others.
//!
//! A wait (poll(2), a condvar) is measured by the kernel on its own monotonic clock,
//! which stops in a sleep: so every wait is capped (100 ms in the lanes, 1 s on the
//! control thread) and a deadline that passed while asleep is late by at most that.
//!
//! **Feature `dev-shared-clock`** (tests only): `advance_shared` adds to every reading
//! of the clock in the process, so every daemon a test runs moves on at once, as a
//! machine that slept would (its lanes, K5P's sessions and the control plane together:
//! the control plane gives its time to the data plane, so moving one alone would give
//! K5P two clocks).

use std::sync::OnceLock;
use std::time::Duration;

/// The continuous clock now, from the boot.
#[cfg(target_os = "linux")]
fn continuous() -> Duration {
    k5net_io::linux::continuous()
}

/// The continuous clock now, from the boot.
#[cfg(target_os = "macos")]
fn continuous() -> Duration {
    k5net_io::macos::continuous()
}

/// Elsewhere (the crate builds there for its plain modules): `Instant`, from the first
/// read. No daemon runs there.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn continuous() -> Duration {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed()
}

/// The daemon's clock: milliseconds of the continuous clock since its base.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    base: Duration,
}

impl Clock {
    /// The process's clock: its base is the first call in the process.
    pub fn process() -> Clock {
        static BASE: OnceLock<Clock> = OnceLock::new();
        *BASE.get_or_init(|| Clock { base: continuous() })
    }

    /// Milliseconds since the base.
    pub fn now_ms(&self) -> u64 {
        (continuous().saturating_sub(self.base).as_millis() as u64).saturating_add(offset_ms())
    }
}

/// The milliseconds [`advance_shared`] has added (feature `dev-shared-clock`).
#[cfg(feature = "dev-shared-clock")]
static SHARED_OFFSET_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Feature `dev-shared-clock` (tests only): moves the process's clock forward by `by`,
/// for every reading after this one, in every daemon of the process.
#[cfg(feature = "dev-shared-clock")]
pub fn advance_shared(by: Duration) {
    let ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
    SHARED_OFFSET_MS.fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "dev-shared-clock")]
fn offset_ms() -> u64 {
    SHARED_OFFSET_MS.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(not(feature = "dev-shared-clock"))]
fn offset_ms() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_process_has_one_clock_and_it_starts_near_zero() {
        let a = Clock::process();
        let t = a.now_ms();
        let b = Clock::process();
        assert!(b.now_ms() >= t, "one base, never back");
        std::thread::sleep(Duration::from_millis(50));
        let moved = b.now_ms() - t;
        assert!((50..1_000).contains(&moved), "moved {moved} ms");
    }
}
