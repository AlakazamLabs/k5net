//! A token bucket in bytes (`spec/k5p-relay-v1.md` §6: per path set, per direction).

/// The default rate: 100 Mbit/s.
pub const DEFAULT_RATE: u64 = 100_000_000 / 8;
/// The default depth: 2 MB.
pub const DEFAULT_DEPTH: u64 = 2_000_000;

/// Bytes, refilled at `rate` bytes a second up to `depth`.
#[derive(Clone, Copy, Debug)]
pub struct Bucket {
    rate: u64,
    depth: u64,
    /// Bytes now, in millionths of a byte (so a 1 ms step of any rate adds something).
    level_micro: u128,
    at_ms: u64,
}

impl Bucket {
    /// A full bucket.
    pub fn new(rate: u64, depth: u64, now_ms: u64) -> Bucket {
        Bucket {
            rate,
            depth,
            level_micro: u128::from(depth) * 1_000_000,
            at_ms: now_ms,
        }
    }

    /// Its depth.
    pub fn depth(&self) -> u64 {
        self.depth
    }

    /// A new depth: what is held stays, up to it.
    pub fn set_depth(&mut self, depth: u64) {
        self.depth = depth;
        self.level_micro = self.level_micro.min(u128::from(depth) * 1_000_000);
    }

    /// Takes `bytes` if there are that many; else takes nothing and returns false.
    pub fn take(&mut self, bytes: u64, now_ms: u64) -> bool {
        if now_ms > self.at_ms {
            let add = u128::from(now_ms - self.at_ms) * u128::from(self.rate) * 1_000;
            self.level_micro = (self.level_micro + add).min(u128::from(self.depth) * 1_000_000);
            self.at_ms = now_ms;
        }
        let want = u128::from(bytes) * 1_000_000;
        if want > self.level_micro {
            return false;
        }
        self.level_micro -= want;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_and_refills_at_its_rate() {
        let mut b = Bucket::new(1000, 2000, 0);
        assert!(b.take(2000, 0));
        assert!(!b.take(1, 0), "empty: nothing taken");
        assert!(!b.take(2, 1), "1 ms at 1000 B/s is one byte");
        assert!(b.take(1, 1));
        assert!(b.take(1000, 1001));
        assert!(b.take(2000, 10_000), "full again, and no more than full");
        assert!(!b.take(1, 10_000));
        assert!(!b.take(1, 9_000), "a clock that goes back adds nothing");
    }
}
