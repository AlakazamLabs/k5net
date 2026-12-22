//! The timing harness: hand-rolled on `std::time::Instant`, single thread.
//!
//! For each provider, suite, operation and size: calibrate M (operations per
//! round) so one round takes about `round_ms`, warm up for `warmup_ms`, then
//! time N rounds of M operations. A row keeps every round's ns/operation; the
//! report gives the median and the min-max over rounds.
//!
//! Seal: in place on one buffer, the nonce counter advancing every packet (as
//! K5P's transport does). Open: each operation first copies a sealed packet
//! into the work buffer (open in place destroys it), then opens it. The copy
//! is the same for every provider and is measured on its own as the
//! `baseline/memcpy` row, so it can be taken off if wanted.

use std::hint::black_box;
use std::time::{Duration, Instant};

use crate::providers::{Aead, TAG_LEN};

/// The 16-byte associated data: stands in for K5P's transport header.
pub const AAD: [u8; 16] = *b"K5P-transport-hd";

pub struct Cfg {
    pub sizes: Vec<usize>,
    pub rounds: usize,
    pub round_ms: f64,
    pub warmup_ms: f64,
}

pub struct Row {
    pub provider: &'static str,
    pub build: &'static str,
    pub suite: &'static str,
    pub op: &'static str,
    pub size: usize,
    pub ops_per_round: u64,
    /// ns per operation for each round, sorted ascending.
    pub ns: Vec<f64>,
}

impl Row {
    pub fn median_ns(&self) -> f64 {
        let n = self.ns.len();
        if n % 2 == 1 {
            self.ns[n / 2]
        } else {
            (self.ns[n / 2 - 1] + self.ns[n / 2]) / 2.0
        }
    }
    pub fn min_ns(&self) -> f64 {
        self.ns[0]
    }
    pub fn max_ns(&self) -> f64 {
        self.ns[self.ns.len() - 1]
    }
    /// Bytes per nanosecond is GB/s (10^9 bytes per second).
    pub fn gbps(&self, ns: f64) -> f64 {
        self.size as f64 / ns
    }
}

/// A packet-counter nonce: zeros, then the 64-bit counter big-endian in the
/// last 8 bytes (K5P's nonce is its 64-bit packet counter).
#[inline(always)]
pub fn counter_nonce(buf: &mut [u8; 32], len: usize, ctr: u64) {
    buf[len - 8..len].copy_from_slice(&ctr.to_be_bytes());
}

pub fn fill(buf: &mut [u8], seed: u64) {
    let mut x = seed | 1;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

pub fn measure(cfg: &Cfg, op: &mut impl FnMut()) -> (u64, Vec<f64>) {
    // Calibrate: double the batch until it takes at least 5 ms.
    let mut n: u64 = 1;
    let per_op_ns = loop {
        let t = Instant::now();
        for _ in 0..n {
            op();
        }
        let e = t.elapsed();
        if e >= Duration::from_millis(5) {
            break e.as_nanos() as f64 / n as f64;
        }
        n *= 2;
    };
    let ops = ((cfg.round_ms * 1e6 / per_op_ns) as u64).max(1);

    let warm_until = Instant::now() + Duration::from_secs_f64(cfg.warmup_ms / 1e3);
    while Instant::now() < warm_until {
        for _ in 0..(ops / 8).max(1) {
            op();
        }
    }

    let mut ns = Vec::with_capacity(cfg.rounds);
    for _ in 0..cfg.rounds {
        let t = Instant::now();
        for _ in 0..ops {
            op();
        }
        ns.push(t.elapsed().as_nanos() as f64 / ops as f64);
    }
    ns.sort_by(|a, b| a.partial_cmp(b).expect("timings are finite"));
    (ops, ns)
}

/// Time seal and open for one provider and suite at every size.
pub fn bench<T: Aead>(cfg: &Cfg) -> Vec<Row> {
    let suite = T::SUITE;
    let mut key = vec![0u8; suite.key_len()];
    fill(&mut key, 0x6b35_6b65_7900_0001);
    let aead = T::new(&key);
    let nl = suite.nonce_len();
    let mut rows = Vec::new();

    for &size in &cfg.sizes {
        // Seal.
        let mut buf = vec![0u8; size];
        fill(&mut buf, 0x7061_796c_6f61_6400 ^ size as u64);
        let mut nonce = [0u8; 32];
        let mut ctr: u64 = 0;
        let (ops, ns) = measure(cfg, &mut || {
            ctr = ctr.wrapping_add(1);
            counter_nonce(&mut nonce, nl, ctr);
            let tag = aead.seal(
                black_box(&nonce[..nl]),
                black_box(&AAD),
                black_box(&mut buf[..]),
            );
            black_box(tag);
        });
        rows.push(Row {
            provider: T::PROVIDER,
            build: T::BUILD,
            suite: suite.name(),
            op: "seal",
            size,
            ops_per_round: ops,
            ns,
        });

        // Open: one sealed packet, copied into the work buffer before each open.
        let mut sealed = vec![0u8; size];
        fill(&mut sealed, 0x6f70_656e_0000_0000 ^ size as u64);
        let mut ononce = [0u8; 32];
        counter_nonce(&mut ononce, nl, 0x1234_5678);
        let tag: [u8; TAG_LEN] = aead.seal(&ononce[..nl], &AAD, &mut sealed);
        let mut work = vec![0u8; size];
        let name = T::PROVIDER;
        let (ops, ns) = measure(cfg, &mut || {
            work.copy_from_slice(black_box(&sealed[..]));
            let ok = aead.open(
                black_box(&ononce[..nl]),
                black_box(&AAD),
                black_box(&mut work[..]),
                black_box(&tag),
            );
            assert!(
                ok,
                "{name} {} open failed during timing at {size} bytes",
                suite.name()
            );
            black_box(&work);
        });
        rows.push(Row {
            provider: T::PROVIDER,
            build: T::BUILD,
            suite: suite.name(),
            op: "open",
            size,
            ops_per_round: ops,
            ns,
        });
    }
    rows
}

/// The copy that every open row includes, timed alone.
pub fn bench_copy(cfg: &Cfg) -> Vec<Row> {
    let mut rows = Vec::new();
    for &size in &cfg.sizes {
        let mut src = vec![0u8; size];
        fill(&mut src, 0x636f_7079 ^ size as u64);
        let mut dst = vec![0u8; size];
        let (ops, ns) = measure(cfg, &mut || {
            dst.copy_from_slice(black_box(&src[..]));
            black_box(&mut dst);
        });
        rows.push(Row {
            provider: "baseline",
            build: "copy_from_slice of the sealed packet (included in every open row)",
            suite: "memcpy",
            op: "copy",
            size,
            ops_per_round: ops,
            ns,
        });
    }
    rows
}
