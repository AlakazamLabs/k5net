//! How long `PeerSessions::next_deadline` takes, alone and while every receiving lane is busy
//! opening packets on other threads. A data loop asks it once a pass, so a wait behind a
//! lane's lock is a wait of the whole loop.
//!
//! Run on an idle machine: `cargo run --release -p k5-p --example deadline_bench`.
//! It prints one `RESULT` line for each case and exits non-zero if a case measured nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use k5p::keys::session_secrets;
use k5p::session::{Kind, PeerSessions, Role, Session, SessionParams};
use k5p::wire::{Class, Suite, TransportHeader};
use k5p_crypto::RustCrypto;

const LANES: u8 = 4;
const INDEX: u32 = 7;
const RUN: Duration = Duration::from_secs(3);
const PAYLOAD: usize = 1_400;

/// The calls' times in nanoseconds: how many, their sum, the largest, and counts by
/// power of two for the 99th and 99.9th percentiles.
struct Times {
    count: u64,
    sum: u64,
    max: u64,
    by_log2: [u64; 64],
}

impl Times {
    fn new() -> Self {
        Times {
            count: 0,
            sum: 0,
            max: 0,
            by_log2: [0; 64],
        }
    }

    fn note(&mut self, nanos: u64) {
        self.count += 1;
        self.sum += nanos;
        self.max = self.max.max(nanos);
        let log2 = usize::try_from(nanos.max(1).ilog2()).unwrap_or(63);
        self.by_log2[log2] += 1;
    }

    /// The upper edge of the bucket that holds the given share of the calls.
    fn at_most(&self, per_thousand: u64) -> u64 {
        let wanted = self.count * per_thousand / 1_000;
        let mut seen = 0;
        for (log2, n) in self.by_log2.iter().enumerate() {
            seen += n;
            if seen >= wanted {
                return 1 << (log2 + 1);
            }
        }
        self.max
    }
}

fn measure(sessions: &PeerSessions) -> Times {
    let mut times = Times::new();
    let end = Instant::now() + RUN;
    while Instant::now() < end {
        for _ in 0..1_000 {
            let start = Instant::now();
            let at = sessions.next_deadline();
            let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            std::hint::black_box(at);
            times.note(nanos);
        }
    }
    times
}

fn report(case: &str, times: &Times, opened: u64) -> bool {
    if times.count == 0 {
        println!("RESULT {case}: nothing measured");
        return false;
    }
    println!(
        "RESULT {case}: calls={} mean_ns={} p99_ns<={} p999_ns<={} max_ns={} opens_by_other_threads={opened}",
        times.count,
        times.sum / times.count,
        times.at_most(990),
        times.at_most(999),
        times.max,
    );
    true
}

fn main() {
    let p = RustCrypto;
    let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("the session's secrets");
    let params = SessionParams::new(
        Suite::ChaChaPoly,
        Role::Responder,
        Kind::Normal,
        INDEX,
        9,
        secrets,
        0,
    )
    .with_lanes(LANES);
    let session = Session::new(&p, params).expect("a session");
    let drops = Arc::new(AtomicU64::new(0));
    let handles: Vec<_> = (0..LANES)
        .map(|lane| {
            session
                .rx_lane(lane, [0xaa; 16], Arc::clone(&drops))
                .expect("a lane of the session")
        })
        .collect();
    let mut sessions = PeerSessions::new();
    sessions.install(session, 0);

    println!(
        "box: {} lanes, {PAYLOAD}-byte packets, {} s a case",
        LANES,
        RUN.as_secs()
    );
    let quiet = measure(&sessions);
    let mut ok = report("quiet", &quiet, 0);

    // Every lane busy: one thread a lane, each holding its lane's lock for one AEAD
    // attempt after another. The packets are not authentic; the lock is held as long.
    let stop = Arc::new(AtomicBool::new(false));
    let opened = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = handles
        .into_iter()
        .enumerate()
        .map(|(lane, handle)| {
            let stop = Arc::clone(&stop);
            let opened = Arc::clone(&opened);
            thread::spawn(move || {
                let lane = u8::try_from(lane).expect("a lane number");
                let mut counter = 1u64;
                let mut packet = Vec::with_capacity(PAYLOAD + 64);
                while !stop.load(Ordering::Relaxed) {
                    let header = TransportHeader {
                        class: Class::Ip,
                        probe: false,
                        lane,
                        phase: 0,
                        receiver_index: INDEX,
                        counter,
                    };
                    packet.clear();
                    packet.extend_from_slice(&header.encode());
                    packet.resize(packet.len() + PAYLOAD, 0x45);
                    let Ok(mut guard) = handle.lock() else {
                        break;
                    };
                    std::hint::black_box(guard.open_in_place(&RustCrypto, &mut packet, 0));
                    drop(guard);
                    counter += 1;
                    opened.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    let busy = measure(&sessions);
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().expect("a worker thread");
    }
    ok &= report("every-lane-busy", &busy, opened.load(Ordering::Relaxed));
    if !ok || opened.load(Ordering::Relaxed) == 0 {
        eprintln!("a case measured nothing, or no packet was tried on the other threads");
        std::process::exit(1);
    }
}
