//! What the lane handles and counter blocks of k5-p (`k5p::handle`) give on their own,
//! with no data loop around them: a program of its own (no test harness), built only with
//! `dev-static-peers` like the other measuring programs, and not run by the gate, which
//! only lints it.
//!
//! **Lanes.** `--lanes N` threads, one a lane, each sealing a packet of `--size` bytes on
//! its own lane and opening it again on the receiving session, in batches of 32, for
//! `--seconds`. Two ways:
//! - `locked`: every lane through one lock around each side's sessions, taken once a
//!   batch, as the data loop takes the endpoint's lock today (`Session::seal_in_place` and
//!   `PeerSessions::open_in_place`, what `Endpoint::seal_ip_in_place` and
//!   `datagram_in_place` call);
//! - `handles`: each lane through its own `TxLane` and `RxLane`, a guard a batch.
//!
//! **Elephant.** One lane, one home thread and `--helpers` helper threads: the home
//! reserves a block of 512 counters a batch, splits it, hands each helper its part over a
//! channel, seals its own, and waits for the helpers; 0 helpers is the home alone.
//!
//! It prints packets and inner Gb/s per second of wall time, and the Rust allocations per
//! packet on the lane threads (helpers' channels excepted). It does not measure the TUN,
//! the sockets or the path manager: only the cipher and the locks.
//!
//! ```text
//! cargo test --locked -p k5-net --features dev-static-peers --profile bench-loop \
//!     --test bench_handles -- --seconds 3 --provider aws-lc
//! ```
//!
//! Options: `--seconds N` (3), `--size N` (1408), `--provider NAME` (the machine's
//! choice), `--chacha` (suite 2), `--only lanes|elephant`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::{Duration, Instant};

use k5p::handle::{Opened, RxLane, SealBlock, TxLane};
use k5p::keys::SessionSecrets;
use k5p::session::{Kind, PeerSessions, Role, Session, SessionParams, Slot};
use k5p::wire::{Class, Suite};
use k5p_crypto::{Selected, Zeroizing};

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call is passed to `System` unchanged; the counter is a thread-local
// `Cell` that is only read and incremented (`try_with` never panics in thread teardown).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocs() -> u64 {
    COUNT.with(Cell::get)
}

const BATCH: usize = 32;
const NOW: u64 = 1_000;

struct Opts {
    seconds: f64,
    size: usize,
    provider: Selected,
    suite: Suite,
    only: Option<String>,
}

fn opts() -> Opts {
    let mut o = Opts {
        seconds: 3.0,
        size: 1408,
        provider: Selected::at_start_up().provider,
        suite: Suite::AesGcm,
        only: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().expect("a value");
        match a.as_str() {
            "--seconds" => o.seconds = val().parse().expect("seconds"),
            "--size" => o.size = val().parse().expect("bytes"),
            "--provider" => o.provider = Selected::from_name(&val()).expect("a provider built in"),
            "--chacha" => o.suite = Suite::ChaChaPoly,
            "--only" => o.only = Some(val()),
            "--nocapture" | "--quiet" | "-q" => {}
            other => panic!("unknown option {other}"),
        }
    }
    assert!(
        o.size.is_multiple_of(16) && o.size > 0,
        "--size is a multiple of 16"
    );
    o
}

fn secrets() -> SessionSecrets {
    SessionSecrets {
        c_i2r: Zeroizing::new([0x61; 32]),
        c_r2i: Zeroizing::new([0x62; 32]),
        exporter: Zeroizing::new([0x63; 32]),
    }
}

/// A sending and a receiving side, each a peer's current normal session of `lanes`.
fn sides(o: &Opts, lanes: u8) -> (PeerSessions, PeerSessions) {
    let side = |role, local, remote| {
        let params = SessionParams::new(o.suite, role, Kind::Normal, local, remote, secrets(), 0)
            .with_lanes(lanes);
        let mut s = PeerSessions::new();
        s.install(Session::new(&o.provider, params).expect("a session"), 0);
        s
    };
    (
        side(Role::Initiator, 0xA0A0_A0A0, 0xB0B0_B0B0),
        side(Role::Responder, 0xB0B0_B0B0, 0xA0A0_A0A0),
    )
}

fn buffers(o: &Opts, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let mut b = vec![0u8; 16 + o.size + 16];
            b[16] = 0x45;
            b[17] = i as u8;
            b
        })
        .collect()
}

/// One lane's work in a batch: seal each buffer, then open it again.
enum Way<'a> {
    Locked(&'a Mutex<PeerSessions>, &'a Mutex<PeerSessions>),
    Handles(&'a TxLane, &'a RxLane),
}

fn batch(o: &Opts, way: &Way<'_>, lane: u8, bufs: &mut [Vec<u8>]) -> u64 {
    let p = &o.provider;
    let mut opened = 0;
    match way {
        Way::Locked(tx, rx) => {
            {
                let mut t = tx.lock().expect("the sender's lock");
                let s = t.get_mut(Slot::Current).expect("a session");
                for b in bufs.iter_mut() {
                    b[16..16 + o.size].fill(0x5c);
                    s.seal_in_place(p, Class::Ip, false, lane, b, NOW)
                        .expect("sealed");
                }
            }
            let mut r = rx.lock().expect("the receiver's lock");
            for b in bufs.iter_mut() {
                if r.open_in_place(p, b, NOW).is_ok() {
                    opened += 1;
                }
            }
        }
        Way::Handles(tx, rx) => {
            {
                let mut g = tx.lock().expect("live");
                for b in bufs.iter_mut() {
                    b[16..16 + o.size].fill(0x5c);
                    g.seal_in_place(p, Class::Ip, b, NOW).expect("sealed");
                }
            }
            let mut g = rx.lock().expect("live");
            for b in bufs.iter_mut() {
                if matches!(g.open_in_place(p, b, NOW), Opened::Ip { .. }) {
                    opened += 1;
                }
            }
        }
    }
    opened
}

fn lanes(o: &Opts, n: u8, handles: bool) {
    let (tx_side, rx_side) = sides(o, n);
    let txs: Vec<TxLane> = (0..n)
        .map(|l| {
            tx_side
                .get(Slot::Current)
                .and_then(|s| s.tx_lane(l))
                .expect("tx")
        })
        .collect();
    let drops = Arc::new(AtomicU64::new(0));
    let rxs: Vec<RxLane> = (0..n)
        .map(|l| {
            rx_side
                .get(Slot::Current)
                .and_then(|s| s.rx_lane(l, [0x77; 16], Arc::clone(&drops)))
                .expect("rx")
        })
        .collect();
    let (tx_lock, rx_lock) = (Mutex::new(tx_side), Mutex::new(rx_side));
    let stop = AtomicBool::new(false);
    let start = Barrier::new(usize::from(n) + 1);
    let results: Vec<(u64, u64, Duration)> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..n)
            .map(|l| {
                let (txs, rxs, tx_lock, rx_lock, stop, start) =
                    (&txs, &rxs, &tx_lock, &rx_lock, &stop, &start);
                s.spawn(move || {
                    let way = if handles {
                        Way::Handles(&txs[usize::from(l)], &rxs[usize::from(l)])
                    } else {
                        Way::Locked(tx_lock, rx_lock)
                    };
                    let mut bufs = buffers(o, BATCH);
                    // A first batch, outside the count.
                    batch(o, &way, l, &mut bufs);
                    start.wait();
                    let (a0, t0) = (allocs(), Instant::now());
                    let mut packets = 0;
                    while !stop.load(Ordering::Relaxed) {
                        packets += batch(o, &way, l, &mut bufs);
                    }
                    (packets, allocs() - a0, t0.elapsed())
                })
            })
            .collect();
        start.wait();
        std::thread::sleep(Duration::from_secs_f64(o.seconds));
        stop.store(true, Ordering::Relaxed);
        threads
            .into_iter()
            .map(|t| t.join().expect("a lane thread"))
            .collect()
    });
    let packets: u64 = results.iter().map(|r| r.0).sum();
    let allocations: u64 = results.iter().map(|r| r.1).sum();
    let secs = results
        .iter()
        .map(|r| r.2.as_secs_f64())
        .fold(0.0, f64::max);
    let pps = packets as f64 / secs;
    let per_lane: Vec<String> = results
        .iter()
        .map(|r| format!("{:.0}", r.0 as f64 / r.2.as_secs_f64()))
        .collect();
    println!(
        "LANES way={} lanes={n} pps={pps:.0} gbps={:.2} per_lane_pps=[{}] allocs_per_packet={:.6} drops={}",
        if handles { "handles" } else { "locked" },
        pps * (o.size * 8) as f64 / 1e9,
        per_lane.join(","),
        allocations as f64 / packets.max(1) as f64,
        drops.load(Ordering::Relaxed),
    );
}

fn elephant(o: &Opts, helpers: usize) {
    let (tx_side, _rx_side) = sides(o, 1);
    let tx = tx_side
        .get(Slot::Current)
        .and_then(|s| s.tx_lane(0))
        .expect("tx");
    const BLOCK: u32 = 512;
    let per = BLOCK as usize / (helpers + 1);
    let p = &o.provider;
    let stop_flag = AtomicBool::new(false);
    let (stop, tx) = (&stop_flag, &tx);
    let (done_tx, done_rx) = mpsc::channel::<usize>();
    let work: Vec<(mpsc::Sender<SealBlock>, mpsc::Receiver<SealBlock>)> =
        (0..helpers).map(|_| mpsc::channel()).collect();
    let (senders, receivers): (Vec<_>, Vec<_>) = work.into_iter().unzip();
    let (packets, secs, home_allocs) = std::thread::scope(|s| {
        for rx in receivers {
            let done = done_tx.clone();
            s.spawn(move || {
                let mut bufs = buffers(o, BLOCK as usize);
                while let Ok(mut block) = rx.recv() {
                    let mut n = 0;
                    for b in bufs.iter_mut() {
                        if block.remaining() == 0 {
                            break;
                        }
                        b[16..16 + o.size].fill(0x5c);
                        block.seal_in_place(p, b, NOW).expect("sealed");
                        n += 1;
                    }
                    done.send(n).expect("the home waits");
                }
            });
        }
        let home = s.spawn(move || {
            let mut bufs = buffers(o, BLOCK as usize);
            let mut packets = 0u64;
            let t0 = Instant::now();
            let mut a0 = allocs();
            let mut first = true;
            while !stop.load(Ordering::Relaxed) {
                let mut block = tx
                    .lock()
                    .expect("live")
                    .reserve(p, Class::Ip, BLOCK, NOW)
                    .expect("a block");
                for h in &senders {
                    h.send(block.split_off_front(per as u32)).expect("a helper");
                }
                let mut n = 0;
                for b in bufs.iter_mut() {
                    if block.remaining() == 0 {
                        break;
                    }
                    b[16..16 + o.size].fill(0x5c);
                    block.seal_in_place(p, b, NOW).expect("sealed");
                    n += 1;
                }
                for _ in 0..senders.len() {
                    n += done_rx.recv().expect("a helper's count");
                }
                packets += n as u64;
                if first {
                    // The channels' first blocks are set-up, not per packet.
                    a0 = allocs();
                    first = false;
                }
            }
            drop(senders);
            (packets, t0.elapsed().as_secs_f64(), allocs() - a0)
        });
        std::thread::sleep(Duration::from_secs_f64(o.seconds));
        stop.store(true, Ordering::Relaxed);
        home.join().expect("the home")
    });
    let pps = packets as f64 / secs;
    println!(
        "ELEPHANT helpers={helpers} pps={pps:.0} gbps={:.2} home_allocs_per_packet={:.6}",
        pps * (o.size * 8) as f64 / 1e9,
        home_allocs as f64 / packets.max(1) as f64,
    );
}

fn main() {
    let o = opts();
    println!(
        "provider: {}; suite: {:?}; size: {}; seconds: {}; cpus: {}",
        o.provider,
        o.suite,
        o.size,
        o.seconds,
        std::thread::available_parallelism().map_or(0, |n| n.get())
    );
    if o.only.as_deref() != Some("elephant") {
        for n in [1u8, 2, 4, 8] {
            lanes(&o, n, false);
            lanes(&o, n, true);
        }
    }
    if o.only.as_deref() != Some("lanes") {
        for h in 0..=3 {
            elephant(&o, h);
        }
    }
}
