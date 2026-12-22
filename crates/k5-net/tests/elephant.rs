//! Elephant splitting (`k5net_daemon::elephant`) against real K5P sessions: a run of one
//! lane's batch sealed by helper threads from blocks of counters and by the home through
//! its handle guard. The run's counters rise in send order with no gap, the receiving
//! side opens every packet, no more than 4 blocks of the lane are ever out, and once the
//! helpers have run a call allocates nothing on any thread.
//!
//! The tests take one lock each, so they run one at a time: the allocation count is
//! process-wide (the helpers' threads count too).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use k5net_daemon::elephant::{self, MIN_PART, Outcome, Run};
use k5net_io::lend::Helpers;
use k5p::handle::{Opened, RxLane, TxLane};
use k5p::keys::SessionSecrets;
use k5p::session::{Kind, PeerSessions, Role, Session, SessionParams, Slot};
use k5p::wire::Suite;
use k5p_crypto::{Selected, Zeroizing};

static COUNT: AtomicU64 = AtomicU64::new(0);
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

struct Counting;

// SAFETY: every method forwards its arguments unchanged to `System`, whose contract is
// the one the caller already upholds. The counter is a static atomic: touching it never
// allocates and never re-enters this allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNT.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNT.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const SLOT: usize = 2048;
const PLAIN: usize = 1408;
const WIRE: usize = 16 + PLAIN + 16;
const NOW: u64 = 1_000;

fn secrets() -> SessionSecrets {
    SessionSecrets {
        c_i2r: Zeroizing::new([0x61; 32]),
        c_r2i: Zeroizing::new([0x62; 32]),
        exporter: Zeroizing::new([0x63; 32]),
    }
}

fn session(p: &Selected, role: Role, local: u32, remote: u32, at: u64) -> Session {
    let params = SessionParams::new(
        Suite::AesGcm,
        role,
        Kind::Normal,
        local,
        remote,
        secrets(),
        at,
    )
    .with_lanes(1);
    Session::new(p, params).expect("a session")
}

/// A sending and a receiving side, each a peer's current normal session of one lane.
fn sides(p: &Selected) -> (PeerSessions, PeerSessions) {
    let mut tx = PeerSessions::new();
    tx.install(session(p, Role::Initiator, 0xA0A0_A0A0, 0xB0B0_B0B0, 0), 0);
    let mut rx = PeerSessions::new();
    rx.install(session(p, Role::Responder, 0xB0B0_B0B0, 0xA0A0_A0A0, 0), 0);
    (tx, rx)
}

fn handles(tx: &PeerSessions, rx: &PeerSessions) -> (TxLane, RxLane) {
    let t = tx
        .get(Slot::Current)
        .and_then(|s| s.tx_lane(0))
        .expect("tx");
    let drops = Arc::new(AtomicU64::new(0));
    let r = rx
        .get(Slot::Current)
        .and_then(|s| s.rx_lane(0, [0x77; 16], drops))
        .expect("rx");
    (t, r)
}

/// `n` slots, each a packet whose plaintext is its number and the round, repeated.
fn fill(slab: &mut [u8], n: usize, round: u8) {
    for i in 0..n {
        let s = &mut slab[i * SLOT..i * SLOT + WIRE];
        s[..16].fill(0);
        s[16..16 + PLAIN].fill(i as u8 ^ round);
        s[16] = 0x45;
        s[16 + PLAIN..].fill(0);
    }
}

/// Opens slots `slots` in that order on the receiving side: each must be an IP packet
/// with the plaintext `fill` gave it.
fn open_all(p: &Selected, rx: &RxLane, slab: &mut [u8], slots: &[u32], round: u8) {
    let mut g = rx.lock().expect("live");
    for &s in slots {
        let s = s as usize;
        let pkt = &mut slab[s * SLOT..s * SLOT + WIRE];
        match g.open_in_place(p, pkt, NOW) {
            Opened::Ip { range, .. } => {
                assert_eq!(range, 16..16 + PLAIN, "slot {s}");
                assert_eq!(pkt[16], 0x45);
                assert!(
                    pkt[17..16 + PLAIN].iter().all(|b| *b == s as u8 ^ round),
                    "slot {s}: the plaintext"
                );
            }
            other => panic!("slot {s}: {other:?}"),
        }
    }
}

/// The counters of `out` rise by one each, from the first.
fn consecutive(out: &[Outcome]) -> u64 {
    let Outcome::Sealed(first) = out[0] else {
        panic!("not sealed: {:?}", out[0]);
    };
    for (i, o) in out.iter().enumerate() {
        assert_eq!(*o, Outcome::Sealed(first + i as u64), "position {i}");
    }
    first
}

#[test]
fn a_split_run_rises_in_send_order_and_the_receiver_takes_all_of_it() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let p = Selected::at_start_up().provider;
    let (tx_side, rx_side) = sides(&p);
    let (tx, rx) = handles(&tx_side, &rx_side);
    let n = 512;
    let mut slab = vec![0u8; n * SLOT];
    let slots: Vec<u32> = (0..n as u32).collect();
    let lens = vec![WIRE as u32; n];
    let mut out = vec![Outcome::Endpoint; n];
    let mut next = None;
    let mut round = 0u8;
    for helpers in 1..=3usize {
        let mut h = Helpers::new(helpers, "elephant-t").unwrap();
        for len in [n, 300, 4 * MIN_PART, 100] {
            round = round.wrapping_add(1);
            fill(&mut slab, n, round);
            let guard = tx.lock().expect("live");
            let r = elephant::seal_split(
                &mut h,
                guard,
                &p,
                Run {
                    slab: &mut slab,
                    slot: SLOT,
                    slots: &slots[..len],
                    lens: &lens[..len],
                },
                NOW,
                &mut out,
            );
            let sealers = helpers + 1;
            assert_eq!(r.sealed, len, "{helpers} helpers, {len}: every packet");
            assert_eq!(r.refused + r.endpoint + r.burned as usize, 0);
            assert_eq!(r.blocks as usize, helpers, "one block a helper");
            assert!(r.max_out <= 4, "at most 4 blocks of a lane out");
            let per = len.div_ceil(sealers);
            assert_eq!(
                r.by_helpers,
                per * helpers,
                "the helpers sealed their parts"
            );
            let first = consecutive(&out[..len]);
            if let Some(want) = next {
                assert_eq!(first, want, "no counter skipped between runs");
            }
            next = Some(first + len as u64);
            open_all(&p, &rx, &mut slab, &slots[..len], round);
        }
    }
}

/// A run whose slots don't rise, or too short to share, is sealed by the home alone,
/// through the guard, in send order.
#[test]
fn a_run_that_cannot_be_cut_is_sealed_at_home() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let p = Selected::at_start_up().provider;
    let (tx_side, rx_side) = sides(&p);
    let (tx, rx) = handles(&tx_side, &rx_side);
    let mut h = Helpers::new(3, "elephant-t").unwrap();
    let n = 128;
    let mut slab = vec![0u8; n * SLOT];
    let lens = vec![WIRE as u32; n];
    let mut out = vec![Outcome::Endpoint; n];
    // Falling slots.
    let falling: Vec<u32> = (0..n as u32).rev().collect();
    fill(&mut slab, n, 9);
    let r = elephant::seal_split(
        &mut h,
        tx.lock().expect("live"),
        &p,
        Run {
            slab: &mut slab,
            slot: SLOT,
            slots: &falling,
            lens: &lens,
        },
        NOW,
        &mut out,
    );
    assert_eq!((r.blocks, r.by_helpers, r.sealed), (0, 0, n));
    consecutive(&out[..n]);
    open_all(&p, &rx, &mut slab, &falling, 9);
    // Too short: fewer than MIN_PART a sealer.
    let short = 4 * MIN_PART - 1;
    let rising: Vec<u32> = (0..short as u32).collect();
    fill(&mut slab, n, 10);
    let r = elephant::seal_split(
        &mut h,
        tx.lock().expect("live"),
        &p,
        Run {
            slab: &mut slab,
            slot: SLOT,
            slots: &rising,
            lens: &lens[..short],
        },
        NOW,
        &mut out,
    );
    assert_eq!((r.blocks, r.sealed), (0, short));
    open_all(&p, &rx, &mut slab, &rising, 10);
}

/// When the handle's session is replaced while its guard is held, the guard's next seal
/// answers `Gone` (handle contract 6): every packet of the run is left for the endpoint,
/// as it was, and no block is reserved.
#[test]
fn a_replaced_session_leaves_the_run_for_the_endpoint() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let p = Selected::at_start_up().provider;
    let (mut tx_side, rx_side) = sides(&p);
    let (tx, _rx) = handles(&tx_side, &rx_side);
    let mut h = Helpers::new(2, "elephant-t").unwrap();
    let n = 96;
    let mut slab = vec![0u8; n * SLOT];
    let slots: Vec<u32> = (0..n as u32).collect();
    let lens = vec![WIRE as u32; n];
    let mut out = vec![Outcome::Sealed(0); n];
    fill(&mut slab, n, 3);
    let before = slab.clone();
    let guard = tx.lock().expect("live");
    tx_side.install(
        session(&p, Role::Initiator, 0xA1A1_A1A1, 0xB1B1_B1B1, 10),
        10,
    );
    let r = elephant::seal_split(
        &mut h,
        guard,
        &p,
        Run {
            slab: &mut slab,
            slot: SLOT,
            slots: &slots,
            lens: &lens,
        },
        NOW,
        &mut out,
    );
    assert_eq!((r.sealed, r.blocks, r.endpoint), (0, 0, n));
    assert!(out.iter().all(|o| *o == Outcome::Endpoint));
    assert!(slab == before, "every packet left as it was");
    assert!(tx.lock().is_err(), "and the handle is gone");
}

/// Once the helpers have run, sealing a split run allocates nothing, on the home's
/// thread or the helpers'.
#[test]
fn a_split_run_allocates_nothing() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let p = Selected::at_start_up().provider;
    let (tx_side, _rx_side) = sides(&p);
    let tx = tx_side
        .get(Slot::Current)
        .and_then(|s| s.tx_lane(0))
        .expect("tx");
    let mut h = Helpers::new(3, "elephant-t").unwrap();
    let n = 512;
    let mut slab = vec![0u8; n * SLOT];
    let slots: Vec<u32> = (0..n as u32).collect();
    let lens = vec![WIRE as u32; n];
    let mut out = vec![Outcome::Endpoint; n];
    let mut round = |slab: &mut [u8], out: &mut [Outcome]| {
        fill(slab, n, 1);
        let r = elephant::seal_split(
            &mut h,
            tx.lock().expect("live"),
            &p,
            Run {
                slab,
                slot: SLOT,
                slots: &slots,
                lens: &lens,
            },
            NOW,
            out,
        );
        assert_eq!((r.sealed, r.blocks), (n, 3));
    };
    for _ in 0..5 {
        round(&mut slab, &mut out);
    }
    let before = COUNT.load(Ordering::SeqCst);
    for _ in 0..100 {
        round(&mut slab, &mut out);
    }
    let spent = COUNT.load(Ordering::SeqCst) - before;
    println!("allocations in 100 split runs of {n} packets over 3 helpers: {spent}");
    assert_eq!(spent, 0, "a split run allocates nothing");
}
