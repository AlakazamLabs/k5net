//! No allocation after set-up: a steady-state loop of the classifier, the queues, the
//! pacer and ECN (new flows and evictions, latency and bulk, trains cut short and
//! committed, drops, pacing turned on and off) allocates zero bytes. A counting global
//! allocator, per thread, does the counting.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use k5net_traffic::{
    Config, Decap, EcnCounts, FlowConfig, Interval, Pick, Traffic, decapsulate, outer_tos,
};

thread_local! {
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every method forwards its arguments unchanged to `System`, whose contract is
// the one the caller already upholds. The counter is a thread-local `Cell<usize>` with a
// const initializer, so touching it never allocates and never re-enters this allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get() + layout.size()));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get() + layout.size()));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get() + new_size));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocated() -> usize {
    BYTES.with(Cell::get)
}

const MS: u64 = 1_000_000;

fn packet(sport: u16, tos: u8, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[1] = tos;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[9] = 17;
    p[12..16].copy_from_slice(&[198, 18, 0, 1]);
    p[16..20].copy_from_slice(&[198, 18, 0, 2]);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p
}

/// One round: 300 packets of many flows (some new, so the small table evicts), trains
/// of every size with some cut short, drops taken back, a report, and ECN both ways.
fn round(t: &mut Traffic, k: u64, pkts: &mut [Vec<u8>], ecn: &mut EcnCounts) -> usize {
    let now = k * 50 * MS;
    let mut picks = [Pick::EMPTY; 64];
    let mut moved = 0;
    for (h, p) in pkts.iter_mut().enumerate() {
        // A new source port every round for a third of the flows: new flows, evictions.
        if h.is_multiple_of(3) {
            let s = (k as u16).wrapping_mul(7).wrapping_add(h as u16);
            p[20..22].copy_from_slice(&s.to_be_bytes());
        }
        let _ = t.enqueue(now + h as u64, p, h as u32);
        if h.is_multiple_of(7) {
            let tr = t.train(now + h as u64, 1 + h % 40, &mut picks);
            t.commit(now + h as u64, tr.picks / 2);
            moved += tr.picks;
        }
        let _ = outer_tos(p);
        if decapsulate(3, p, ecn) == Decap::Drop {
            moved += 1;
        }
    }
    loop {
        let tr = t.train(now + 40 * MS, picks.len(), &mut picks);
        t.commit(now + 40 * MS, tr.picks);
        moved += tr.picks;
        if tr.picks == 0 {
            break;
        }
    }
    while t.pop_dropped().is_some() {}
    // Lossy reports for a while, then clean ones: pacing goes on and off.
    let lossy = (k / 30).is_multiple_of(2);
    let sent = moved as u64;
    let delivered = if lossy { sent * 9 / 10 } else { sent };
    // The report comes after this round's sends (its lane record counts them).
    t.on_rate(now + 45 * MS, 1_000_000);
    t.on_interval(now + 45 * MS, Interval { sent, delivered });
    moved
}

#[test]
fn steady_state_allocates_nothing() {
    let cfg = Config {
        flows: FlowConfig {
            entries: 64,
            ..FlowConfig::default()
        },
        ..Config::default()
    };
    let mut t = Traffic::new(cfg, [7; 16]);
    let mut pkts: Vec<Vec<u8>> = (0..300u16)
        .map(|h| match h % 4 {
            0 => packet(h, 0, 1400),
            1 => packet(h, 46 << 2, 120),
            2 => packet(h, 2, 80),
            _ => packet(h, 3, 600),
        })
        .collect();
    let mut ecn = EcnCounts::default();
    // Warm up, then count.
    for k in 0..5 {
        round(&mut t, k, &mut pkts, &mut ecn);
    }
    let before = allocated();
    let mut moved = 0;
    for k in 5..105 {
        moved += round(&mut t, k, &mut pkts, &mut ecn);
    }
    let after = allocated();
    let st = t.stats();
    let fs = t.flow_stats();
    let ps = t.pacer().stats();
    println!(
        "alloc: {} bytes over 100 rounds; moved {moved}; {st:?}; {fs:?}; {ps:?}",
        after - before
    );
    assert_eq!(after - before, 0, "the steady state allocated");
    assert!(moved > 10_000);
    assert!(fs.evicted > 0, "the table evicted");
    assert!(
        ps.turned_on > 0 && ps.turned_off > 0,
        "pacing went on and off"
    );
    assert!(st.dropped_stale + st.dropped_bulk_full + st.dropped_latency_full > 0);
}
