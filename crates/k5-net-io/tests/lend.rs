//! Helper threads made once (`k5net_io::lend::Helpers`): a call that hands each helper a
//! job borrowing the caller's buffer allocates nothing, on any thread, once the helpers
//! are made and have run once. A counting global allocator, process-wide (the helpers'
//! threads count too), does the counting; this file has one test, so nothing else runs
//! beside it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

use k5net_io::lend::Helpers;

static COUNT: AtomicU64 = AtomicU64::new(0);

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

fn round(h: &mut Helpers, buf: &mut [u8], k: u8) {
    let (a, rest) = buf.split_at_mut(4096);
    let (b, rest) = rest.split_at_mut(4096);
    let (c, d) = rest.split_at_mut(4096);
    let mut fa = || a.iter_mut().for_each(|x| *x = x.wrapping_add(k));
    let mut fb = || b.iter_mut().for_each(|x| *x = x.wrapping_add(k));
    let mut fc = || c.iter_mut().for_each(|x| *x = x.wrapping_add(k));
    let mut jobs: [&mut (dyn FnMut() + Send); 3] = [&mut fa, &mut fb, &mut fc];
    h.run(&mut jobs, || {
        d.iter_mut().for_each(|x| *x = x.wrapping_add(k))
    });
}

#[test]
fn a_call_allocates_nothing_on_any_thread() {
    let mut h = Helpers::new(3, "lend-a").unwrap();
    let mut buf = vec![0u8; 4 * 4096];
    // The first calls may set up what the lock and the condition variable need lazily
    // (on macOS a pthread mutex is made at its first use).
    for k in 0..10 {
        round(&mut h, &mut buf, k);
    }
    let before = COUNT.load(Ordering::SeqCst);
    for _ in 0..1000 {
        round(&mut h, &mut buf, 1);
    }
    let spent = COUNT.load(Ordering::SeqCst) - before;
    let base: u32 = (0..10u32).sum();
    let want = ((base + 1000) % 256) as u8;
    assert!(
        buf.iter().all(|x| *x == want),
        "every byte changed each call"
    );
    println!("allocations in 1000 calls of 3 helpers and home: {spent}");
    assert_eq!(spent, 0, "a call allocates nothing");
}
