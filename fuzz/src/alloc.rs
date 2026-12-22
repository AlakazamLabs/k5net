//! A counting allocator: how many bytes the current thread has asked for since the count
//! was last reset. A target states a bound; an input that makes the code under test ask
//! for more fails. This is how "a stranger makes the responder allocate nothing" and "no
//! input makes a parser allocate without limit" become things a fuzzer can see.
//!
//! It also keeps how many bytes the current thread holds ([`live`]): what it allocated
//! less what it freed. A stateful target, whose state lives on its thread across inputs,
//! reads it to see the memory that state keeps.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static BYTES: Cell<usize> = const { Cell::new(0) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

/// The allocator. It forwards to the system's and counts.
pub struct Counting;

fn note(n: usize) {
    // `try_with`: a thread that is being torn down has no cell any more, and its
    // allocations are not counted.
    let _ = BYTES.try_with(|b| b.set(b.get().saturating_add(n)));
}

fn held(delta: isize) {
    let _ = LIVE.try_with(|b| b.set(b.get().saturating_add(delta)));
}

fn signed(n: usize) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}

// SAFETY: every method forwards its arguments unchanged to `System`, whose contract is
// the one the caller already upholds. The two counters are thread-local cells with const
// initializers, so touching them never allocates and never re-enters this allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        held(signed(layout.size()));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        held(-signed(layout.size()));
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        held(signed(layout.size()));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size.saturating_sub(layout.size()));
        held(signed(new_size) - signed(layout.size()));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Sets this thread's count to zero.
pub fn reset() {
    BYTES.with(|b| b.set(0));
}

/// The bytes this thread has asked for since the last reset.
pub fn taken() -> usize {
    BYTES.with(Cell::get)
}

/// The bytes this thread holds now: allocated less freed, by this thread, since it
/// started (memory freed by another thread than the one that allocated it is counted
/// against the freeing thread).
pub fn live() -> isize {
    LIVE.with(Cell::get)
}
