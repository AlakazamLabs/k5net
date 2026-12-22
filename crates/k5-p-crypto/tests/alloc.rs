//! What each provider allocates per AEAD call, counted twice: Rust's allocations by a
//! counting global allocator, and AWS-LC's own (`OPENSSL_malloc`, which doesn't go
//! through Rust's allocator) by allocation functions given to AWS-LC with
//! `CRYPTO_set_mem_functions` before it allocates anything.
//!
//! One test function, so that nothing else in this binary calls AWS-LC first.
//!
//! What it finds, and asserts so that a change is noticed:
//! - the development provider and `ring` allocate nothing per call, in Rust or C;
//! - `aws-lc` allocates nothing in Rust, but exactly one AWS-LC allocation per AEAD call:
//!   `aws-lc-rs` builds a fresh `EVP_AEAD_CTX` with `OPENSSL_malloc` for every key it is
//!   given, and the `Provider` interface gives the key on every call;
//! - with the key set up once (`Provider::aead_key`, then `aead_seal_with` and
//!   `aead_open_with`: what a lane key does; and an `aws-lc-rs`
//!   `LessSafeKey` kept between calls), seal and open allocate nothing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicU64, Ordering};

use k5p_crypto::providers::{AwsLc, Ring, RustCrypto, Selected};
use k5p_crypto::{AeadAlg, Provider};

thread_local! {
    static RUST: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call is passed to `System` unchanged; the counter is a thread-local
// `Cell` that is only read and incremented (`try_with` never panics in thread teardown).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = RUST.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = RUST.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = RUST.try_with(|c| c.set(c.get() + 1));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// AWS-LC's allocations, on every thread.
static C_ALLOCS: AtomicU64 = AtomicU64::new(0);

/// Each block AWS-LC gets starts with this header, which holds the size asked for, so
/// that `free` and `realloc` (which get only the pointer) can rebuild the layout.
const HEADER: usize = 16;

fn c_layout(size: usize) -> Option<Layout> {
    Layout::from_size_align(size.checked_add(HEADER)?, HEADER).ok()
}

/// AWS-LC's `malloc`.
///
/// # Safety
/// Called by AWS-LC only, as `malloc`.
unsafe extern "C" fn c_malloc(size: usize, _file: *const c_char, _line: c_int) -> *mut c_void {
    C_ALLOCS.fetch_add(1, Ordering::Relaxed);
    let Some(layout) = c_layout(size) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has a non-zero size (at least HEADER).
    let base = unsafe { System.alloc(layout) };
    if base.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: `base` is valid for `HEADER + size` bytes and aligned to 16, so the header
    // write is in bounds and aligned, and `base + HEADER` is in the same block.
    unsafe {
        base.cast::<usize>().write(size);
        base.add(HEADER).cast()
    }
}

/// AWS-LC's `free`.
///
/// # Safety
/// `ptr` is null or came from `c_malloc` or `c_realloc`.
unsafe extern "C" fn c_free(ptr: *mut c_void, _file: *const c_char, _line: c_int) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` came from `c_malloc`/`c_realloc`, so `ptr - HEADER` is the block's
    // start, which holds its size, and the block was allocated with that size's layout.
    unsafe {
        let base = ptr.cast::<u8>().sub(HEADER);
        let size = base.cast::<usize>().read();
        System.dealloc(
            base,
            c_layout(size).expect("the layout it was allocated with"),
        );
    }
}

/// AWS-LC's `realloc`.
///
/// # Safety
/// `ptr` is null or came from `c_malloc` or `c_realloc`.
unsafe extern "C" fn c_realloc(
    ptr: *mut c_void,
    size: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_void {
    if ptr.is_null() {
        // SAFETY: as `c_malloc`.
        return unsafe { c_malloc(size, file, line) };
    }
    C_ALLOCS.fetch_add(1, Ordering::Relaxed);
    let Some(new) = c_layout(size) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `ptr` came from `c_malloc`/`c_realloc` (the caller's contract), so its
    // block starts HEADER bytes before it with the old size there; `System.realloc` gets
    // that block with the layout it was allocated with and a non-zero new size, and the
    // new block is valid and aligned for the header write.
    unsafe {
        let base = ptr.cast::<u8>().sub(HEADER);
        let old = c_layout(base.cast::<usize>().read()).expect("the layout it was allocated with");
        let moved = System.realloc(base, old, new.size());
        if moved.is_null() {
            return std::ptr::null_mut();
        }
        moved.cast::<usize>().write(size);
        moved.add(HEADER).cast()
    }
}

fn counts() -> (u64, u64) {
    (RUST.with(Cell::get), C_ALLOCS.load(Ordering::Relaxed))
}

/// Rust and AWS-LC allocations over `n` seals and `n` opens of a 1408-byte packet.
fn per_packets<P: Provider>(p: &P, alg: AeadAlg, n: u64) -> (u64, u64) {
    let key = [0x42u8; 32];
    let aad = [0x17u8; 16];
    let mut buf = vec![0u8; 1408];
    // One round first, so a one-time set-up (CPU detection, a thread's first use) isn't
    // counted as per packet.
    let tag = p.aead_seal(alg, &key, &[0; 12], &aad, &mut buf);
    p.aead_open(alg, &key, &[0; 12], &aad, &mut buf, &tag)
        .expect("opens");
    let before = counts();
    for i in 0..n {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&i.to_be_bytes());
        let tag = p.aead_seal(alg, &key, &nonce, &aad, &mut buf);
        p.aead_open(alg, &key, &nonce, &aad, &mut buf, &tag)
            .expect("opens");
    }
    let after = counts();
    (after.0 - before.0, after.1 - before.1)
}

/// The same with a key set up once by `Provider::aead_key` (made outside the count, as a
/// lane key is made once per phase).
fn per_packets_prepared(p: &dyn Provider, alg: AeadAlg, n: u64) -> (u64, u64) {
    let key = p.aead_key(alg, &[0x42u8; 32]).expect("a prepared key");
    let aad = [0x17u8; 16];
    let mut buf = vec![0u8; 1408];
    let tag = p
        .aead_seal_with(&key, &[0; 12], &aad, &mut buf)
        .expect("seals");
    p.aead_open_with(&key, &[0; 12], &aad, &mut buf, &tag)
        .expect("opens");
    let before = counts();
    for i in 0..n {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&i.to_be_bytes());
        let tag = p
            .aead_seal_with(&key, &nonce, &aad, &mut buf)
            .expect("seals");
        p.aead_open_with(&key, &nonce, &aad, &mut buf, &tag)
            .expect("opens");
    }
    let after = counts();
    (after.0 - before.0, after.1 - before.1)
}

#[test]
fn allocations_per_aead_call() {
    let m: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = c_malloc;
    let r: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void =
        c_realloc;
    let f: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) = c_free;
    // SAFETY: the three functions behave as malloc, realloc and free (each block carries
    // its size), and nothing in this process has called AWS-LC yet: this is the binary's
    // only test, and this is its first statement, so no block from the default allocator
    // can reach `c_free`.
    let set = unsafe { aws_lc_sys::CRYPTO_set_mem_functions(Some(m), Some(r), Some(f)) };
    assert_eq!(set, 1, "AWS-LC took the counting allocation functions");

    const N: u64 = 1000;
    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        for (name, (rust, c)) in [
            ("rustcrypto", per_packets(&RustCrypto, alg, N)),
            ("ring", per_packets(&Ring, alg, N)),
            ("aws-lc", per_packets(&AwsLc, alg, N)),
            ("selected ring", per_packets(&Selected::Ring, alg, N)),
            ("selected aws-lc", per_packets(&Selected::AwsLc, alg, N)),
        ] {
            println!(
                "{alg:?} {name}: {N} seals and {N} opens: {rust} Rust allocations, {c} AWS-LC allocations"
            );
            assert_eq!(rust, 0, "{name} {alg:?}: no Rust allocation per packet");
            if name.ends_with("aws-lc") {
                assert_eq!(c, 2 * N, "{name} {alg:?}: one EVP_AEAD_CTX per call");
            } else {
                assert_eq!(c, 0, "{name} {alg:?}: no AWS-LC allocation");
            }
        }

        // The key set up once through the interface, as a lane key holds it
        // (`Provider::aead_key`), then every packet through `aead_seal_with` and
        // `aead_open_with`: nothing allocated per packet, in Rust or in AWS-LC.
        for (name, p) in [
            ("aws-lc", &AwsLc as &dyn Provider),
            ("selected aws-lc", &Selected::AwsLc),
        ] {
            let (rust, c) = per_packets_prepared(p, alg, N);
            println!(
                "{alg:?} {name} with a prepared key: {N} seals and {N} opens: {rust} Rust allocations, {c} AWS-LC allocations"
            );
            assert_eq!(
                (rust, c),
                (0, 0),
                "{name} {alg:?}: a prepared key allocates nothing per packet"
            );
        }

        // The same with aws-lc-rs's own type, kept between calls.
        use aws_lc_rs::aead;
        let a = match alg {
            AeadAlg::Aes256Gcm => &aead::AES_256_GCM,
            AeadAlg::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(a, &[0x42; 32]).expect("a key"));
        let mut buf = vec![0u8; 1408];
        let before = counts();
        for i in 0..N {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&i.to_be_bytes());
            let tag = key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(&[0x17u8; 16]),
                    &mut buf,
                )
                .expect("seals");
            key.open_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&[0x17u8; 16]),
                tag.as_ref(),
                &mut buf,
            )
            .expect("opens");
        }
        let after = counts();
        let (rust, c) = (after.0 - before.0, after.1 - before.1);
        println!(
            "{alg:?} aws-lc-rs with a kept key: {N} seals and {N} opens: {rust} Rust allocations, {c} AWS-LC allocations"
        );
        assert_eq!(
            (rust, c),
            (0, 0),
            "a kept aws-lc-rs key allocates nothing per packet"
        );
    }
}
