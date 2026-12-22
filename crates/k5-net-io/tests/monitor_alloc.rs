//! No allocation per message on the event path: a steady-state loop of bursts of
//! routing messages (rtnetlink on Linux, `PF_ROUTE` on macOS), written to one end of a
//! Unix datagram pair and read by a `Monitor` on the other end, allocates zero bytes,
//! with the tunnel filter on and off, through a burst too large for one `Changes`, and
//! through a malformed datagram. A counting global allocator, per thread, does the
//! counting.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::alloc::{GlobalAlloc, Layout as AllocLayout, System};
use std::cell::Cell;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;

#[cfg(target_os = "linux")]
use k5net_io::linux::Monitor;
#[cfg(target_os = "macos")]
use k5net_io::macos::Monitor;
use k5net_io::route::CHANGES_MAX;

thread_local! {
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every method forwards its arguments unchanged to `System`, whose contract is
// the one the caller already upholds. The counter is a thread-local `Cell<usize>` with a
// const initializer, so touching it never allocates and never re-enters this allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get() + layout.size()));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: AllocLayout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: AllocLayout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get() + layout.size()));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: AllocLayout, new_size: usize) -> *mut u8 {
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

/// An address message for interface `index`: `RTM_NEWADDR` with `IFA_LOCAL`
/// (`<linux/rtnetlink.h>`, `<linux/if_addr.h>`), little-endian.
#[cfg(target_os = "linux")]
fn addr_msg(index: u32, last: u8) -> Vec<u8> {
    let mut body = vec![2, 24, 0, 0]; // ifaddrmsg: AF_INET, /24, flags, scope
    body.extend_from_slice(&index.to_le_bytes()); // ifa_index
    body.extend_from_slice(&[8, 0, 2, 0, 198, 18, 7, last]); // IFA_LOCAL
    let mut v = ((16 + body.len()) as u32).to_le_bytes().to_vec(); // nlmsg_len
    v.extend_from_slice(&20u16.to_le_bytes()); // RTM_NEWADDR
    v.extend_from_slice(&[0; 10]); // flags, seq, pid
    v.extend_from_slice(&body);
    v
}

/// The same for macOS: `RTM_NEWADDR` as a `struct ifa_msghdr` and `RTA_IFA`
/// (`<net/if.h>`, `<net/route.h>`), little-endian.
#[cfg(target_os = "macos")]
fn addr_msg(index: u32, last: u8) -> Vec<u8> {
    let mut v = 36u16.to_le_bytes().to_vec(); // ifam_msglen
    v.extend_from_slice(&[5, 12]); // RTM_VERSION, RTM_NEWADDR
    v.extend_from_slice(&0x20i32.to_le_bytes()); // ifam_addrs: RTA_IFA
    v.extend_from_slice(&0i32.to_le_bytes()); // ifam_flags
    v.extend_from_slice(&(index as u16).to_le_bytes()); // ifam_index
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&0i32.to_le_bytes()); // ifam_metric
    v.extend_from_slice(&[16, 2, 0, 0, 198, 18, 7, last, 0, 0, 0, 0, 0, 0, 0, 0]);
    v
}

/// A message whose length header is right and whose body is not: an address message
/// too short for its `struct ifaddrmsg` (refused, kept, and skipped by its length).
#[cfg(target_os = "linux")]
fn bad_body() -> Vec<u8> {
    let mut v = 20u32.to_le_bytes().to_vec(); // nlmsg_len
    v.extend_from_slice(&20u16.to_le_bytes()); // RTM_NEWADDR
    v.extend_from_slice(&[0; 10]);
    v.extend_from_slice(&[2, 24, 0, 0]); // 4 of the 8 bytes of ifaddrmsg
    v
}

/// The same for macOS: an address message whose `RTA_IFA` says 16 bytes and has 3.
#[cfg(target_os = "macos")]
fn bad_body() -> Vec<u8> {
    let mut v = addr_msg(5, 1);
    v.truncate(23);
    v[..2].copy_from_slice(&23u16.to_le_bytes());
    v
}

#[cfg(target_os = "linux")]
fn monitor(fd: OwnedFd) -> Monitor {
    Monitor::from_fd(fd)
}

#[cfg(target_os = "macos")]
fn monitor(fd: OwnedFd) -> Monitor {
    Monitor::from_fd(fd).expect("a monitor on the pair")
}

#[test]
fn the_event_path_allocates_nothing_in_steady_state() {
    let (tx, rx) = UnixDatagram::pair().unwrap();
    let mut m = monitor(OwnedFd::from(rx));
    // Every datagram the loop sends, made before counting starts.
    let small: Vec<Vec<u8>> = (0..8u8).map(|i| addr_msg(3, i % 4)).collect();
    let own = addr_msg(9, 1);
    // A burst past CHANGES_MAX subjects, as one datagram of many messages (both kernels
    // send several messages in a datagram; a Mac's Unix datagram pair holds only a few
    // datagrams at a time).
    let flood: Vec<u8> = (0..(CHANGES_MAX as u8 + 2))
        .flat_map(|i| addr_msg(4, i))
        .collect();
    // A message with a bad body (skipped by its length), then one whose length header
    // runs past the read (the rest of that read lost).
    let junk: Vec<u8> = bad_body().into_iter().chain([0xffu8; 7]).collect();
    // Warm up: one pass of everything.
    for d in &small {
        tx.send(d).unwrap();
    }
    m.read().unwrap();
    tx.send(&flood).unwrap();
    m.read().unwrap();
    let before = allocated();
    for round in 0..200 {
        m.set_ignore(if round % 2 == 0 { Some(9) } else { None });
        for d in &small {
            tx.send(d).unwrap();
        }
        tx.send(&own).unwrap();
        let c = m.read().unwrap();
        assert_eq!(
            c.as_slice().len(),
            if round % 2 == 0 { 4 } else { 5 },
            "round {round}"
        );
        assert!(!c.lost());
        if round % 10 == 0 {
            tx.send(&flood).unwrap();
            tx.send(&junk).unwrap();
            let c = m.read().unwrap();
            assert_eq!(c.as_slice().len(), CHANGES_MAX);
            assert!(c.lost(), "a burst past CHANGES_MAX is marked lost");
        }
        assert!(m.read().unwrap().is_empty());
    }
    let used = allocated() - before;
    let st = m.stats();
    assert_eq!(used, 0, "the event path allocated {used} bytes: {st:?}");
    assert_eq!((st.malformed, st.lost), (20, 20));
    assert!(!m.last_refused().is_empty());
    assert_eq!(st.own, 100);
    println!("event path: 0 bytes allocated over 200 rounds; {st:?}");
}
