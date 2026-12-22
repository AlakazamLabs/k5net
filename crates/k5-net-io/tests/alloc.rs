//! No allocation per packet: a steady-state loop of whole batches (read from a stand-in
//! TUN, split, seal in place, UDP send over loopback, receive, open in place, coalesce,
//! write to a stand-in TUN) allocates zero bytes, with the batched calls (GSO and GRO on
//! Linux, `sendmsg_x` and `recvmsg_x` on macOS) and with the fallback, and with half of
//! each batch sent with a TOS (ECT(0)) and received with it. A counting global allocator,
//! per thread, does the counting.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::alloc::{GlobalAlloc, Layout as AllocLayout, System};
use std::cell::Cell;
use std::io::{self, IoSlice};
use std::time::{Duration, Instant};

use common::*;
#[cfg(target_os = "linux")]
use k5net_io::linux::{Udp, UdpOptions};
#[cfg(target_os = "macos")]
use k5net_io::macos::{Udp, UdpOptions};
use k5net_io::{
    Coalescer, Df, GroConfig, Layout, PacketSink, PacketSource, RxBatch, TxBatch, ip, write_packets,
};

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

/// Hands out the same super-packets over and over, without allocating.
struct Cycle {
    pkts: Vec<Vec<u8>>,
    next: usize,
    per_fill: usize,
    given: usize,
}

impl PacketSource for Cycle {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.given == self.per_fill {
            self.given = 0;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let p = &self.pkts[self.next];
        self.next = (self.next + 1) % self.pkts.len();
        self.given += 1;
        buf[..p.len()].copy_from_slice(p);
        Ok(p.len())
    }
}

/// Counts what is written.
#[derive(Default)]
struct Count {
    writes: usize,
    bytes: usize,
}

impl PacketSink for Count {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let n = parts.iter().map(|p| p.len()).sum();
        self.writes += 1;
        self.bytes += n;
        Ok(n)
    }
}

/// A lane's slots: 2 KB for an ordinary path, or a jumbo path's ceiling (8944)
/// rounded up to 9 KB.
#[derive(Clone, Copy)]
enum Slots {
    Ordinary,
    Jumbo,
}

fn steady_state(opts: UdpOptions, v6: bool, slots: Slots) {
    let lo = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let mut a = Udp::bind(lo.parse().unwrap(), opts).unwrap();
    let mut b = Udp::bind(lo.parse().unwrap(), opts).unwrap();
    // The TCP segment size the kernel would pick for each (its MSS on a TUN of that MTU),
    // and how many packets a round makes: 30 000 bytes, 10 UDP datagrams, 700 bytes.
    let (slot, mss, per_round) = match slots {
        Slots::Ordinary => (2048, 1360, 23 + 10 + 1),
        Slots::Jumbo => (9216, 8000, 4 + 10 + 1),
    };
    let layout = Layout::new(16, 16, 16, slot).unwrap();
    let mut tx = TxBatch::new(layout, 512);
    let mut rx = RxBatch::new(4 << 20, slot);
    let mut gro = Coalescer::new(GroConfig::ALL, rx.capacity());
    let mut sink = Count::default();
    let t4 = Flow::new(false, true);
    let u6 = Flow::new(true, false);
    let mut src = Cycle {
        pkts: vec![
            t4.super_packet(1, 0, ACK, &[1; 30_000], mss),
            u6.super_packet(1, 0, 0, &[2; 12_000], 1200),
            t4.super_packet(30, 30_000, ACK | PSH, &[3; 700], mss),
        ],
        next: 0,
        per_fill: 3,
        given: 0,
    };
    let to = b.local_addr();
    let mut round = || {
        let n = tx.fill(&mut src).unwrap();
        assert_eq!(n, per_round);
        for i in 0..n {
            let w = tx.packet_mut(i);
            let l = w.len();
            w[..16].fill(0x06);
            w[l - 16..].fill(0xee);
            tx.set_dest(i, Some(to));
            tx.set_tos(i, if i >= n / 2 { 2 } else { 0 });
        }
        // One packet that may be fragmented: the socket switches to it and back, with
        // nothing allocated.
        tx.set_df(n - 1, Df::Clear);
        let rep = a.send(&mut tx, 128).unwrap();
        assert_eq!((rep.sent, rep.dropped, rep.blocked), (n, 0, false));
        let mut got = 0;
        let mut marked = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while got < n {
            assert!(Instant::now() < deadline, "only {got} of {n} datagrams");
            let m = b.recv(&mut rx).unwrap();
            for i in 0..m {
                marked += usize::from(rx.tos(i) == 2);
                let d = rx.datagram_mut(i);
                let inner = ip::packet_len(&d[16..]).expect("an inner packet");
                rx.set_inner(i, 16, inner);
            }
            if m > 0 {
                let w = write_packets(&rx, &mut gro, &mut sink);
                assert_eq!((w.packets, w.failed), (m, 0));
            }
            got += m;
        }
        assert_eq!(
            marked,
            n - n / 2,
            "the TOS arrived with every packet sent with it"
        );
    };
    // Warm up: the first rounds may grow what the system's own buffers need.
    for _ in 0..3 {
        round();
    }
    let before = allocated();
    for _ in 0..200 {
        round();
    }
    assert_eq!(allocated() - before, 0, "bytes allocated in 200 rounds");
    assert!(sink.writes > 0 && sink.bytes > 0);
    assert_eq!(
        a.stats().df_switches,
        2 * 203 - 1,
        "to Clear and back, each round"
    );
}

/// The socket options with the batched calls on or off.
fn options(batched: bool) -> UdpOptions {
    #[cfg(target_os = "linux")]
    return UdpOptions {
        gso: batched,
        gro: batched,
    };
    #[cfg(target_os = "macos")]
    return UdpOptions {
        send_x: batched,
        recv_x: batched,
    };
}

#[test]
fn a_steady_state_loop_allocates_nothing_with_the_batched_calls() {
    for slots in [Slots::Ordinary, Slots::Jumbo] {
        for v6 in [false, true] {
            steady_state(options(true), v6, slots);
        }
    }
}

#[test]
fn a_steady_state_loop_allocates_nothing_with_the_fallback() {
    for slots in [Slots::Ordinary, Slots::Jumbo] {
        for v6 in [false, true] {
            steady_state(options(false), v6, slots);
        }
    }
}

#[test]
fn the_counter_counts() {
    let before = allocated();
    let v = std::hint::black_box(vec![0u8; 1000]);
    assert!(allocated() - before >= 1000);
    drop(v);
}
