//! The batch API with stand-ins for the TUN: filling slots from super-packets, the
//! layout of a slot, carrying a split over to the next fill, and the write path.

mod common;

use std::collections::VecDeque;
use std::io::{self, IoSlice};

use common::*;
use k5net_io::{
    Coalescer, GroConfig, Layout, PacketSink, PacketSource, RxBatch, TxBatch, VNET_HDR_LEN,
    VnetHdr, write_packets,
};

/// Hands out queued packets, then would-block.
struct FakeTun(VecDeque<Vec<u8>>);

impl PacketSource for FakeTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let p = self.0.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        buf[..p.len()].copy_from_slice(&p);
        Ok(p.len())
    }
}

/// Keeps every packet written, joined; refuses coalesced ones if told to.
#[derive(Default)]
struct Sink {
    got: Vec<Vec<u8>>,
    refuse_gso: bool,
}

impl PacketSink for Sink {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        if self.refuse_gso && b[1] != 0 {
            return Err(io::Error::from_raw_os_error(22));
        }
        let n = b.len();
        self.got.push(b);
        Ok(n)
    }
}

fn k5p_layout() -> Layout {
    // A K5P transport packet: a 16-byte header, the inner packet padded to 16, a 16-byte
    // tag.
    Layout::new(16, 16, 16, 2048).unwrap()
}

#[test]
fn layouts_are_checked() {
    let l = k5p_layout();
    assert_eq!(l.max_inner(), 2016);
    assert_eq!(l.padded(1), 16);
    assert_eq!(l.padded(1400), 1408);
    assert_eq!(l.wire_len(1400), 1440);
    assert_eq!(l.wire_len(0), 32);
    assert!(Layout::new(16, 16, 0, 2048).is_none());
    assert!(Layout::new(16, 16, 16, 47).is_none());
    assert!(Layout::new(16, 16, 16, 48).is_some());
    assert!(Layout::new(usize::MAX, 1, 1, 2048).is_none());
    assert_eq!(Layout::new(0, 0, 1, 1500).unwrap().max_inner(), 1500);
    assert_eq!(Layout::new(3, 0, 16, 40).unwrap().max_inner(), 32);
}

/// A front (room for a prefix in front of the packet) comes out of the slot, and is
/// checked as the rooms are.
#[test]
fn a_front_comes_out_of_the_slot() {
    let l = k5p_layout().with_front(64).unwrap();
    assert_eq!(l.front(), 64);
    assert_eq!(l.max_inner(), 2016 - 64);
    assert_eq!(
        l.wire_len(1400),
        1440,
        "a prefix is not part of the wire packet"
    );
    assert_eq!(k5p_layout().front(), 0);
    assert!(k5p_layout().with_front(256).is_none(), "at most 255");
    assert!(k5p_layout().with_front(255).is_some());
    let small = Layout::new(16, 16, 16, 64).unwrap();
    assert!(small.with_front(16).is_some());
    assert!(small.with_front(17).is_none(), "no aligned block left");
    assert!(small.with_front(usize::MAX).is_none());
}

/// With a front, the packets are where they were in their slots, `front` bytes on: what a
/// sealer sees (`packet_mut`, `inner`, `slots_mut`) is the same packet; a prefix is put in
/// the front, replaced, taken off, kept by `retain` and cleared by the next fill.
#[test]
fn a_prefix_goes_in_front_of_its_packet() {
    let udp = Flow::new(false, false);
    let sup = udp.super_packet(1, 0, 0, &[9; 3000], 1000);
    let l = k5p_layout().with_front(64).unwrap();
    let mut b = TxBatch::new(l, 8);
    let mut plain = TxBatch::new(k5p_layout(), 8);
    assert_eq!(
        b.fill(&mut FakeTun(VecDeque::from([sup.clone()]))).unwrap(),
        3
    );
    assert_eq!(plain.fill(&mut FakeTun(VecDeque::from([sup]))).unwrap(), 3);
    for i in 0..3 {
        assert_eq!(b.inner(i), plain.inner(i), "packet {i}");
        assert_eq!(b.packet_mut(i), plain.packet_mut(i), "packet {i}");
        assert_eq!(b.prefix_len(i), 0);
    }
    // `slots_mut` starts at the first wire packet: slot i's packet at i * slot.
    let slot = l.slot();
    let wl = l.wire_len(b.inner_len(1));
    let w1 = b.packet_mut(1).to_vec();
    assert_eq!(&b.slots_mut()[slot..slot + wl], &w1[..]);
    assert_eq!(b.slots_mut().len(), 3 * slot);
    // A prefix: in front, not in the packet.
    assert!(b.set_prefix(1, &[0xAB; 10]));
    assert_eq!(b.prefix_len(1), 10);
    assert_eq!(b.packet_mut(1), &w1[..], "the packet is unchanged");
    assert!(!b.set_prefix(2, &[0; 65]), "longer than the front");
    assert_eq!(b.prefix_len(2), 0);
    assert!(b.set_prefix(2, &[0xCD; 64]), "the whole front");
    assert!(b.set_prefix(2, &[]), "taken off");
    assert_eq!(b.prefix_len(2), 0);
    // `retain` moves a kept packet with its prefix.
    let to = "198.18.0.9:4500".parse().unwrap();
    b.set_dest(0, None);
    b.set_dest(1, Some(to));
    b.set_dest(2, None);
    assert_eq!(b.retain(), 1);
    assert_eq!(b.prefix_len(0), 10);
    assert_eq!(b.packet_mut(0), &w1[..]);
    // The next fill into that slot clears it.
    let sup = udp.super_packet(2, 0, 0, &[3; 500], 1000);
    assert_eq!(b.fill(&mut FakeTun(VecDeque::from([sup]))).unwrap(), 1);
    assert_eq!(b.prefix_len(0), 0);
}

#[test]
fn receive_batches_keep_their_sizes() {
    let rx = RxBatch::new(1 << 20, 2048);
    assert_eq!(rx.plain_len(), 2048);
    assert_eq!(rx.capacity(), 1024);
    assert!(rx.is_empty());
    // At least one GRO message, and messages of at least one byte.
    let rx = RxBatch::new(0, 0);
    assert_eq!(rx.plain_len(), 1);
    assert_eq!(rx.capacity(), 65536);
}

#[test]
fn copied_datagrams_are_held_in_order_until_the_batch_is_full() {
    let from = "198.18.0.1:4000".parse().unwrap();
    let mut rx = RxBatch::new(0, 32_000);
    assert!(rx.push_copy(&[1; 30_000], from));
    assert!(rx.push_copy(&[2; 35_000], from));
    assert!(!rx.push_copy(&[3; 600], from), "65536 bytes in all");
    assert_eq!(rx.stats().no_room, 1);
    assert!(rx.push_copy(&[4; 536], from), "exactly the room left");
    assert_eq!(rx.len(), 3);
    assert_eq!(rx.datagram(1), &[2; 35_000][..]);
    assert_eq!(rx.from(2), from);
    rx.set_inner(2, 10, 20);
    assert_eq!(rx.inner(2), &[4; 20][..]);
    assert!(rx.inner(0).is_empty());
    rx.reset();
    assert!(rx.is_empty());
    assert!(rx.push_copy(&[5; 65_536], from));
}

#[test]
fn fill_puts_each_segment_in_a_slot_with_room_around_it() {
    let tcp = Flow::new(false, true);
    let udp = Flow::new(true, false);
    let tcp_sup = tcp.super_packet(1, 0, ACK, &[7; 10_000], 1000);
    let udp_sup = udp.super_packet(1, 0, 0, &[8; 3000], 1200);
    let mut src = FakeTun(VecDeque::from([tcp_sup.clone(), udp_sup.clone()]));
    let mut b = TxBatch::new(k5p_layout(), 64);
    assert_eq!(b.fill(&mut src).unwrap(), 13);
    assert_eq!(b.stats().reads, 2);
    assert_eq!(b.stats().packets, 13);
    for i in 0..13 {
        let inner = b.inner(i).to_vec();
        assert!(ip_ok(&inner) && l4_ok(&inner), "packet {i}");
        let n = inner.len();
        let wire = b.packet_mut(i);
        assert_eq!(wire.len(), 16 + n.div_ceil(16) * 16 + 16);
        assert_eq!(&wire[16..16 + n], &inner[..]);
        assert!(
            wire[16 + n..16 + n.div_ceil(16) * 16]
                .iter()
                .all(|x| *x == 0),
            "padding"
        );
    }
    assert_eq!(b.inner_len(0), 40 + 1000);
    assert_eq!(b.inner_len(12), 48 + 600);
    // Addresses: one dropped, the rest pending.
    let to = "198.18.0.9:4500".parse().unwrap();
    for i in 0..13 {
        b.set_dest(i, (i != 3).then_some(to));
    }
    assert_eq!(b.unsent(), 12);
    // Nothing more to read: an empty fill.
    assert_eq!(b.fill(&mut src).unwrap(), 0);
    assert!(b.is_empty());
}

/// `slots_mut` is every packet's slot, one after another: each wire packet where
/// `packet_mut` has it, and disjoint parts can be changed apart.
#[test]
fn slots_mut_lays_the_slots_end_to_end() {
    let tcp = Flow::new(false, true);
    let mut src = FakeTun(VecDeque::from([tcp.super_packet(
        1,
        0,
        ACK,
        &[7; 10_000],
        1000,
    )]));
    let l = k5p_layout();
    let mut b = TxBatch::new(l, 64);
    assert_eq!(b.fill(&mut src).unwrap(), 10);
    let wires: Vec<Vec<u8>> = (0..10).map(|i| b.packet_mut(i).to_vec()).collect();
    let lens: Vec<usize> = (0..10).map(|i| l.wire_len(b.inner_len(i))).collect();
    let all = b.slots_mut();
    assert_eq!(all.len(), 10 * l.slot());
    for i in 0..10 {
        assert_eq!(
            &all[i * l.slot()..i * l.slot() + lens[i]],
            &wires[i][..],
            "slot {i}"
        );
    }
    let (front, back) = all.split_at_mut(5 * l.slot());
    front[0] = 0xAA;
    back[0] = 0xBB;
    assert_eq!(b.packet_mut(0)[0], 0xAA);
    assert_eq!(b.packet_mut(5)[0], 0xBB);
}

#[test]
fn a_split_that_does_not_fit_is_finished_at_the_next_fill() {
    let f = Flow::new(false, true);
    let one = f.super_packet(1, 0, ACK, &[1; 10_000], 1000);
    let two = f.super_packet(11, 10_000, ACK, &[2; 2000], 1000);
    let mut src = FakeTun(VecDeque::from([one, two]));
    let mut b = TxBatch::new(k5p_layout(), 4);
    let mut seqs = Vec::new();
    let mut sizes = Vec::new();
    loop {
        let n = b.fill(&mut src).unwrap();
        if n == 0 {
            break;
        }
        sizes.push(n);
        for i in 0..n {
            let p = b.inner(i);
            seqs.push(u32::from_be_bytes([p[24], p[25], p[26], p[27]]));
        }
    }
    assert_eq!(sizes, vec![4, 4, 4]);
    assert_eq!(seqs, (0..12).map(|i| i * 1000).collect::<Vec<u32>>());
}

/// A drained reader's batch: what is held or still to send stays, moved to the front in
/// slot order with its bytes and state; everything else is freed; the next read goes in
/// behind; the map says where each slot went; a full fill says so.
#[test]
fn retain_keeps_held_and_unsent_packets_and_reads_behind_them() {
    let f = Flow::new(false, true);
    let one = f.super_packet(1, 0, ACK, &[1; 6000], 1000);
    let two = f.super_packet(7, 6000, ACK, &[2; 4000], 1000);
    let mut src = FakeTun(VecDeque::from([one, two]));
    let mut b = TxBatch::new(k5p_layout(), 8);
    let seq = |b: &TxBatch, i: usize| {
        let p = b.inner(i);
        u32::from_be_bytes([p[24], p[25], p[26], p[27]])
    };
    assert_eq!(b.fill(&mut src).unwrap(), 8);
    assert!(b.is_full());
    let to: std::net::SocketAddr = "198.18.0.2:51820".parse().unwrap();
    // 0 sent, 1 held, 2 freed, 3 to send, 4 held, the rest never touched (freed).
    b.set_dest(0, None);
    b.hold(1);
    b.set_dest(2, None);
    b.set_dest(3, Some(to));
    b.hold(4);
    let want = [seq(&b, 1), seq(&b, 3), seq(&b, 4)];
    assert_eq!(b.retain(), 3);
    assert_eq!(b.len(), 3);
    assert_eq!([seq(&b, 0), seq(&b, 1), seq(&b, 2)], want);
    assert_eq!(
        (0..9).map(|i| b.moved(i)).collect::<Vec<_>>(),
        [
            None,
            Some(0),
            None,
            Some(1),
            Some(2),
            None,
            None,
            None,
            None
        ]
    );
    assert!(b.is_unsent(1) && !b.is_unsent(0) && !b.is_unsent(2));
    assert_eq!(b.unsent(), 1);
    // The next read goes behind them: the rest of the second super-packet's split.
    assert_eq!(b.fill_more(&mut src).unwrap(), 2);
    assert_eq!(b.len(), 5);
    assert!(!b.is_full());
    assert_eq!([seq(&b, 3), seq(&b, 4)], [8000, 9000]);
    assert_eq!(
        [seq(&b, 0), seq(&b, 1), seq(&b, 2)],
        want,
        "the kept ones untouched"
    );
    // Retained again with nothing held: all free; nothing more to read.
    for i in 0..5 {
        b.set_dest(i, None);
    }
    assert_eq!(b.retain(), 0);
    assert_eq!(b.fill_more(&mut src).unwrap(), 0);
    assert!(!b.is_full());
}

/// `set_order` refuses a slot named twice wherever the repeat is, call after call (its
/// one-pass check keeps a mark per slot), and takes any order of distinct slots.
#[test]
fn set_order_refuses_every_repeat_call_after_call() {
    let f = Flow::new(false, false);
    let reads: Vec<Vec<u8>> = (0..8u16)
        .map(|i| f.super_packet(i, 0, 0, &[1; 100], 100))
        .collect();
    let mut src = FakeTun(VecDeque::from(reads));
    let mut b = TxBatch::new(k5p_layout(), 8);
    assert_eq!(b.fill(&mut src).unwrap(), 8);
    for round in 0..1000u32 {
        let k = (round % 8) as usize;
        let mut order: Vec<u32> = (0..8).map(|i| (i + round) % 8).collect();
        assert!(b.set_order(&order), "round {round}: a permutation");
        order[7 - k] = order[(8 - k) % 8];
        assert!(!b.set_order(&order), "round {round}: a repeat at {}", 7 - k);
        assert!(
            b.set_order(&order[..7 - k]),
            "round {round}: a prefix of distinct slots"
        );
    }
}

#[test]
fn malformed_and_oversized_reads_are_dropped_and_counted() {
    let f = Flow::new(false, false);
    let good = f.super_packet(1, 0, 0, &[1; 100], 100);
    let mut bad_hdr = good.clone();
    bad_hdr[0] = 0x80;
    let mut too_big = vnet(0, 0, 0, 0, 0, 0);
    too_big.extend_from_slice(&f.packet(1, 0, 0, &[1; 3000], false));
    let mut src = FakeTun(VecDeque::from([bad_hdr, vec![1, 2, 3], too_big, good]));
    let mut b = TxBatch::new(k5p_layout(), 8);
    assert_eq!(b.fill(&mut src).unwrap(), 1);
    assert_eq!(b.stats().malformed, 2);
    assert_eq!(b.stats().too_big, 1);
}

#[test]
fn a_read_error_is_returned_only_when_nothing_was_read() {
    struct Broken(usize);
    impl PacketSource for Broken {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.0 -= 1;
            let p = Flow::new(false, false).super_packet(1, 0, 0, &[1; 10], 10);
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }
    let mut b = TxBatch::new(k5p_layout(), 8);
    assert_eq!(b.fill(&mut Broken(2)).unwrap(), 2);
    assert_eq!(b.fill(&mut Broken(0)).unwrap_err().raw_os_error(), Some(5));
}

/// A read of 0 bytes (a device whose read side has ended: macOS 26's utun) is an error
/// at the first, counted, and nothing is read again in that fill; after a packet it ends
/// the fill with the packet kept. Before, it was a malformed read and the fill read again
/// for ever.
#[test]
fn a_read_of_nothing_is_an_error_and_is_not_read_again() {
    struct Ended {
        packets: usize,
        calls: usize,
    }
    impl PacketSource for Ended {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            assert!(
                self.calls <= 100,
                "read again and again: the fill would never end"
            );
            if self.packets == 0 {
                return Ok(0);
            }
            self.packets -= 1;
            let p = Flow::new(false, false).super_packet(1, 0, 0, &[1; 10], 10);
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }
    let mut b = TxBatch::new(k5p_layout(), 8);
    let mut src = Ended {
        packets: 0,
        calls: 0,
    };
    let e = b.fill(&mut src).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}");
    assert_eq!((src.calls, b.stats().closed_reads), (1, 1));
    let mut src = Ended {
        packets: 1,
        calls: 0,
    };
    assert_eq!(b.fill(&mut src).unwrap(), 1);
    assert_eq!((src.calls, b.stats().closed_reads), (2, 2));
}

#[test]
fn write_packets_writes_what_the_coalescer_planned() {
    let f = Flow::new(false, true);
    let sup = f.super_packet(1, 0, ACK | PSH, &[5; 5000], 1000);
    let mut src = FakeTun(VecDeque::from([sup.clone()]));
    let mut b = TxBatch::new(k5p_layout(), 8);
    assert_eq!(b.fill(&mut src).unwrap(), 5);
    let inner: Vec<Vec<u8>> = (0..5).map(|i| b.inner(i).to_vec()).collect();
    let mut gro = Coalescer::new(GroConfig::ALL, 64);
    let mut sink = Sink::default();
    let rep = write_packets(&inner, &mut gro, &mut sink);
    assert_eq!((rep.packets, rep.writes, rep.failed), (5, 1, 0));
    assert_eq!(sink.got, vec![sup], "the TUN gets back what it gave");
    // A kernel that refuses the coalesced write: each packet goes on its own, and
    // coalescing of TCP over IPv4 is off from then on.
    let mut sink = Sink {
        refuse_gso: true,
        ..Sink::default()
    };
    let rep = write_packets(&inner, &mut gro, &mut sink);
    assert_eq!(
        (rep.packets, rep.refused_groups, rep.last_errno),
        (5, 1, Some(22))
    );
    assert_eq!(sink.got.len(), 5);
    for (got, want) in sink.got.iter().zip(&inner) {
        assert_eq!(&got[..VNET_HDR_LEN], &VnetHdr::NONE.encode());
        assert_eq!(&got[VNET_HDR_LEN..], &want[..]);
    }
    assert!(!gro.config().tcp4 && gro.config().tcp6 && gro.config().udp);
    let rep = write_packets(&inner, &mut gro, &mut sink);
    assert_eq!((rep.writes, rep.refused_groups), (5, 0));
}

#[test]
fn write_packets_takes_more_packets_than_the_coalescer_holds() {
    let f = Flow::new(true, false);
    let pkts: Vec<Vec<u8>> = (0..1000u16)
        .map(|i| f.packet(i, 0, 0, &[i as u8; 200], false))
        .collect();
    let mut gro = Coalescer::new(GroConfig::ALL, 100);
    let mut sink = Sink::default();
    let rep = write_packets(&pkts, &mut gro, &mut sink);
    assert_eq!(rep.packets, 1000);
    // 100 at a time, each 100 in two groups of 64 and 36.
    assert_eq!(rep.writes, 20);
}

#[test]
fn padding_is_zeroed_over_what_a_slot_held_before() {
    let f = Flow::new(false, false);
    let big = f.super_packet(1, 0, 0, &[0xff; 3 * 1400], 1400);
    let small = f.super_packet(4, 0, 0, &[0xff; 3 * 1001], 1001);
    let mut src = FakeTun(VecDeque::from([big, small]));
    let mut b = TxBatch::new(k5p_layout(), 3);
    assert_eq!(b.fill(&mut src).unwrap(), 3);
    assert_eq!(b.inner_len(0), 1428);
    assert_eq!(b.fill(&mut src).unwrap(), 3);
    for i in 0..3 {
        let n = b.inner_len(i);
        assert_eq!(n, 1029);
        let w = b.packet_mut(i);
        assert_eq!(w.len(), 16 + 1040 + 16);
        assert!(
            w[16 + n..16 + 1040].iter().all(|x| *x == 0),
            "slot {i}: padding"
        );
    }
}

/// A batch gives back its buffers and takes them again (a lane gone quiet):
/// shrunk, it holds one slot and still reads; a super-packet partly split when it
/// shrinks or grows stays pending and is split whole.
#[test]
fn batches_shrink_and_grow() {
    let f = Flow::new(false, false);
    let payload: Vec<u8> = (0..1200 * 5).map(|i| i as u8).collect();
    let mut tx = TxBatch::new(k5p_layout(), 64);
    let big = tx.bytes();
    assert_eq!(tx.capacity(), 64);
    tx.shrink();
    assert_eq!(tx.capacity(), 1);
    assert!(tx.bytes() < big / 2, "{} of {big}", tx.bytes());
    let mut tun = FakeTun(VecDeque::from([f.super_packet(1, 0, 0, &payload, 1200)]));
    assert_eq!(tx.fill(&mut tun).unwrap(), 1, "one slot: the first segment");
    let first = tx.inner(0).to_vec();
    tx.grow(64);
    assert_eq!(tx.capacity(), 64);
    assert_eq!(tx.bytes(), big);
    assert_eq!(
        tx.fill(&mut tun).unwrap(),
        4,
        "the rest of the same super-packet"
    );
    let s = k5net_io::Split::new(
        &VnetHdr::parse(&f.super_packet(1, 0, 0, &payload, 1200)).unwrap(),
        &f.super_packet(1, 0, 0, &payload, 1200)[VNET_HDR_LEN..],
        2016,
    )
    .unwrap();
    let mut seg = vec![0u8; s.seg_len(0)];
    s.write(
        &f.super_packet(1, 0, 0, &payload, 1200)[VNET_HDR_LEN..],
        0,
        &mut seg,
    );
    assert_eq!(first, seg, "the first segment, whole");
    let mut rx = RxBatch::new(1 << 20, 2048);
    let full = rx.bytes();
    rx.shrink();
    assert!(rx.bytes() < full / 8);
    assert!(rx.push_copy(&[1; 100], "127.0.0.1:9".parse().unwrap()));
    rx.grow(1 << 20);
    assert_eq!(rx.bytes(), full);
    assert!(rx.is_empty(), "growing discards what it held");
}

/// Job 34: a lane that takes its buffers back at the end of the pass that read its first
/// packet may still hold that packet in a queue under its slot's number (the drained
/// reader's bulk budget is 0 while the read filled the one slot). Growing keeps it: the
/// same slot, bytes and state, and the next read goes behind it. Before, `grow` emptied
/// the batch and the queue's next `set_dest(0, ..)` panicked (index 0 of 0 slots).
#[test]
fn a_grown_batch_keeps_what_it_holds() {
    let f = Flow::new(false, false);
    let mut tx = TxBatch::new(k5p_layout(), 64);
    tx.shrink();
    let mut tun = FakeTun(VecDeque::from([f.super_packet(1, 0, 0, &[7; 1200], 1200)]));
    assert_eq!(tx.fill(&mut tun).unwrap(), 1);
    tx.hold(0);
    let held = tx.inner(0).to_vec();
    tx.grow(64);
    assert_eq!(tx.capacity(), 64);
    assert_eq!(tx.len(), 1, "the held packet is still there");
    assert_eq!(tx.kept(), 1, "and still held");
    assert_eq!(tx.inner(0), &held[..], "byte for byte");
    // The queue's later look at slot 0, as the data loop makes it.
    tx.set_dest(0, None);
    assert_eq!(tx.kept(), 0);
    // A read after it goes behind it.
    let mut tun = FakeTun(VecDeque::from([f.super_packet(2, 0, 0, &[8; 1200], 1200)]));
    assert_eq!(tx.fill_more(&mut tun).unwrap(), 1);
    assert_eq!(tx.len(), 2);
    assert_eq!(tx.inner(0), &held[..]);
    // Growing never drops below what it holds.
    tx.grow(1);
    assert_eq!(tx.capacity(), 2);
    assert_eq!(tx.inner(0), &held[..]);
}
