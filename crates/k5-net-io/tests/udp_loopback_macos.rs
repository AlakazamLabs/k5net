//! macOS UDP sockets over loopback, IPv4 and IPv6: `sendmsg_x` to `recvmsg_x`, the plain
//! `sendmsg`/`recvmsg` fallback forced on either side, runs cut by the per-call limit and
//! by a "don't fragment" change, several destinations in one call, and the limits.
//! Every datagram received is compared byte for byte with what was sent, in order.

#![cfg(target_os = "macos")]

mod common;

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use k5net_io::macos::{Udp, UdpOptions, X_MAX};
use k5net_io::{Df, Layout, PacketSource, RxBatch, TxBatch};

struct FakeTun(VecDeque<Vec<u8>>);

impl PacketSource for FakeTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let p = self.0.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        buf[..p.len()].copy_from_slice(&p);
        Ok(p.len())
    }
}

const ON: UdpOptions = UdpOptions {
    send_x: true,
    recv_x: true,
};
const OFF: UdpOptions = UdpOptions {
    send_x: false,
    recv_x: false,
};

fn lo(v6: bool) -> SocketAddr {
    if v6 { "[::1]:0" } else { "127.0.0.1:0" }.parse().unwrap()
}

/// A batch of packets made from UDP super-packets of the given payload sizes and
/// segment sizes, each "sealed": its index in the first 8 bytes, 0xee in the last 16.
fn batch_of(supers: &[(usize, u16)]) -> TxBatch {
    let f = Flow::new(false, false);
    let mut q = VecDeque::new();
    let mut want = 0;
    for (n, (total, gso)) in supers.iter().enumerate() {
        let payload: Vec<u8> = (0..*total).map(|i| (i * 7 + n) as u8).collect();
        q.push_back(f.super_packet(n as u16, 0, 0, &payload, *gso));
        want += total.div_ceil(usize::from(*gso));
    }
    let mut b = TxBatch::new(Layout::new(16, 16, 16, 2048).unwrap(), 512);
    assert_eq!(b.fill(&mut FakeTun(q)).unwrap(), want);
    for i in 0..b.len() {
        let w = b.packet_mut(i);
        w[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let l = w.len();
        w[l - 16..].fill(0xee);
    }
    b
}

fn wire(b: &mut TxBatch, i: usize) -> Vec<u8> {
    b.packet_mut(i).to_vec()
}

/// Receives until `want` datagrams have come (failing after 5 s), then checks for 50 ms
/// that nothing more does.
fn recv_all(u: &mut Udp, rx: &mut RxBatch, want: usize) -> Vec<(Vec<u8>, SocketAddr)> {
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while got.len() < want {
        assert!(
            Instant::now() < deadline,
            "only {} of {want} datagrams in 5 s",
            got.len()
        );
        let n = u.recv(rx).unwrap();
        for i in 0..n {
            got.push((rx.datagram(i).to_vec(), rx.from(i)));
        }
        if n == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(u.recv(rx).unwrap(), 0, "more datagrams than were sent");
    got
}

fn round_trip(
    v6: bool,
    send: UdpOptions,
    recv: UdpOptions,
    supers: &[(usize, u16)],
    cap: usize,
) -> (Udp, Udp) {
    let mut a = Udp::bind(lo(v6), send).unwrap();
    let mut b = Udp::bind(lo(v6), recv).unwrap();
    assert_eq!(
        (a.send_x(), b.recv_x()),
        (send.send_x, recv.recv_x),
        "the probe found sendmsg_x and recvmsg_x working"
    );
    let mut tx = batch_of(supers);
    let n = tx.len();
    let sent: Vec<Vec<u8>> = (0..n).map(|i| wire(&mut tx, i)).collect();
    for i in 0..n {
        tx.set_dest(i, Some(b.local_addr()));
    }
    let rep = a.send(&mut tx, cap).unwrap();
    assert_eq!((rep.sent, rep.dropped, rep.blocked), (n, 0, false));
    assert_eq!(tx.unsent(), 0);
    let mut rx = RxBatch::new(1 << 20, 2048);
    let got = recv_all(&mut b, &mut rx, n);
    for (i, (d, from)) in got.iter().enumerate() {
        assert_eq!(*from, a.local_addr());
        assert_eq!(d, &sent[i], "datagram {i}");
    }
    (a, b)
}

/// `send_run`: datagrams sent from where they lie (a hub forwarding what it received),
/// one `sendmsg` each, byte for byte and in order, "don't fragment" set or clear.
#[test]
fn a_run_is_sent_from_where_it_lies() {
    for (v6, opts) in [(false, ON), (true, ON), (false, OFF), (true, OFF)] {
        let mut a = Udp::bind(lo(v6), opts).unwrap();
        let mut b = Udp::bind(lo(v6), opts).unwrap();
        let mut rx = RxBatch::new(1 << 20, 2048);
        let bufs: Vec<Vec<u8>> = (0..31u8)
            .map(|k| vec![k; if k == 30 { 700 } else { 1418 }])
            .collect();
        let iov: Vec<std::io::IoSlice<'_>> =
            bufs.iter().map(|b| std::io::IoSlice::new(b)).collect();
        for df in [Df::Set, Df::Clear] {
            let rep = a.send_run(&iov, b.local_addr(), df).unwrap();
            assert_eq!((rep.sent, rep.dropped, rep.blocked), (31, 0, false));
            let got: Vec<Vec<u8>> = recv_all(&mut b, &mut rx, 31)
                .into_iter()
                .map(|g| g.0)
                .collect();
            assert_eq!(got, bufs, "v6 {v6}, {df:?}");
        }
        assert_eq!(a.send_run(&[], b.local_addr(), Df::Set).unwrap().sent, 0);
    }
}

#[test]
fn sendmsg_x_to_recvmsg_x() {
    for v6 in [false, true] {
        // 40 full packets and a short last one: one sendmsg_x.
        let (a, b) = round_trip(v6, ON, ON, &[(40 * 1200 + 500, 1200)], 64);
        let (sa, sb) = (a.stats(), b.stats());
        assert_eq!((sa.x_sends, sa.plain_sends, sa.sent), (1, 0, 41), "v6={v6}");
        assert_eq!((sa.x_send_errors, sa.send_x_off), (0, 0));
        assert!(sb.x_recvs >= 1 && sb.x_recvs < 41, "v6={v6}: {sb:?}");
        assert_eq!((sb.plain_recvs, sb.received), (0, 41));
        assert_eq!((sb.x_recv_errors, sb.recv_x_off), (0, 0));
    }
}

#[test]
fn the_fallback_forced_moves_the_same_bytes() {
    for v6 in [false, true] {
        let (a, b) = round_trip(v6, OFF, OFF, &[(40 * 1200 + 500, 1200)], 64);
        assert_eq!(
            (a.stats().x_sends, a.stats().plain_sends),
            (0, 41),
            "v6={v6}"
        );
        assert_eq!((b.stats().x_recvs, b.stats().plain_recvs), (0, 41));
    }
}

#[test]
fn batched_to_a_plain_receiver_and_plain_to_batched() {
    for v6 in [false, true] {
        let (_, b) = round_trip(v6, ON, OFF, &[(30 * 1000, 1000)], 64);
        assert_eq!((b.stats().received, b.stats().x_recvs), (30, 0));
        let (a, b) = round_trip(v6, OFF, ON, &[(30 * 1000, 1000)], 64);
        assert_eq!(a.stats().x_sends, 0);
        assert!(b.stats().x_recvs >= 1);
    }
}

#[test]
fn runs_break_at_the_limit() {
    for v6 in [false, true] {
        // 41 packets, at most 16 a call (a relayed path's train): 16 + 16 + 9.
        let (a, _) = round_trip(v6, ON, ON, &[(40 * 900 + 100, 900)], 16);
        assert_eq!(a.stats().x_sends, 3, "v6={v6}");
        // The most a call carries here: X_MAX.
        let (a, _) = round_trip(v6, ON, ON, &[(130 * 400, 400)], 1000);
        assert_eq!(a.stats().x_sends, 130usize.div_ceil(X_MAX) as u64);
    }
}

/// One `sendmsg_x` carries packets to several destinations; a packet of the other
/// family waits for that family's socket.
#[test]
fn several_destinations_in_one_call_and_only_its_own_family() {
    let mut a4 = Udp::bind(lo(false), ON).unwrap();
    let mut b4 = Udp::bind(lo(false), ON).unwrap();
    let mut c4 = Udp::bind(lo(false), OFF).unwrap();
    let mut tx = batch_of(&[(20 * 1000, 1000)]);
    let sent: Vec<Vec<u8>> = (0..20).map(|i| wire(&mut tx, i)).collect();
    for i in 0..20 {
        let to = match i % 4 {
            0 | 1 => b4.local_addr(),
            2 => c4.local_addr(),
            _ => "[::1]:9".parse().unwrap(),
        };
        tx.set_dest(i, Some(to));
    }
    let rep = a4.send(&mut tx, 64).unwrap();
    assert_eq!(rep.sent, 15);
    assert_eq!(tx.unsent(), 5, "the IPv6 packets wait for an IPv6 socket");
    // What the socket took is sent; what waits is not (lane records count the first).
    for i in 0..20 {
        assert_eq!(tx.is_sent(i), i % 4 != 3, "packet {i}");
    }
    assert_eq!(a4.stats().x_sends, 1, "15 packets to two places, one call");
    let mut rx = RxBatch::new(1 << 20, 2048);
    let got_b: Vec<Vec<u8>> = recv_all(&mut b4, &mut rx, 10)
        .into_iter()
        .map(|g| g.0)
        .collect();
    let got_c: Vec<Vec<u8>> = recv_all(&mut c4, &mut rx, 5)
        .into_iter()
        .map(|g| g.0)
        .collect();
    let want_b: Vec<Vec<u8>> = (0..20)
        .filter(|i| i % 4 < 2)
        .map(|i| sent[i].clone())
        .collect();
    let want_c: Vec<Vec<u8>> = (0..20)
        .filter(|i| i % 4 == 2)
        .map(|i| sent[i].clone())
        .collect();
    assert_eq!(got_b, want_b);
    assert_eq!(got_c, want_c);
    // And the IPv6 ones go when an IPv6 socket sends the same batch.
    let mut a6 = Udp::bind(lo(true), ON).unwrap();
    let rep = a6.send(&mut tx, 64).unwrap();
    assert_eq!((rep.sent, tx.unsent()), (5, 0));
}

/// A datagram longer than a receive message is dropped and counted, by `recvmsg_x` (which
/// doesn't flag it: the spare byte shows it) and by `recvmsg`; one that fills the message
/// exactly arrives whole.
#[test]
fn a_datagram_longer_than_a_message_is_dropped_and_counted() {
    for opts in [ON, OFF] {
        let mut a = Udp::bind(lo(false), OFF).unwrap();
        let mut b = Udp::bind(lo(false), opts).unwrap();
        let mut tx = batch_of(&[(3 * 1200, 1200)]);
        let len = tx.packet_mut(0).len();
        for i in 0..3 {
            tx.set_dest(i, Some(b.local_addr()));
        }
        assert_eq!(a.send(&mut tx, 64).unwrap().sent, 3);
        let mut rx = RxBatch::new(1 << 16, len - 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        while b.stats().truncated < 3 {
            assert!(
                Instant::now() < deadline,
                "three truncations in 5 s, {opts:?}"
            );
            assert_eq!(b.recv(&mut rx).unwrap(), 0);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(b.stats().received, 0);
        // Exactly the message's size: whole.
        let mut rx = RxBatch::new(1 << 16, len);
        assert!(
            a.send_to(&vec![0x5a; len], b.local_addr(), Df::Set)
                .unwrap()
        );
        let got = recv_all(&mut b, &mut rx, 1);
        assert_eq!(got[0].0, vec![0x5a; len], "{opts:?}");
    }
}

#[test]
fn too_big_is_dropped_not_fragmented() {
    // Loopback's MTU is 16384: a 20000-byte datagram with "don't fragment" is refused by
    // the kernel (EMSGSIZE), counted and dropped, not sent in pieces, by either call.
    for opts in [ON, OFF] {
        let mut a = Udp::bind(lo(false), opts).unwrap();
        let b = Udp::bind(lo(false), OFF).unwrap();
        let f = Flow::new(false, false);
        let mut plain = vnet(0, 0, 0, 0, 0, 0);
        plain.extend_from_slice(&f.packet(1, 0, 0, &[1; 20_000], false));
        let mut tx = TxBatch::new(Layout::new(16, 600, 16, 21_000).unwrap(), 1);
        assert_eq!(tx.fill(&mut FakeTun(VecDeque::from([plain]))).unwrap(), 1);
        tx.set_dest(0, Some(b.local_addr()));
        let rep = a.send(&mut tx, 64).unwrap();
        assert_eq!((rep.sent, rep.dropped), (0, 1), "{opts:?}");
        assert_eq!(a.stats().too_big, 1);
        assert_eq!(a.stats().send_x_off, 0, "a size error is not the call's");
        assert_eq!(a.send_x(), opts.send_x);
        assert_eq!(a.kernel_df().unwrap(), Some(Df::Set));
    }
}

/// A batch whose packets want Set, Set, Clear, Clear, Set: every packet arrives whole and
/// in order, the socket switches twice (to Clear and back), each run is one call, and the
/// kernel's options are back at Set.
#[test]
fn dont_fragment_follows_each_packet_and_switches_only_when_it_changes() {
    for v6 in [false, true] {
        for opts in [ON, OFF] {
            let mut a = Udp::bind(lo(v6), opts).unwrap();
            let mut b = Udp::bind(lo(v6), OFF).unwrap();
            let mut tx = batch_of(&[(5 * 1200, 1200)]);
            let sent: Vec<Vec<u8>> = (0..5).map(|i| wire(&mut tx, i)).collect();
            for i in 0..5 {
                tx.set_dest(i, Some(b.local_addr()));
            }
            tx.set_df(2, Df::Clear);
            tx.set_df(3, Df::Clear);
            let rep = a.send(&mut tx, 64).unwrap();
            assert_eq!((rep.sent, rep.dropped), (5, 0), "v6={v6}");
            let st = a.stats();
            assert_eq!(st.df_switches, 2, "v6={v6}: to Clear and back");
            if opts.send_x {
                assert_eq!(st.x_sends, 3, "v6={v6}: three runs");
            } else {
                assert_eq!(st.plain_sends, 5);
            }
            assert_eq!(a.df(), Df::Set);
            assert_eq!(a.kernel_df().unwrap(), Some(Df::Set), "v6={v6}");
            let mut rx = RxBatch::new(1 << 20, 2048);
            let got = recv_all(&mut b, &mut rx, 5);
            for (i, (d, _)) in got.iter().enumerate() {
                assert_eq!(d, &sent[i], "v6={v6}: datagram {i}");
            }
            // A one-off send that wants Clear leaves the socket there, as the kernel says.
            assert!(a.send_to(&[0u8; 32], b.local_addr(), Df::Clear).unwrap());
            assert_eq!(a.kernel_df().unwrap(), Some(Df::Clear), "v6={v6}");
            assert_eq!(a.stats().df_switches, 3);
            // The same need again costs nothing.
            assert!(a.send_to(&[0u8; 32], b.local_addr(), Df::Clear).unwrap());
            assert_eq!(a.stats().df_switches, 3);
            recv_all(&mut b, &mut rx, 2);
        }
    }
}

/// The floor's largest packet, 1312 bytes, over IPv6 either way, arrives whole on
/// loopback. (What DF does on a real link is the host tests' to show.)
#[test]
fn the_ipv6_floor_packet_arrives_whole_either_way() {
    let mut a = Udp::bind(lo(true), ON).unwrap();
    let mut b = Udp::bind(lo(true), ON).unwrap();
    let pkt: Vec<u8> = (0..1312u32).map(|i| (i * 13) as u8).collect();
    let mut rx = RxBatch::new(1 << 20, 2048);
    for df in [Df::Set, Df::Clear, Df::Set] {
        assert!(a.send_to(&pkt, b.local_addr(), df).unwrap(), "{df:?}");
        let got = recv_all(&mut b, &mut rx, 1);
        assert_eq!(got[0].0, pkt, "{df:?}");
    }
    assert_eq!(a.stats().df_switches, 2);
}

/// A wrong family is refused before anything is sent.
#[test]
fn send_to_refuses_the_other_family() {
    let mut a = Udp::bind(lo(false), OFF).unwrap();
    let e = a
        .send_to(&[0; 16], "[::1]:9".parse().unwrap(), Df::Set)
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(a.stats().sent, 0);
}

/// A full receive batch stops the receive; what is left waits for the next one.
#[test]
fn a_full_receive_batch_leaves_the_rest_for_the_next() {
    for opts in [ON, OFF] {
        let mut a = Udp::bind(lo(false), ON).unwrap();
        let mut b = Udp::bind(lo(false), opts).unwrap();
        let mut tx = batch_of(&[(100 * 100, 100)]);
        for i in 0..100 {
            tx.set_dest(i, Some(b.local_addr()));
        }
        assert_eq!(a.send(&mut tx, 64).unwrap().sent, 100);
        // Room for 32 messages of 2048 bytes.
        let mut rx = RxBatch::new(1 << 16, 2048);
        let mut total = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while total < 100 {
            assert!(Instant::now() < deadline, "{total} of 100, {opts:?}");
            let n = b.recv(&mut rx).unwrap();
            assert!(n <= 32);
            total += n;
        }
        assert_eq!(b.stats().received, 100);
    }
}

/// `TxBatch::set_order`: a batch sent in another order than its slots, batched and plain,
/// both families. Slots left out of the order are not sent.
#[test]
fn a_batch_goes_in_the_order_it_is_given() {
    for v6 in [false, true] {
        for opts in [ON, OFF] {
            let mut a = Udp::bind(lo(v6), opts).unwrap();
            let mut b = Udp::bind(lo(v6), ON).unwrap();
            let mut tx = batch_of(&[(12_000, 1200), (80, 80)]);
            let n = tx.len();
            assert_eq!(n, 11);
            let sent: Vec<Vec<u8>> = (0..n).map(|i| wire(&mut tx, i)).collect();
            let order: [u32; 8] = [10, 0, 1, 2, 3, 7, 8, 9];
            assert!(tx.set_order(&order));
            for s in order {
                tx.set_dest(s as usize, Some(b.local_addr()));
            }
            let rep = a.send(&mut tx, 64).unwrap();
            assert_eq!((rep.sent, rep.dropped, rep.blocked), (8, 0, false));
            assert_eq!(tx.unsent(), 0);
            let mut rx = RxBatch::new(1 << 20, 2048);
            let got = recv_all(&mut b, &mut rx, 8);
            for (k, (d, _)) in got.iter().enumerate() {
                assert_eq!(
                    d, &sent[order[k] as usize],
                    "position {k}, v6 {v6}, {opts:?}"
                );
            }
        }
    }
}
