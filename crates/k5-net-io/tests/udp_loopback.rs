//! UDP sockets over loopback, IPv4 and IPv6: GSO sends to GRO receives, the
//! `sendmmsg`/`recvmmsg` fallback forced, runs broken by size and address, and the limits.
//! Every datagram received is compared byte for byte with what was sent, in order.

#![cfg(target_os = "linux")]

mod common;

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use k5net_io::batch::GRO_LEN;
use k5net_io::linux::{Udp, UdpOptions};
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
    gso: true,
    gro: true,
};
const OFF: UdpOptions = UdpOptions {
    gso: false,
    gro: false,
};

fn lo(v6: bool) -> SocketAddr {
    if v6 { "[::1]:0" } else { "127.0.0.1:0" }.parse().unwrap()
}

/// A batch of `sizes.len()` packets made from UDP super-packets of the given payload
/// sizes, each "sealed": its index in the first 8 bytes, 0xee in the last 16.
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
        (a.gso(), b.gro()),
        (send.gso, recv.gro),
        "the kernel has GSO and GRO"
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

/// Packets with a prefix in front (a relay envelope, `TxBatch::set_prefix`) go out as the
/// prefix then the packet, byte for byte, in runs of their own (each datagram is 10 bytes
/// longer, and to another address), with GSO and with the fallback; the others as before.
#[test]
fn a_prefix_goes_out_in_front_of_its_packet() {
    for (v6, opts) in [(false, ON), (true, ON), (false, OFF), (true, OFF)] {
        let mut a = Udp::bind(lo(v6), opts).unwrap();
        let mut b = Udp::bind(lo(v6), opts).unwrap();
        let mut c = Udp::bind(lo(v6), opts).unwrap();
        let f = Flow::new(false, false);
        let payload: Vec<u8> = (0..20 * 1200).map(|i| (i * 3) as u8).collect();
        let layout = Layout::new(16, 16, 16, 2048)
            .unwrap()
            .with_front(64)
            .unwrap();
        let mut tx = TxBatch::new(layout, 64);
        let q = VecDeque::from([f.super_packet(1, 0, 0, &payload, 1200)]);
        assert_eq!(tx.fill(&mut FakeTun(q)).unwrap(), 20);
        let (mut to_b, mut to_c) = (Vec::new(), Vec::new());
        for i in 0..20 {
            let w = tx.packet_mut(i);
            w[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut d = w.to_vec();
            // Every other packet to c, with a prefix of its own.
            if i % 2 == 1 {
                let mut pre = vec![0x08, 0x00];
                pre.extend_from_slice(&[i as u8; 8]);
                assert!(tx.set_prefix(i, &pre));
                pre.append(&mut d);
                to_c.push(pre);
                tx.set_dest(i, Some(c.local_addr()));
            } else {
                to_b.push(d);
                tx.set_dest(i, Some(b.local_addr()));
            }
        }
        let rep = a.send(&mut tx, 128).unwrap();
        assert_eq!((rep.sent, rep.dropped, rep.blocked), (20, 0, false));
        let mut rx = RxBatch::new(1 << 20, 2048);
        let got_b: Vec<Vec<u8>> = recv_all(&mut b, &mut rx, 10)
            .into_iter()
            .map(|g| g.0)
            .collect();
        let got_c: Vec<Vec<u8>> = recv_all(&mut c, &mut rx, 10)
            .into_iter()
            .map(|g| g.0)
            .collect();
        assert_eq!(got_b, to_b, "v6 {v6}, gso {}", opts.gso);
        assert_eq!(got_c, to_c, "v6 {v6}, gso {}", opts.gso);
        assert_eq!(got_c[0].len(), got_b[0].len() + 10);
    }
}

/// `send_run`: datagrams sent from where they lie (a hub forwarding what it received),
/// one GSO send for a run of one length with a shorter last one, `sendmmsg` without GSO,
/// with "don't fragment" clear, or for a run whose lengths differ; byte for byte and in
/// order each way.
#[test]
fn a_run_is_sent_from_where_it_lies() {
    for (v6, opts) in [(false, ON), (true, ON), (false, OFF), (true, OFF)] {
        let mut a = Udp::bind(lo(v6), opts).unwrap();
        let mut b = Udp::bind(lo(v6), opts).unwrap();
        let mut rx = RxBatch::new(1 << 20, 2048);
        // 30 of 1418 bytes and a last one of 700, each its own buffer.
        let bufs: Vec<Vec<u8>> = (0..31u8)
            .map(|k| vec![k; if k == 30 { 700 } else { 1418 }])
            .collect();
        let iov: Vec<std::io::IoSlice<'_>> =
            bufs.iter().map(|b| std::io::IoSlice::new(b)).collect();
        let before = a.stats();
        let rep = a.send_run(&iov, b.local_addr(), Df::Set).unwrap();
        assert_eq!((rep.sent, rep.dropped, rep.blocked), (31, 0, false));
        let after = a.stats();
        if opts.gso {
            assert_eq!(after.gso_sends - before.gso_sends, 1, "one GSO send");
        } else {
            assert_eq!(after.gso_sends, 0);
            assert!(after.mmsg_sends > before.mmsg_sends);
        }
        let got: Vec<Vec<u8>> = recv_all(&mut b, &mut rx, 31)
            .into_iter()
            .map(|g| g.0)
            .collect();
        assert_eq!(got, bufs, "v6 {v6}, gso {}", opts.gso);
        // Not one length, and "don't fragment" clear: sendmmsg, the same bytes.
        let mixed: Vec<Vec<u8>> = (0..5u8).map(|k| vec![k; 100 + usize::from(k)]).collect();
        let iov: Vec<std::io::IoSlice<'_>> =
            mixed.iter().map(|b| std::io::IoSlice::new(b)).collect();
        for df in [Df::Set, Df::Clear] {
            let g0 = a.stats().gso_sends;
            let rep = a.send_run(&iov, b.local_addr(), df).unwrap();
            assert_eq!((rep.sent, rep.dropped, rep.blocked), (5, 0, false));
            assert_eq!(a.stats().gso_sends, g0, "no GSO send for {df:?}");
            let got: Vec<Vec<u8>> = recv_all(&mut b, &mut rx, 5)
                .into_iter()
                .map(|g| g.0)
                .collect();
            assert_eq!(got, mixed);
        }
        assert!(a.send_run(&[], b.local_addr(), Df::Set).unwrap().sent == 0);
    }
}

#[test]
fn gso_to_gro() {
    for v6 in [false, true] {
        // 40 full packets and a short last one.
        let (a, b) = round_trip(v6, ON, ON, &[(40 * 1200 + 500, 1200)], 128);
        assert_eq!(a.stats().gso_sends, 1, "one GSO send for 41 packets");
        assert_eq!(a.stats().mmsg_sends, 0);
        assert!(b.stats().trains >= 1, "GRO joined them");
    }
}

#[test]
fn the_fallback_forced_moves_the_same_bytes() {
    for v6 in [false, true] {
        let (a, b) = round_trip(v6, OFF, OFF, &[(40 * 1200 + 500, 1200)], 128);
        assert_eq!(a.stats().gso_sends, 0);
        assert!(a.stats().mmsg_sends >= 1);
        assert!(
            a.stats().mmsg_sends <= 2,
            "41 packets in at most two sendmmsg calls"
        );
        assert_eq!(b.stats().trains, 0);
    }
}

#[test]
fn gso_to_a_plain_receiver_and_plain_to_gro() {
    for v6 in [false, true] {
        let (_, b) = round_trip(v6, ON, OFF, &[(30 * 1000, 1000)], 128);
        assert_eq!(b.stats().received, 30);
        assert_eq!(b.stats().trains, 0);
        let (a, _) = round_trip(v6, OFF, ON, &[(30 * 1000, 1000)], 128);
        assert_eq!(a.stats().gso_sends, 0);
    }
}

#[test]
fn runs_break_at_a_size_change_and_at_the_limit() {
    for v6 in [false, true] {
        // Three super-packets of different sizes, each with a short last packet: three
        // runs; the second is cut by the limit of 16 a send.
        let (a, _) = round_trip(
            v6,
            ON,
            ON,
            &[
                (5 * 1300 + 1, 1300),
                (40 * 900 + 100, 900),
                (3 * 1200, 1200),
            ],
            16,
        );
        // 6 packets; 41 in 16 + 16 + 9; 3.
        assert_eq!(a.stats().gso_sends, 5);
        // The most a run may be: 128 packets.
        let (a, _) = round_trip(v6, ON, ON, &[(130 * 400, 400)], 1000);
        assert_eq!(a.stats().gso_sends, 2);
    }
}

#[test]
fn a_socket_sends_only_its_own_family_and_alternating_addresses_break_runs() {
    let mut a4 = Udp::bind(lo(false), ON).unwrap();
    let mut b4 = Udp::bind(lo(false), ON).unwrap();
    let mut c4 = Udp::bind(lo(false), ON).unwrap();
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
    let rep = a4.send(&mut tx, 128).unwrap();
    assert_eq!(rep.sent, 15);
    assert_eq!(tx.unsent(), 5, "the IPv6 packets wait for an IPv6 socket");
    // What the socket took is sent; what waits is not (lane records count the first).
    for i in 0..20 {
        assert_eq!(tx.is_sent(i), i % 4 != 3, "packet {i}");
    }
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
    // Runs of two to b, runs of one to c.
    assert_eq!(a4.stats().gso_sends, 5);
    assert_eq!(a4.stats().single_sends, 5);
}

#[test]
fn a_datagram_larger_than_a_plain_slot_is_dropped_and_counted() {
    let mut a = Udp::bind(lo(false), OFF).unwrap();
    let mut b = Udp::bind(lo(false), OFF).unwrap();
    let mut tx = batch_of(&[(3 * 1200, 1200)]);
    for i in 0..3 {
        tx.set_dest(i, Some(b.local_addr()));
    }
    assert_eq!(a.send(&mut tx, 128).unwrap().sent, 3);
    let mut rx = RxBatch::new(GRO_LEN, 512);
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.stats().truncated < 3 {
        assert!(Instant::now() < deadline, "three truncations in 5 s");
        assert_eq!(b.recv(&mut rx).unwrap(), 0);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(b.stats().received, 0);
}

#[test]
fn too_big_for_the_path_is_dropped_not_fragmented() {
    // Loopback's MTU is 65536, so make a packet over the largest UDP payload instead:
    // the kernel refuses it (EMSGSIZE), and it is counted and dropped, not sent in
    // pieces.
    let mut a = Udp::bind(lo(false), OFF).unwrap();
    let b = Udp::bind(lo(false), OFF).unwrap();
    let f = Flow::new(false, false);
    let mut plain = vnet(0, 0, 0, 0, 0, 0);
    plain.extend_from_slice(&f.packet(1, 0, 0, &[1; 65000], false));
    let mut tx = TxBatch::new(Layout::new(16, 600, 16, 66_000).unwrap(), 1);
    assert_eq!(tx.fill(&mut FakeTun(VecDeque::from([plain]))).unwrap(), 1);
    tx.set_dest(0, Some(b.local_addr()));
    let rep = a.send(&mut tx, 128).unwrap();
    assert_eq!((rep.sent, rep.dropped), (0, 1));
    assert_eq!(a.stats().too_big, 1);
    assert_eq!(a.kernel_df().unwrap(), Some(Df::Set));
}

/// A batch whose packets want Set, Set, Clear, Clear, Set: every packet arrives whole and
/// in order, the socket switches twice (to Clear and back), the Clear run goes by
/// `sendmmsg` (never GSO), and the kernel's options are back at Set.
#[test]
fn dont_fragment_follows_each_packet_and_switches_only_when_it_changes() {
    for v6 in [false, true] {
        let mut a = Udp::bind(lo(v6), ON).unwrap();
        let mut b = Udp::bind(lo(v6), OFF).unwrap();
        let mut tx = batch_of(&[(5 * 1200, 1200)]);
        let sent: Vec<Vec<u8>> = (0..5).map(|i| wire(&mut tx, i)).collect();
        for i in 0..5 {
            tx.set_dest(i, Some(b.local_addr()));
        }
        tx.set_df(2, Df::Clear);
        tx.set_df(3, Df::Clear);
        let rep = a.send(&mut tx, 128).unwrap();
        assert_eq!((rep.sent, rep.dropped), (5, 0), "v6={v6}");
        let st = a.stats();
        assert_eq!(st.df_switches, 2, "v6={v6}: to Clear and back");
        assert_eq!(st.gso_sends, 1, "v6={v6}: the first Set run");
        assert_eq!(st.single_sends, 1, "v6={v6}: the last Set run, of one");
        assert_eq!(st.mmsg_sends, 1, "v6={v6}: the Clear run");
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

/// The floor's largest packet, 1312 bytes of UDP payload, over IPv6 either way: whole
/// with Set (loopback carries it), and whole with Clear, where the socket's fragment size
/// is 1280 (a unit test in `linux/udp.rs` shows that size refuses 1312 when the kernel may
/// not fragment), so the kernel fragmented it at the source and the receiver put it back
/// together.
#[test]
fn the_ipv6_floor_packet_arrives_whole_either_way() {
    let mut a = Udp::bind(lo(true), OFF).unwrap();
    let mut b = Udp::bind(lo(true), OFF).unwrap();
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

/// `TxBatch::set_order`: a batch sent in another order than its slots, GSO and the mmsg
/// fallback, both families. Slots left out of the order are not sent (they have no
/// address), and the order goes at the next fill.
#[test]
fn a_batch_goes_in_the_order_it_is_given() {
    for v6 in [false, true] {
        for opts in [ON, OFF] {
            let mut a = Udp::bind(lo(v6), opts).unwrap();
            let mut b = Udp::bind(lo(v6), ON).unwrap();
            // 10 packets of 1200 bytes, then 1 of 80: slots 0..=10.
            let mut tx = batch_of(&[(12_000, 1200), (80, 80)]);
            let n = tx.len();
            assert_eq!(n, 11);
            let sent: Vec<Vec<u8>> = (0..n).map(|i| wire(&mut tx, i)).collect();
            let order: [u32; 8] = [10, 0, 1, 2, 3, 7, 8, 9];
            assert!(!tx.set_order(&[1, 1]), "a slot named twice");
            assert!(!tx.set_order(&[11]), "out of range");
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

/// Two sockets share one batch, each sending only the packets marked with its number
/// (`TxBatch::set_via`, `Udp::send_via`), and a second handle on a socket (`try_clone`)
/// sends from the same address: what a lane does with its own socket and lane 0's.
#[test]
fn sockets_send_only_their_own_packets_of_a_batch_and_a_clone_sends_from_the_same_port() {
    let mut own = Udp::bind(lo(false), ON).unwrap();
    let lane0 = Udp::bind(lo(false), ON).unwrap();
    let mut via0 = lane0.try_clone().unwrap();
    assert_eq!(via0.local_addr(), lane0.local_addr());
    let mut rx_sock = Udp::bind(lo(false), ON).unwrap();
    let to = rx_sock.local_addr();
    let mut b = batch_of(&[(1200 * 6, 1200)]);
    let n = b.len();
    for i in 0..n {
        b.set_dest(i, Some(to));
        // Even packets are this lane's (3), odd ones lane 0's.
        b.set_via(i, if i.is_multiple_of(2) { 3 } else { 0 });
    }
    let r = own.send_via(&mut b, 3, 128).unwrap();
    assert_eq!(r.sent, n / 2);
    assert_eq!(
        b.unsent(),
        n / 2,
        "lane 0's packets wait for lane 0's socket"
    );
    let r = via0.send_via(&mut b, 0, 128).unwrap();
    assert_eq!(r.sent, n / 2);
    assert_eq!(b.unsent(), 0);
    let mut rx = RxBatch::new(1 << 20, 2048);
    let got = recv_all(&mut rx_sock, &mut rx, n);
    let from_own = got.iter().filter(|(_, f)| *f == own.local_addr()).count();
    let from_lane0 = got.iter().filter(|(_, f)| *f == lane0.local_addr()).count();
    assert_eq!((from_own, from_lane0), (n / 2, n / 2));
    for (d, f) in &got {
        let i = u64::from_be_bytes(d[..8].try_into().unwrap()) as usize;
        let want = if i.is_multiple_of(2) {
            own.local_addr()
        } else {
            lane0.local_addr()
        };
        assert_eq!(*f, want, "packet {i} from its own socket");
    }
    assert_eq!(
        via0.stats().sent,
        (n / 2) as u64,
        "the clone counts on its own"
    );
    assert_eq!(lane0.stats().sent, 0);
}
