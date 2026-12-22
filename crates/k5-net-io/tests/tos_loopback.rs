//! TOS and traffic class over loopback (ECN, RFC 6040): a value set per packet of a
//! batch arrives with that datagram, IPv4 and IPv6. On Linux with GSO and GRO on and
//! off (a GSO send carries one value for all its segments, so runs break where the
//! value changes); on macOS with `sendmsg_x` and `recvmsg_x` and with the plain calls.
//! Every datagram is matched to what was sent by its index in its first 8 bytes.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
#[cfg(target_os = "linux")]
use k5net_io::linux::{Udp, UdpOptions};
#[cfg(target_os = "macos")]
use k5net_io::macos::{Udp, UdpOptions};
use k5net_io::{Layout, PacketSource, RxBatch, TxBatch};

struct FakeTun(VecDeque<Vec<u8>>);

impl PacketSource for FakeTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let p = self.0.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        buf[..p.len()].copy_from_slice(&p);
        Ok(p.len())
    }
}

fn lo(v6: bool) -> SocketAddr {
    if v6 { "[::1]:0" } else { "127.0.0.1:0" }.parse().unwrap()
}

/// Every TOS a packet may carry here: the four ECN fields, alone and with EF, in runs
/// of different lengths, so GSO runs break at each change.
const PATTERN: [u8; 24] = [
    0, 0, 2, 2, 2, 1, 1, 3, 0xb8, 0xb8, 0xba, 0xba, 0xba, 0xbb, 0, 0, 0, 2, 1, 1, 1, 1, 3, 0xb9,
];

/// A batch of `n` equal-sized UDP packets, "sealed": index in the first 8 bytes.
fn batch(n: usize) -> TxBatch {
    let f = Flow::new(false, false);
    let q = (0..n)
        .map(|i| {
            let mut v = vnet(0, 0, 0, 0, 0, 0);
            v.extend_from_slice(&f.packet(i as u16, 0, 0, &[i as u8; 1000], false));
            v
        })
        .collect();
    let mut b = TxBatch::new(Layout::new(16, 16, 16, 2048).unwrap(), 256);
    assert_eq!(b.fill(&mut FakeTun(q)).unwrap(), n);
    for i in 0..n {
        let w = b.packet_mut(i);
        w[..8].copy_from_slice(&(i as u64).to_be_bytes());
    }
    b
}

/// Sends `PATTERN` three times over from `a` to `b` and checks every datagram's TOS.
fn round(v6: bool, send: UdpOptions, recv: UdpOptions) -> (Udp, Udp) {
    let mut a = Udp::bind(lo(v6), send).unwrap();
    let mut b = Udp::bind(lo(v6), recv).unwrap();
    let n = PATTERN.len() * 3;
    let mut tx = batch(n);
    for i in 0..n {
        tx.set_dest(i, Some(b.local_addr()));
        tx.set_tos(i, PATTERN[i % PATTERN.len()]);
        assert_eq!(tx.tos(i), PATTERN[i % PATTERN.len()]);
    }
    let rep = a.send(&mut tx, 64).unwrap();
    assert_eq!((rep.sent, rep.dropped, rep.blocked), (n, 0, false));
    let mut rx = RxBatch::new(1 << 20, 2048);
    let mut seen = vec![false; n];
    let mut got = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while got < n {
        assert!(
            Instant::now() < deadline,
            "only {got} of {n} datagrams in 5 s"
        );
        let k = b.recv(&mut rx).unwrap();
        for d in 0..k {
            let mut idx = [0u8; 8];
            idx.copy_from_slice(&rx.datagram(d)[..8]);
            let i = u64::from_be_bytes(idx) as usize;
            assert!(!seen[i], "datagram {i} twice");
            seen[i] = true;
            assert_eq!(
                rx.tos(d),
                PATTERN[i % PATTERN.len()],
                "datagram {i}, v6={v6}, send {send:?}, receive {recv:?}"
            );
            got += 1;
        }
        if k == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(b.stats().tos_missing, 0, "every datagram said its TOS");
    (a, b)
}

#[cfg(target_os = "linux")]
#[test]
fn tos_arrives_per_packet_with_and_without_gso_and_gro() {
    for v6 in [false, true] {
        for gso in [true, false] {
            for gro in [true, false] {
                let (a, b) = round(
                    v6,
                    UdpOptions { gso, gro: true },
                    UdpOptions { gso: true, gro },
                );
                let st = a.stats();
                println!(
                    "linux v6={v6} gso={gso} gro={gro}: send {st:?}; receive {:?}",
                    b.stats()
                );
                if gso {
                    assert!(st.gso_sends > 0, "GSO sent the runs of one TOS");
                    assert_eq!(st.gso_errors, 0);
                    // 72 packets in 36 runs of one value (12 in each round of the
                    // pattern): runs of one packet go as a plain sendmsg.
                    assert_eq!(st.gso_sends + st.single_sends, 36);
                } else {
                    assert!(st.mmsg_sends > 0 && st.gso_sends == 0);
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn tos_arrives_per_packet_through_the_batched_and_plain_calls() {
    let on = UdpOptions::default();
    let off = UdpOptions {
        send_x: false,
        recv_x: false,
    };
    for v6 in [false, true] {
        for (send, recv) in [(on, on), (off, off), (on, off), (off, on)] {
            let (a, b) = round(v6, send, recv);
            println!(
                "macos v6={v6} send_x={} recv_x={}: send {:?}; receive {:?}",
                a.send_x(),
                b.recv_x(),
                a.stats(),
                b.stats()
            );
            assert_eq!(a.stats().tos_probe_failed, 0, "the plain calls carry a TOS");
            if send.send_x {
                assert!(a.stats().x_sends > 0, "sendmsg_x sent what it could");
            }
        }
    }
}
