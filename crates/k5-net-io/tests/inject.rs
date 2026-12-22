//! The `inject` feature: a socket told to fail its next sends does, with the errno it was
//! given, as the kernel would (Linux counts `ENOBUFS` as an error; macOS takes it as a
//! full queue, the datagram unsent), and sends again once they are used up.

#![cfg(all(feature = "inject", any(target_os = "linux", target_os = "macos")))]

use std::net::SocketAddr;

use k5net_io::Df;
#[cfg(target_os = "linux")]
use k5net_io::linux::{Udp, UdpOptions};
#[cfg(target_os = "macos")]
use k5net_io::macos::{Udp, UdpOptions};

#[test]
fn injected_send_errors_are_given_then_used_up() {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut a = Udp::bind(lo, UdpOptions::default()).unwrap();
    let b = std::net::UdpSocket::bind(lo).unwrap();
    let to = b.local_addr().unwrap();
    a.inject_send_errors(libc::ENOBUFS, 2);
    for _ in 0..2 {
        match a.send_to(&[1; 100], to, Df::Set) {
            #[cfg(target_os = "linux")]
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::ENOBUFS)),
            #[cfg(target_os = "macos")]
            Ok(false) => {}
            other => panic!("an injected ENOBUFS gave {other:?}"),
        }
    }
    assert!(
        matches!(a.send_to(&[2; 100], to, Df::Set), Ok(true)),
        "sends again"
    );
    a.inject_send_errors(libc::EAGAIN, 1);
    assert!(
        matches!(a.send_to(&[3; 100], to, Df::Set), Ok(false)),
        "EAGAIN: the socket is full, the datagram not sent"
    );
    assert!(matches!(a.send_to(&[4; 100], to, Df::Set), Ok(true)));
    let mut buf = [0u8; 200];
    let (n, _) = b.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[2; 100][..], "only what was sent arrived");
    let (n, _) = b.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[4; 100][..]);
}
