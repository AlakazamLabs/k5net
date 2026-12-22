//! `SIGTERM` and `SIGINT` arrive as bytes on the signal pipe, which poll(2) sees. A test
//! program of its own: a signal goes to the whole process, and the handler is
//! process-wide, so no other test shares it.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use k5net_io::process::{SIGINT, SIGTERM, Signals};

#[cfg(target_os = "linux")]
use k5net_io::linux::wait_readable;
#[cfg(target_os = "macos")]
use k5net_io::macos::wait_readable;

#[test]
fn a_signal_arrives_as_a_byte_and_a_second_install_is_refused() {
    let mut s = Signals::install(&[SIGTERM, SIGINT]).unwrap();
    assert_eq!(s.take(), None);
    let e = Signals::install(&[SIGTERM]).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
    let me = std::process::id().to_string();
    for (flag, sig) in [("-TERM", SIGTERM), ("-INT", SIGINT)] {
        let st = std::process::Command::new("kill")
            .args([flag, &me])
            .status()
            .unwrap();
        assert!(st.success());
        let t0 = Instant::now();
        while !wait_readable(&[s.as_fd()], 100).unwrap() {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "the signal's byte never came"
            );
        }
        assert_eq!(s.take(), Some(sig));
        assert_eq!(s.take(), None);
    }
}
