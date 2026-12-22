//! Tests against a real utun device on a Mac and the kernel's own UDP. They need root (to
//! make a utun), and are compiled only with the `host-tun-tests` feature; with it on, not
//! being root, or a device that won't open, is a failure, never a skip. Run them as
//! `HOST-TESTS-MACOS.md` says, one at a time (`--test-threads=1`).
//!
//! Each test makes its own utun, with 198.18.N.1 (far end 198.18.N.2) and
//! 2001:2:0:N::1 (far end 2001:2:0:N::2), and plays the far end itself. It refuses to run
//! if any interface already has an address in 198.18.0.0/15 or 2001:2::/48, and checks
//! that its utun is gone once closed. Every socket it sends from is scoped to its utun
//! (`IP_BOUND_IF`), so nothing it sends can leave by another interface.

#![cfg(all(target_os = "macos", feature = "host-tun-tests"))]

mod common;

use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use k5net_io::batch::SUPER_LEN;
use k5net_io::macos::{self, IN6_IFF_UNUSABLE, Utun};
use k5net_io::{
    Coalescer, GroConfig, Layout, PacketSink, RxBatch, TxBatch, VNET_HDR_LEN, write_packets,
};

/// An address in the ranges these tests use.
fn ours(a: &IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 198 && (o[1] & 0xfe) == 18
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            s[0] == 0x2001 && s[1] == 2 && s[2] == 0
        }
    }
}

/// Refuses to run without root, or if the test ranges are in use; returns the utuns
/// there are before the test.
fn guard() -> Vec<String> {
    assert!(
        macos::is_root(),
        "not root: run these tests as HOST-TESTS-MACOS.md says"
    );
    let all = macos::interfaces().expect("getifaddrs");
    for (name, a) in &all {
        if let Some(a) = a {
            assert!(
                !ours(a),
                "{name} already has {a}, in 198.18.0.0/15 or 2001:2::/48: refusing to run"
            );
        }
    }
    utuns(&all)
}

fn utuns(all: &[(String, Option<IpAddr>)]) -> Vec<String> {
    let mut v: Vec<String> = all
        .iter()
        .filter(|(n, _)| n.starts_with("utun"))
        .map(|(n, _)| n.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

struct Dev {
    utun: Utun,
    index: u32,
    v4: (Ipv4Addr, Ipv4Addr),
    v6: (Ipv6Addr, Ipv6Addr),
    before: Vec<String>,
}

impl Dev {
    fn local(&self, v6: bool) -> IpAddr {
        if v6 {
            self.v6.0.into()
        } else {
            self.v4.0.into()
        }
    }
    fn peer(&self, v6: bool) -> IpAddr {
        if v6 {
            self.v6.1.into()
        } else {
            self.v4.1.into()
        }
    }

    /// A UDP socket on the utun's address, scoped to the utun.
    fn socket(&self, v6: bool) -> UdpSocket {
        let s = UdpSocket::bind(SocketAddr::new(self.local(v6), 0)).expect("bind on the utun");
        macos::bind_to_interface(&s, v6, self.index).expect("IP_BOUND_IF");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    /// Closes the utun and checks it is gone, and that the utuns are as before.
    fn close(self) {
        let name = self.utun.name().to_owned();
        drop(self.utun);
        let deadline = Instant::now() + Duration::from_secs(5);
        while macos::if_index(&name).is_ok() {
            assert!(
                Instant::now() < deadline,
                "{name} still there 5 s after close"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let after = utuns(&macos::interfaces().expect("getifaddrs"));
        assert_eq!(
            after, self.before,
            "the utuns after the test are those before it"
        );
        println!("{name}: gone after close");
    }
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn dev(n: u8) -> Dev {
    let before = guard();
    let utun = Utun::open().expect("open a utun");
    let name = utun.name().to_owned();
    assert!(name.starts_with("utun"), "{name}");
    assert!(!before.contains(&name), "{name} is new");
    let index = macos::if_index(&name).expect("the utun's index");
    let v4 = (Ipv4Addr::new(198, 18, n, 1), Ipv4Addr::new(198, 18, n, 2));
    let v6 = (
        Ipv6Addr::new(0x2001, 2, 0, u16::from(n), 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 2, 0, u16::from(n), 0, 0, 0, 2),
    );
    utun.set_mtu(1400).expect("SIOCSIFMTU");
    utun.set_ipv4_p2p(v4.0, v4.1, 32).expect("SIOCAIFADDR");
    utun.set_ipv6_p2p(v6.0, v6.1).expect("SIOCAIFADDR_IN6");
    utun.set_up().expect("SIOCSIFFLAGS");
    println!(
        "{name}: index {index}, {} -> {}, {} -> {}",
        v4.0, v4.1, v6.0, v6.1
    );
    Dev {
        utun,
        index,
        v4,
        v6,
        before,
    }
}

/// Reads packets (zero virtio header first) until `keep` takes one, or fails after 5 s.
/// Packets the kernel sends on its own (IPv6 neighbour discovery, MLD) are passed over
/// and counted.
fn read_until(u: &mut Utun, buf: &mut [u8], mut keep: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut other = 0;
    loop {
        assert!(
            Instant::now() < deadline,
            "nothing wanted came from the utun in 5 s ({other} other packets)"
        );
        match u.read_packet(buf) {
            Ok(n) => {
                assert_eq!(
                    buf[..VNET_HDR_LEN],
                    [0; VNET_HDR_LEN],
                    "a zero virtio header"
                );
                if keep(&buf[VNET_HDR_LEN..n]) {
                    return buf[VNET_HDR_LEN..n].to_vec();
                }
                other += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("utun read: {e}"),
        }
    }
}

/// The UDP destination port of a packet, if it is UDP.
fn udp_dport(p: &[u8]) -> Option<u16> {
    if p.len() < 28 {
        return None;
    }
    let (v6, hl, proto) = ip_info(p);
    if proto != 17 || (v6 && p.len() < 48) || p.len() < hl + 8 {
        return None;
    }
    Some(u16::from_be_bytes([p[hl + 2], p[hl + 3]]))
}

/// The device opens (root), takes its MTU, both addresses and its link state, reads
/// them all back by ioctl, is non-blocking with its descriptor exposed, and is gone once
/// closed.
#[test]
fn open_configures_reads_back_and_goes_away() {
    let d = dev(1);
    let name = d.utun.name().to_owned();
    assert_eq!(d.utun.mtu().unwrap(), 1400);
    assert_eq!(macos::link_mtu(&name).unwrap(), 1400);
    assert!(d.utun.is_up().unwrap());
    assert_ne!(macos::link_flags(&name).unwrap() & libc::IFF_POINTOPOINT, 0);
    assert_eq!(macos::ipv4_addr(&name).unwrap(), Some(d.v4.0));
    let f = macos::ipv6_addr_flags(&name, d.v6.0)
        .unwrap()
        .expect("the IPv6 address is on the utun");
    assert_eq!(f & IN6_IFF_UNUSABLE, 0, "usable at once (no DAD): {f:#x}");
    // An IPv6 address with a prefix and no far end, as the daemon will set one.
    let extra = Ipv6Addr::new(0x2001, 2, 0, 0x101, 0, 0, 0, 1);
    d.utun
        .set_ipv6(extra, 64)
        .expect("SIOCAIFADDR_IN6 with a prefix");
    let f = macos::ipv6_addr_flags(&name, extra)
        .unwrap()
        .expect("the second IPv6 address");
    assert_eq!(f & IN6_IFF_UNUSABLE, 0, "{f:#x}");
    // Non-blocking: with nothing sent, a read soon says so (the kernel may send a packet
    // of its own first, which is read and passed over).
    let mut u = d;
    let mut buf = vec![0u8; SUPER_LEN];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match u.utun.read_packet(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Ok(_) => assert!(Instant::now() < deadline, "the utun never ran dry"),
            Err(e) => panic!("utun read: {e}"),
        }
    }
    use std::os::fd::AsRawFd;
    assert!(u.utun.as_raw_fd() >= 0);
    u.utun.set_down().unwrap();
    assert!(!u.utun.is_up().unwrap());
    u.close();
}

/// Datagrams from a kernel socket come out of the utun whole, IPv4 and IPv6, each with
/// its family prefix taken off and a zero virtio header put on; a [`TxBatch`] fills from
/// the utun and holds them as the data loop would see them.
#[test]
fn udp_out_through_the_utun() {
    let mut d = dev(2);
    let mut buf = vec![0u8; SUPER_LEN];
    for v6 in [false, true] {
        let s = d.socket(v6);
        let to = SocketAddr::new(d.peer(v6), 40_000);
        let payload: Vec<u8> = (0..1000u32).map(|i| (i * 3) as u8).collect();
        s.send_to(&payload, to).expect("send through the utun");
        let p = read_until(&mut d.utun, &mut buf, |p| udp_dport(p) == Some(40_000));
        let (pv6, hl, _) = ip_info(&p);
        assert_eq!(pv6, v6);
        assert!(l4_ok(&p), "v6={v6}: the kernel's checksums verify");
        assert_eq!(&p[hl + 8..], &payload[..], "v6={v6}");
        assert_eq!(
            addrs(&p),
            (&octets(d.local(v6))[..], &octets(d.peer(v6))[..])
        );
        // Ten more, read by a batch.
        for i in 0..10u8 {
            s.send_to(&[i; 200], to).unwrap();
        }
        let mut tx = TxBatch::new(Layout::new(16, 16, 16, 2048).unwrap(), 64);
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while got.len() < 10 {
            assert!(Instant::now() < deadline, "v6={v6}: {} of 10", got.len());
            let n = tx.fill(&mut d.utun).unwrap();
            for i in 0..n {
                let p = tx.inner(i);
                if udp_dport(p) == Some(40_000) {
                    got.push(p.to_vec());
                }
            }
            if n == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        for (i, p) in got.iter().enumerate() {
            let (_, hl, _) = ip_info(p);
            assert_eq!(&p[hl + 8..], &[i as u8; 200][..], "v6={v6}: datagram {i}");
        }
        assert_eq!(tx.stats().malformed, 0);
    }
    println!("{:?}", d.utun.stats());
    assert_eq!(d.utun.stats().bad_reads, 0);
    d.close();
}

/// Datagrams written to the utun reach a kernel socket, IPv4 and IPv6: one written
/// alone, then ten through the coalescer with everything allowed. utun takes no
/// super-packets, so the coalesced write is refused, the ten go one by one, and
/// coalescing of UDP is turned off; with the utun's own [`Utun::gro`], nothing is refused.
#[test]
fn udp_in_through_the_utun() {
    let mut d = dev(3);
    for v6 in [false, true] {
        let s = d.socket(v6);
        let port = s.local_addr().unwrap().port();
        let mut f = Flow::new(v6, false);
        f.src = octets(d.peer(v6));
        f.dst = octets(d.local(v6));
        f.dport = port;
        let one = f.packet(1, 0, 0, &[0x42; 300], false);
        let parts = [IoSlice::new(Coalescer::plain_vnet()), IoSlice::new(&one)];
        assert_eq!(d.utun.write_packet(&parts).unwrap(), one.len());
        let mut rbuf = [0u8; 2048];
        let (n, from) = s.recv_from(&mut rbuf).expect("the datagram written");
        assert_eq!(&rbuf[..n], &[0x42; 300][..], "v6={v6}");
        assert_eq!(from, SocketAddr::new(d.peer(v6), f.sport));
        for (cfg, refused) in [(GroConfig::ALL, 1), (d.utun.gro(), 0)] {
            let mut rx = RxBatch::new(1 << 16, 2048);
            for i in 0..10u16 {
                let p = f.packet(i + 2, 0, 0, &[i as u8; 500], false);
                assert!(rx.push_copy(&p, from));
            }
            for i in 0..10 {
                let len = rx.datagram(i).len();
                rx.set_inner(i, 0, len);
            }
            let mut gro = Coalescer::new(cfg, rx.capacity());
            let rep = write_packets(&rx, &mut gro, &mut d.utun);
            assert_eq!(
                (rep.packets, rep.failed, rep.refused_groups),
                (10, 0, refused),
                "v6={v6} {cfg:?}"
            );
            assert!(!gro.config().udp, "UDP coalescing is off after a refusal");
            for i in 0..10u8 {
                let n = s.recv(&mut rbuf).expect("one of the ten");
                assert_eq!(&rbuf[..n], &[i; 500][..], "v6={v6} {cfg:?}: datagram {i}");
            }
        }
    }
    // A packet that is neither IPv4 nor IPv6, and a non-zero virtio header, are refused
    // here without a system call.
    let junk = [0x50u8; 40];
    let e = d
        .utun
        .write_packet(&[IoSlice::new(Coalescer::plain_vnet()), IoSlice::new(&junk)])
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    let mut hdr = [0u8; VNET_HDR_LEN];
    hdr[0] = 1;
    let e = d
        .utun
        .write_packet(&[IoSlice::new(&hdr), IoSlice::new(&junk)])
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    println!("{:?}", d.utun.stats());
    d.close();
}

/// Without root a utun is refused; with it (this test runs as root), a second and a
/// third open give two more distinct devices, and closing one leaves the other.
#[test]
fn units_are_picked_by_the_kernel_and_close_alone() {
    let before = guard();
    let a = Utun::open().expect("a utun");
    let b = Utun::open().expect("another utun");
    assert_ne!(a.name(), b.name());
    let (na, nb) = (a.name().to_owned(), b.name().to_owned());
    drop(a);
    let deadline = Instant::now() + Duration::from_secs(5);
    while macos::if_index(&na).is_ok() {
        assert!(Instant::now() < deadline, "{na} still there after close");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(macos::if_index(&nb).is_ok(), "{nb} is still there");
    drop(b);
    let deadline = Instant::now() + Duration::from_secs(5);
    while macos::if_index(&nb).is_ok() {
        assert!(Instant::now() < deadline, "{nb} still there after close");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(utuns(&macos::interfaces().unwrap()), before);
}

/// `getsockopt(SOL_SOCKET, name)` as an int.
fn sockopt(s: &UdpSocket, name: libc::c_int) -> i64 {
    use std::os::fd::AsRawFd;
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` are live locals of the sizes passed; the descriptor is open
    // for the call (borrowed from `s`).
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw mut v).cast(),
            &raw mut len,
        )
    };
    if r == 0 { i64::from(v) } else { -1 }
}

/// What a sender sees when the interface queue in front of it is full (the macOS
/// `ENOBUFS` case: the data loop waits for a full socket to be writable, which a socket
/// that answers `ENOBUFS` may already say it is). The bottleneck is this test's own
/// utun: what is sent to its far end waits in the utun's queue until this program reads
/// it, so not reading it fills the queue, and reading it at a fixed rate makes a link
/// of that rate. A measurement: it prints, and fails only if nothing is learnt (no send
/// was ever refused).
///
/// 1. Nothing reads the utun: how many datagrams go before the first refusal, with which
///    error; whether poll(2) then says the socket is writable; `SO_NWRITE` and
///    `SO_SNDBUF`; and for 200 ms of "send, and on a refusal wait for writable (at most
///    100 ms)", how many calls are made. Unconnected (as the data loop's sockets are) and
///    connected (XNU's flow advisory is for connected sockets only).
/// 2. The utun read at about 20,000 packets a second (20 every millisecond), the sender
///    offering all it can for 2 s under each way of waiting after a refusal: for
///    writable (poll, at most 100 ms); a fixed pause of 1 ms; of 250 µs. Calls, refusals,
///    datagrams through, and the sender's CPU.
#[test]
fn a_full_interface_queue_and_what_a_sender_sees() {
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let mut d = dev(4);
    let to = SocketAddr::new(d.peer(false), 9);
    let payload = [0x5au8; 1200];
    let mut rbuf = vec![0u8; SUPER_LEN];
    let drain = |u: &mut Utun, b: &mut [u8]| {
        let mut n = 0u64;
        while u.read_packet(b).is_ok() {
            n += 1;
        }
        n
    };
    drain(&mut d.utun, &mut rbuf);
    let errno = |e: &io::Error| match e.raw_os_error() {
        Some(libc::ENOBUFS) => "ENOBUFS",
        Some(libc::EAGAIN) => "EAGAIN",
        _ => "other",
    };
    let mut refused_ever = false;
    for connected in [false, true] {
        let s = d.socket(false);
        s.set_nonblocking(true).unwrap();
        if connected {
            s.connect(to).unwrap();
        }
        let send = |s: &UdpSocket| {
            if connected {
                s.send(&payload)
            } else {
                s.send_to(&payload, to)
            }
        };
        let mut ok = 0u64;
        let first = loop {
            match send(&s) {
                Ok(_) => ok += 1,
                Err(e) => break Some(e),
            }
            if ok >= 200_000 {
                break None;
            }
        };
        let Some(first) = first else {
            println!("ENOBUFS connected={connected}: 200000 sent, none refused");
            drain(&mut d.utun, &mut rbuf);
            continue;
        };
        refused_ever = true;
        let writable = macos::wait_ready(&[], &[s.as_fd()], 0).unwrap();
        println!(
            "ENOBUFS connected={connected}: {ok} sent before the first refusal ({}, errno {:?}); \
             poll says writable: {writable}; SO_NWRITE {} SO_SNDBUF {}",
            errno(&first),
            first.raw_os_error(),
            sockopt(&s, libc::SO_NWRITE),
            sockopt(&s, libc::SO_SNDBUF)
        );
        let (mut calls, mut nobufs, mut again, mut sent, mut waits_ready) = (0u64, 0, 0, 0, 0);
        let t0 = Instant::now();
        let cpu0 = macos::thread_cpu_time().unwrap();
        while t0.elapsed() < Duration::from_millis(200) {
            calls += 1;
            match send(&s) {
                Ok(_) => sent += 1,
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ENOBUFS) {
                        nobufs += 1;
                    } else {
                        again += 1;
                    }
                    if macos::wait_ready(&[], &[s.as_fd()], 100).unwrap() {
                        waits_ready += 1;
                    }
                }
            }
        }
        let cpu = (macos::thread_cpu_time().unwrap() - cpu0).as_secs_f64();
        println!(
            "ENOBUFS connected={connected} full, wait for writable: {calls} calls in 200 ms \
             ({:.0}/s), {nobufs} ENOBUFS, {again} EAGAIN, {sent} sent, {waits_ready} waits \
             returned writable, CPU {:.0}%",
            calls as f64 / 0.2,
            cpu / 0.2 * 100.0
        );
        let n = drain(&mut d.utun, &mut rbuf);
        println!("ENOBUFS connected={connected}: {n} read from the utun afterwards");
    }
    assert!(
        refused_ever,
        "no send was ever refused: the utun never filled"
    );

    // 2. A link of about 20,000 packets a second.
    #[derive(Clone, Copy, Debug)]
    enum Wait {
        Writable,
        Pause(u64),
    }
    for wait in [Wait::Writable, Wait::Pause(1000), Wait::Pause(250)] {
        drain(&mut d.utun, &mut rbuf);
        let s = d.socket(false);
        s.set_nonblocking(true).unwrap();
        let stop = AtomicBool::new(false);
        let got = AtomicU64::new(0);
        let (mut calls, mut nobufs, mut sent) = (0u64, 0u64, 0u64);
        let mut cpu = 0.0;
        let secs = 2.0;
        std::thread::scope(|sc| {
            let utun = &mut d.utun;
            let (stop, got) = (&stop, &got);
            sc.spawn(move || {
                let mut b = vec![0u8; SUPER_LEN];
                let t0 = Instant::now();
                let mut due = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let ms = t0.elapsed().as_millis() as u64;
                    while due <= ms {
                        for _ in 0..20 {
                            if utun.read_packet(&mut b).is_ok() {
                                got.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        due += 1;
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            });
            let t0 = Instant::now();
            let cpu0 = macos::thread_cpu_time().unwrap();
            while t0.elapsed().as_secs_f64() < secs {
                calls += 1;
                match s.send_to(&payload, to) {
                    Ok(_) => sent += 1,
                    Err(e) => {
                        nobufs += u64::from(e.raw_os_error() == Some(libc::ENOBUFS));
                        match wait {
                            Wait::Writable => {
                                let _ = macos::wait_ready(&[], &[s.as_fd()], 100);
                            }
                            Wait::Pause(us) => std::thread::sleep(Duration::from_micros(us)),
                        }
                    }
                }
            }
            cpu = (macos::thread_cpu_time().unwrap() - cpu0).as_secs_f64();
            stop.store(true, Ordering::Relaxed);
        });
        println!(
            "ENOBUFS link 20k/s, wait {wait:?}: {:.0} calls/s, {:.0} ENOBUFS/s, {:.0} sent/s, \
             {:.0} read/s from the utun, sender CPU {:.0}%",
            calls as f64 / secs,
            nobufs as f64 / secs,
            sent as f64 / secs,
            got.load(Ordering::Relaxed) as f64 / secs,
            cpu / secs * 100.0
        );
    }
    drain(&mut d.utun, &mut rbuf);
    d.close();
}
