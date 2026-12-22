//! Tests against a real TUN device and the kernel's own TCP and UDP. They need
//! `/dev/net/tun` and a throwaway network namespace, and are compiled only with the
//! `host-tun-tests` feature; with it on, a missing device or the host's own namespace is
//! a failure, never a skip. Run them as `HOST-TESTS.md` says, one at a time
//! (`--test-threads=1`).
//!
//! Each test makes its own device `k5tN` on 198.18.N.1/24 and 2001:2:0:N::1/64 and plays
//! the far end at .2 and ::2 itself.

#![cfg(all(target_os = "linux", feature = "host-tun-tests"))]

mod common;

use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use k5net_io::batch::SUPER_LEN;
use k5net_io::linux::{Offloads, Tun, TunQueue, Udp, UdpOptions};
use k5net_io::{
    Coalescer, Gso, Layout, PacketSource, RxBatch, Split, TxBatch, VNET_HDR_LEN, VnetHdr,
};

/// Refuses to run outside a throwaway network namespace, or without the device.
fn guard() {
    let host = std::env::var("K5_HOST_NETNS")
        .expect("K5_HOST_NETNS is not set: run these tests as HOST-TESTS.md says");
    let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
    assert_ne!(
        me.to_string_lossy(),
        host,
        "this is the host's network namespace"
    );
    assert!(
        std::path::Path::new("/dev/net/tun").exists(),
        "/dev/net/tun is missing"
    );
}

struct Dev {
    tun: Tun,
    v4: (Ipv4Addr, Ipv4Addr),
    v6: (Ipv6Addr, Ipv6Addr),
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
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn dev(n: u8, queues: usize, want: Offloads) -> Dev {
    guard();
    let tun = Tun::open(&format!("k5t{n}"), queues, want).expect("open the TUN");
    assert_eq!(tun.name(), format!("k5t{n}"));
    let v4 = (Ipv4Addr::new(198, 18, n, 1), Ipv4Addr::new(198, 18, n, 2));
    let v6 = (
        Ipv6Addr::new(0x2001, 2, 0, u16::from(n), 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 2, 0, u16::from(n), 0, 0, 0, 2),
    );
    tun.set_mtu(1400).expect("SIOCSIFMTU");
    tun.set_ipv4(v4.0, 24).expect("SIOCSIFADDR");
    tun.set_ipv6(v6.0, 64).expect("SIOCSIFADDR (IPv6)");
    tun.set_up().expect("SIOCSIFFLAGS");
    Dev { tun, v4, v6 }
}

/// Reads raw packets (virtio header first) until `keep` takes one, or fails after 5 s.
fn read_until(q: &mut TunQueue, buf: &mut [u8], mut keep: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < deadline,
            "nothing wanted came from the TUN in 5 s"
        );
        match q.read_packet(buf) {
            Ok(n) if keep(&buf[..n]) => return buf[..n].to_vec(),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("TUN read: {e}"),
        }
    }
}

/// The L4 destination port of a raw read, if it is TCP or UDP (`proto`).
fn dport(raw: &[u8], proto: u8) -> Option<u16> {
    let p = raw.get(VNET_HDR_LEN..)?;
    if p.len() < 40 {
        return None;
    }
    let (_, hl, pr) = ip_info(p);
    (pr == proto && p.len() >= hl + 4).then(|| u16::from_be_bytes([p[hl + 2], p[hl + 3]]))
}

fn split_raw(raw: &[u8]) -> (VnetHdr, Vec<Vec<u8>>) {
    let h = VnetHdr::parse(raw).expect("the kernel's virtio header parses");
    let pkt = &raw[VNET_HDR_LEN..];
    let s = Split::new(&h, pkt, 2016).expect("the kernel's packet splits");
    let segs = (0..s.count())
        .map(|i| {
            let mut b = vec![0u8; s.seg_len(i)];
            s.write(pkt, i, &mut b);
            b
        })
        .collect();
    (h, segs)
}

#[test]
fn open_records_offloads_and_configures_the_link() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    println!("kernel {}", release.trim());
    let mut d = dev(1, 2, Offloads::FULL);
    assert_eq!(
        d.tun.offloads(),
        Offloads::FULL,
        "kernel {release}: the full set"
    );
    assert_eq!(d.tun.queues().len(), 2);
    // Read back by ioctl in this namespace. Not from /sys/class/net: after `unshare --net`
    // without a mount namespace, sysfs still shows the host's namespace.
    assert_eq!(d.tun.mtu().expect("SIOCGIFMTU"), 1400);
    assert!(d.tun.is_up().expect("SIOCGIFFLAGS"), "IFF_UP");
    d.tun.set_down().expect("SIOCSIFFLAGS down");
    assert!(!d.tun.is_up().expect("SIOCGIFFLAGS"), "IFF_UP cleared");
    d.tun.set_up().expect("SIOCSIFFLAGS up");
    assert!(d.tun.is_up().expect("SIOCGIFFLAGS"), "IFF_UP again");
    // Ten flows from a kernel socket reach the device; each queue is read.
    let s = UdpSocket::bind((d.v4.0, 0)).unwrap();
    for port in 0..10u16 {
        s.send_to(&[7; 100], (d.v4.1, 9000 + port)).unwrap();
    }
    let mut got = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = vec![0u8; SUPER_LEN];
    while got < 10 {
        assert!(
            Instant::now() < deadline,
            "{got} of 10 packets on the queues"
        );
        let mut none = true;
        for q in d.tun.queues() {
            if let Ok(n) = q.read_packet(&mut buf) {
                none = false;
                if dport(&buf[..n], 17).is_some_and(|p| (9000..9010).contains(&p)) {
                    got += 1;
                }
            }
        }
        if none {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    drop(d);
    // Each rung of the ladder, asked for alone, is what is recorded.
    for (i, want) in Offloads::LADDER.iter().enumerate() {
        let d = dev(10 + i as u8, 1, *want);
        assert_eq!(d.tun.offloads(), *want);
        assert_eq!(d.tun.offloads().gro(), want.gro());
    }
}

/// A train of 10 UDP datagrams of 1228 bytes sent by a socket through the TUN: what the
/// TUN reader gets for each set of offloads.
#[test]
fn udp_out_through_the_tun() {
    let mut n = 20;
    for v6 in [false, true] {
        for want in Offloads::LADDER {
            n += 1;
            let mut d = dev(n, 1, want);
            let mut u = Udp::bind(SocketAddr::new(d.local(v6), 0), UdpOptions::default()).unwrap();
            assert!(u.gso());
            // The datagrams' payloads: ten inner packets of a made-up flow (any bytes do).
            let f = Flow::new(false, false);
            let sup = f.super_packet(
                1,
                0,
                0,
                &(0..12_000u32).map(|i| i as u8).collect::<Vec<_>>(),
                1200,
            );
            let mut tx = TxBatch::new(Layout::new(0, 0, 1, 2048).unwrap(), 16);
            let mut src = std::collections::VecDeque::from([sup]);
            struct Q<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
            impl PacketSource for Q<'_> {
                fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    let p = self.0.pop_front().ok_or(std::io::ErrorKind::WouldBlock)?;
                    buf[..p.len()].copy_from_slice(&p);
                    Ok(p.len())
                }
            }
            assert_eq!(tx.fill(&mut Q(&mut src)).unwrap(), 10);
            let sent: Vec<Vec<u8>> = (0..10).map(|i| tx.inner(i).to_vec()).collect();
            let to = SocketAddr::new(d.peer(v6), 9999);
            for i in 0..10 {
                tx.set_dest(i, Some(to));
            }
            let rep = u.send(&mut tx, 128).unwrap();
            assert_eq!(rep.sent, 10, "v6={v6} {want:?}");
            let mut buf = vec![0u8; SUPER_LEN];
            let q = &mut d.tun.queues()[0];
            let mut got = Vec::new();
            let mut kinds = Vec::new();
            while got.len() < 10 {
                let raw = read_until(q, &mut buf, |r| dport(r, 17) == Some(9999));
                let (h, segs) = split_raw(&raw);
                kinds.push((h.gso, h.needs_csum));
                for s in segs {
                    assert!(ip_ok(&s) && l4_ok(&s), "v6={v6} {want:?}: checksums");
                    let (_, hl, _) = ip_info(&s);
                    got.push(s[hl + 8..].to_vec());
                }
            }
            assert_eq!(got, sent, "v6={v6} {want:?}: the bytes");
            println!("v6={v6} {want:?}: (segmentation, NEEDS_CSUM) of each read: {kinds:?}");
            match (want.uso, want.csum) {
                // One USO super-packet.
                (true, _) => assert_eq!(kinds, vec![(Gso::UdpL4, true)]),
                // Cut by the kernel into ten packets, each still with a partial
                // checksum to finish (NEEDS_CSUM), as the lent box showed.
                (false, true) => assert_eq!(kinds, vec![(Gso::None, true); 10]),
                // No CSUM: the GSO send fails with EIO, the socket falls back.
                (false, false) => {
                    assert_eq!(kinds, vec![(Gso::None, false); 10]);
                    assert_eq!(u.stats().gso_errors, 1);
                    assert_eq!(u.stats().gso_turned_off, 1);
                    assert!(!u.gso());
                }
            }
        }
    }
}

/// Ten inner UDP datagrams written to the TUN, coalesced if the offloads allow: a plain
/// socket gets ten datagrams, a GRO socket one train.
#[test]
fn udp_in_through_the_tun() {
    let mut n = 40;
    for v6 in [false, true] {
        for want in [Offloads::FULL, Offloads::LADDER[1]] {
            n += 1;
            let mut d = dev(n, 1, want);
            let (local, peer) = (d.local(v6), d.peer(v6));
            let plain = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
            plain
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut gro = Udp::bind(SocketAddr::new(local, 0), UdpOptions::default()).unwrap();
            assert!(gro.gro());
            let payloads: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 1200]).collect();
            let mk = |port: u16| -> Vec<Vec<u8>> {
                let mut f = Flow::new(v6, false);
                f.src = octets(peer);
                f.dst = octets(local);
                f.sport = 5000;
                f.dport = port;
                (0..10)
                    .map(|i| f.packet(i as u16, 0, 0, &payloads[i], false))
                    .collect()
            };
            let mut co = Coalescer::new(want.gro(), 64);
            for (port, is_gro) in [
                (plain.local_addr().unwrap().port(), false),
                (gro.local_addr().port(), true),
            ] {
                let pkts = mk(port);
                let rep = d.tun.queues()[0].write_batch(&pkts, &mut co);
                assert_eq!(
                    (rep.packets, rep.failed, rep.refused_groups),
                    (10, 0, 0),
                    "v6={v6} {want:?}"
                );
                assert_eq!(rep.writes, if want.uso { 1 } else { 10 });
                if is_gro {
                    let mut rx = RxBatch::new(1 << 20, 2048);
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut got = Vec::new();
                    while got.len() < 10 {
                        assert!(Instant::now() < deadline);
                        let m = gro.recv(&mut rx).unwrap();
                        for i in 0..m {
                            got.push(rx.datagram(i).to_vec());
                        }
                        if m == 0 {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    assert_eq!(got, payloads);
                    if want.uso {
                        assert_eq!(gro.stats().trains, 1, "one train");
                    }
                } else {
                    let mut b = [0u8; 2000];
                    for p in &payloads {
                        let (len, from) = plain.recv_from(&mut b).unwrap();
                        assert_eq!(&b[..len], &p[..]);
                        assert_eq!(from, SocketAddr::new(peer, 5000));
                    }
                }
            }
        }
    }
}

fn tcp_fields(p: &[u8]) -> (u16, u16, u32, u8, usize) {
    let (_, hl, _) = ip_info(p);
    let t = &p[hl..];
    (
        u16::from_be_bytes([t[0], t[1]]),
        u16::from_be_bytes([t[2], t[3]]),
        u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        t[13],
        hl + usize::from(t[12] >> 4) * 4,
    )
}

/// The kernel's TCP through the TUN, with this test as the far end: 64 KiB from the
/// kernel arrive as TSO super-packets and are split; 20 segments back to it are written
/// as one coalesced packet, and the kernel's socket reads exactly those bytes.
#[test]
fn tcp_through_the_tun_both_ways() {
    for (n, v6) in [(61u8, false), (62, true)] {
        let mut d = dev(n, 1, Offloads::FULL);
        let gro_cfg = d.tun.offloads().gro();
        let (local_ip, peer_ip) = (d.local(v6), d.peer(v6));
        let port = 7000;
        let peer = SocketAddr::new(peer_ip, port);
        let data: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        let back: Vec<u8> = (0..20 * 1300u32).map(|i| (i % 241) as u8).collect();
        let (data2, back_len) = (data.clone(), back.len());
        let kernel = std::thread::spawn(move || {
            let mut s = TcpStream::connect_timeout(&peer, Duration::from_secs(5))
                .expect("connect through the TUN");
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.write_all(&data2).unwrap();
            let mut got = vec![0u8; back_len];
            s.read_exact(&mut got).unwrap();
            got
        });
        let q = &mut d.tun.queues()[0];
        let mut buf = vec![0u8; SUPER_LEN];
        let syn = read_until(q, &mut buf, |r| {
            dport(r, 6) == Some(port) && {
                let (_, _, _, fl, _) = tcp_fields(&r[VNET_HDR_LEN..]);
                fl & SYN != 0 && fl & ACK == 0
            }
        });
        let (cport, _, cisn, _, _) = tcp_fields(&syn[VNET_HDR_LEN..]);
        let isn: u32 = 0x1000_0000;
        let mut f = Flow::new(v6, true);
        f.src = octets(peer_ip);
        f.dst = octets(local_ip);
        f.sport = port;
        f.dport = cport;
        f.window = 65535;
        f.ack = cisn.wrapping_add(1);
        f.tcp_opts = vec![2, 4, (1300u16 >> 8) as u8, (1300u16 & 0xff) as u8];
        let synack = f.packet(0, isn, SYN | ACK, &[], false);
        let zero = [0u8; VNET_HDR_LEN];
        q.write_parts(&[IoSlice::new(&zero), IoSlice::new(&synack)])
            .unwrap();
        f.tcp_opts.clear();
        // Receive the 64 KiB, acknowledging as it comes.
        let base = cisn.wrapping_add(1);
        let mut stream = vec![0u8; data.len()];
        let mut have = vec![false; data.len()];
        let mut next = 0usize;
        let mut supers = 0;
        let mut id = 1u16;
        let deadline = Instant::now() + Duration::from_secs(10);
        while next < data.len() {
            assert!(
                Instant::now() < deadline,
                "{next} of {} bytes from the kernel",
                data.len()
            );
            let mut any = false;
            loop {
                let len = match q.read_packet(&mut buf) {
                    Ok(len) => len,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("TUN read: {e}"),
                };
                let raw = &buf[..len];
                if dport(raw, 6) != Some(port) || tcp_fields(&raw[VNET_HDR_LEN..]).0 != cport {
                    continue;
                }
                let (h, segs) = split_raw(raw);
                if h.gso != Gso::None {
                    supers += 1;
                    assert_eq!(h.gso_size, 1300);
                }
                for s in segs {
                    assert!(ip_ok(&s) && l4_ok(&s), "a segment's checksums");
                    let (_, _, seq, _, hl) = tcp_fields(&s);
                    let off = seq.wrapping_sub(base) as usize;
                    for (k, b) in s[hl..].iter().enumerate() {
                        if off + k < stream.len() {
                            stream[off + k] = *b;
                            have[off + k] = true;
                        }
                    }
                    any = true;
                }
            }
            while next < have.len() && have[next] {
                next += 1;
            }
            if any {
                f.ack = base.wrapping_add(next as u32);
                let ack = f.packet(id, isn.wrapping_add(1), ACK, &[], false);
                id = id.wrapping_add(1);
                q.write_parts(&[IoSlice::new(&zero), IoSlice::new(&ack)])
                    .unwrap();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(stream, data, "v6={v6}: the kernel's bytes, reassembled");
        assert!(supers > 0, "v6={v6}: TSO super-packets came");
        // Twenty segments back, written as one.
        f.ack = base.wrapping_add(data.len() as u32);
        let segs: Vec<Vec<u8>> = (0..20)
            .map(|i| {
                f.packet(
                    id.wrapping_add(i as u16),
                    isn.wrapping_add(1 + (i * 1300) as u32),
                    ACK,
                    &back[i * 1300..(i + 1) * 1300],
                    false,
                )
            })
            .collect();
        let mut co = Coalescer::new(gro_cfg, 64);
        let rep = q.write_batch(&segs, &mut co);
        assert_eq!(
            (rep.packets, rep.writes, rep.failed),
            (20, 1, 0),
            "v6={v6}: one coalesced write"
        );
        let got = kernel.join().expect("the kernel side");
        assert_eq!(got, back, "v6={v6}: the kernel's socket read our bytes");
    }
}
