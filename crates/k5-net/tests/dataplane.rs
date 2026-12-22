//! Two data loops in one process, each over a stand-in TUN, with real UDP on loopback
//! between them through one or two forwarders (each a path): K5P's real handshake, gate,
//! timers and key update, and the path manager, traffic logic and network events in the
//! loop. Inner packets both ways, a TSO super-packet split at one end and coalesced at the
//! other, a key update in the middle, a replayed and a corrupted outer packet dropped, an
//! inner packet too big for its path; no IP packet before a path's validation, failover
//! when a path stops answering, a network change that makes the path manager probe
//! again, ECN CE from the outer header, and a latency flow ahead of a bulk backlog.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings, TICK_MS};
use k5net_daemon::inner;
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::random::OsEntropy;
use k5net_io::route::{Change, Changes};
use k5net_path::State;
use k5p::session::Slot;

fn world(path_size: usize) -> World<FakeTun> {
    World::new(
        FakeTun::default(),
        FakeTun::default(),
        path_size,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    )
}

/// Small packets both ways, IPv4 and IPv6, arrive whole and in order.
fn small_packets_both_ways(w: &mut World<FakeTun>, tag: u8) {
    for (a_to_b, v6) in [(true, false), (true, true), (false, false), (false, true)] {
        let f = Flow::new(v6, false, a_to_b);
        let sent: Vec<Vec<u8>> = (0..10u16)
            .map(|i| f.packet(i, 0, 0, &[tag ^ i as u8; 100], false))
            .collect();
        let from = if a_to_b { &mut w.a } else { &mut w.b };
        for p in &sent {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(p);
            from.tun_mut().input.push_back(r);
        }
        w.run(5, 1);
        let to = if a_to_b { &mut w.b } else { &mut w.a };
        let got = to.tun_mut().take();
        assert_eq!(got.len(), 10, "a_to_b={a_to_b} v6={v6}");
        for (g, s) in got.iter().zip(&sent) {
            assert!(sums_ok(g), "checksums, a_to_b={a_to_b} v6={v6}");
            assert_eq!(payload(g), payload(s));
            assert_eq!(addrs(g), addrs(s));
        }
    }
}

#[test]
fn inner_packets_cross_both_ways_through_a_key_update() {
    let mut w = world(1472);
    w.proxy.keep = true;
    w.establish();
    assert!(
        w.a.stats().established >= 2,
        "a restricted session, then a normal one"
    );
    small_packets_both_ways(&mut w, 0x10);

    // A TSO super-packet of 20 segments, split at A and coalesced at B.
    let f = Flow::new(false, true, true);
    let data: Vec<u8> = (0..20 * 1360u32).map(|i| (i * 7) as u8).collect();
    w.a.tun_mut()
        .input
        .push_back(f.super_packet(1, 5000, ACK | PSH, &data, 1360));
    w.run(5, 1);
    let writes = w.b.tun_mut().written.len();
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 20, "20 segments");
    assert!(
        writes < 20,
        "coalesced at B: {writes} writes for 20 segments"
    );
    let mut joined = Vec::new();
    let mut next = 5000u32;
    for g in &got {
        assert!(sums_ok(g));
        let (seq, pl) = payload(g);
        assert_eq!(seq, next, "in order, nothing lost");
        next += pl.len() as u32;
        joined.extend_from_slice(pl);
    }
    assert_eq!(joined, data);

    // A key update in the middle: 60 s after a lane's first packet its sender moves to
    // the next phase at its next packet (data or keepalive), and the receiver follows,
    // keeping the previous key for 3 s. The clock moves 100 ms a pass, so keepalives
    // run as they would and the session stays alive.
    assert_eq!(
        w.b.endpoint().previous_lane_keys(&w.a_id, Slot::Current),
        Some(0)
    );
    let session = w.b.endpoint().session(&w.a_id, Slot::Current);
    w.run(610, 100);
    small_packets_both_ways(&mut w, 0x20);
    assert_eq!(
        w.b.endpoint().session(&w.a_id, Slot::Current),
        session,
        "the same session: no new handshake"
    );
    assert_eq!(
        w.b.endpoint().previous_lane_keys(&w.a_id, Slot::Current),
        Some(1),
        "B moved to A's next phase and holds the previous key"
    );
    assert_eq!(
        w.a.endpoint().previous_lane_keys(&w.b_id, Slot::Current),
        Some(1)
    );
    w.run(10, 400);
    assert_eq!(
        w.b.endpoint().previous_lane_keys(&w.a_id, Slot::Current),
        Some(0),
        "erased 3 s later"
    );
    small_packets_both_ways(&mut w, 0x30);

    // A replayed and a corrupted outer packet: both dropped by B, nothing written.
    let old = w
        .proxy
        .kept
        .last()
        .expect("a kept transport packet")
        .clone();
    let dropped = w.b.endpoint().counters().dropped;
    let opened = w.b.stats().opened;
    w.proxy.inject_to_b(&old);
    w.run(2, 1);
    assert_eq!(w.b.endpoint().counters().dropped, dropped + 1, "the replay");
    let mut bad = w.proxy.kept[w.proxy.kept.len() / 2].clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    w.proxy.inject_to_b(&bad);
    let mut fresh = old.clone();
    fresh[20] ^= 0x80;
    w.proxy.inject_to_b(&fresh);
    w.run(2, 1);
    assert_eq!(
        w.b.endpoint().counters().dropped,
        dropped + 3,
        "two forgeries"
    );
    assert_eq!(w.b.stats().opened, opened);
    assert!(w.b.tun_mut().take().is_empty(), "nothing reached the TUN");
    // And the session still carries traffic.
    small_packets_both_ways(&mut w, 0x40);
    let s = w.a.stats();
    assert_eq!(
        (s.no_route, s.bad_inner, s.bad_source, s.refused),
        (0, 0, 0, 0)
    );
}

/// A packet for a peer with no session yet is held while the handshake runs, then sent.
#[test]
fn packets_wait_for_the_first_session() {
    let mut w = world(1472);
    let f = Flow::new(false, false, true);
    for i in 0..5u16 {
        w.a.tun_mut()
            .input
            .push_back(f.read(i, 0, 0, &[i as u8; 64]));
    }
    w.run(1, 1);
    assert_eq!(w.a.stats().held, 5);
    let until = w.now + 30_000;
    while w.b.tun_mut().written.is_empty() {
        assert!(w.now < until, "the held packets never arrived");
        w.run(1, 1);
    }
    w.run(5, 1);
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 5);
    for (i, g) in got.iter().enumerate() {
        assert_eq!(payload(g).1, &[i as u8; 64][..]);
    }
    assert_eq!(w.a.stats().hold_dropped, 0);
}

/// A path below the floor (1232): inner packets up to 1280 bytes go, sent with "don't
/// fragment" clear. A larger one with DF gets an ICMP "fragmentation needed" (IPv4) or
/// "packet too big" (IPv6) with 1280, at most 10 a second; a larger IPv4 one without DF
/// is fragmented and arrives as fragments.
#[test]
fn too_big_inner_packets_get_icmp_or_are_fragmented() {
    let mut w = world(1232);
    w.establish();
    assert_eq!(w.a.inner_max(&w.b_id), Some(1280));
    // 1280 bytes fit.
    let f4 = Flow::new(false, false, true);
    w.a.tun_mut().input.push_back(f4.read(1, 0, 0, &[1; 1252]));
    w.run(3, 1);
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].len(), 1280);
    let (sock4, _) = w.a.udp_stats();
    assert!(
        sock4.unwrap().df_switches >= 1,
        "the socket went to DF clear"
    );

    // 15 too big with DF, IPv4 and IPv6: 10 ICMP, 5 over the limit.
    let f6 = Flow::new(true, false, true);
    for i in 0..15u16 {
        let f = if i % 2 == 0 { &f4 } else { &f6 };
        w.a.tun_mut().input.push_back(f.read(i, 0, 0, &[2; 1400]));
    }
    w.run(3, 1);
    let s = w.a.stats();
    assert_eq!((s.icmp_sent, s.icmp_limited), (10, 5));
    let icmp = w.a.tun_mut().take_raw();
    assert_eq!(icmp.len(), 10);
    for m in &icmp {
        if m[0] >> 4 == 4 {
            assert_eq!((m[9], m[20], m[21]), (1, 3, 4), "fragmentation needed");
            assert_eq!(u16::from_be_bytes([m[26], m[27]]), 1280);
            assert_eq!(&m[16..20], &f4.src[..], "to the inner source");
            assert_eq!(ones_sum(&[&m[20..]]), 0xffff);
        } else {
            assert_eq!((m[6], m[40], m[41]), (58, 2, 0), "packet too big");
            assert_eq!(u32::from_be_bytes(m[44..48].try_into().unwrap()), 1280);
            assert_eq!(&m[24..40], &f6.src[..]);
            let ps = pseudo(&m[8..24], &m[24..40], 58, m.len() - 40);
            assert_eq!(ones_sum(&[&ps, &m[40..]]), 0xffff);
        }
    }
    assert!(w.b.tun_mut().take().is_empty(), "none of them crossed");
    // A second later, the bucket has refilled.
    w.now += 1_000;
    w.a.tun_mut().input.push_back(f4.read(99, 0, 0, &[2; 1400]));
    w.run(1, 1);
    assert_eq!(w.a.stats().icmp_sent, 11);
    w.a.tun_mut().take_raw();

    // IPv4 without DF, 1500 bytes (a TUN whose MTU is above the path's inner size):
    // fragmented to 1280, reassembled here.
    let mut nodf = f4.clone();
    nodf.df = false;
    let data: Vec<u8> = (0..1472u32).map(|i| (i * 3) as u8).collect();
    w.a.tun_mut().input.push_back(nodf.read(7, 0, 0, &data));
    w.run(3, 1);
    assert_eq!(w.a.stats().fragments, 2);
    let frags = w.b.tun_mut().take_raw();
    assert_eq!(frags.len(), 2);
    let mut whole = vec![0u8; 8 + data.len()];
    for f in &frags {
        assert!(f.len() <= 1280);
        let off = usize::from(u16::from_be_bytes([f[6], f[7]]) & 0x1fff) * 8;
        whole[off..off + f.len() - 20].copy_from_slice(&f[20..]);
    }
    assert_eq!(&whole[8..], &data[..]);
}

/// A TUN MTU larger than a lane's slot holds is refused at set-up, with an error that
/// says so, rather than its packets dropped unseen later.
#[test]
fn a_tun_mtu_larger_than_a_slot_is_refused() {
    let key = NodeKey::generate().unwrap();
    let lo = ["127.0.0.1:0".parse().unwrap()];
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.tun_mtu = 2017;
    let e = Dataplane::new(
        &key,
        s.clone(),
        FakeTun::default(),
        &lo,
        vec![],
        OsEntropy,
        0,
    )
    .err()
    .expect("refused");
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    assert!(e.to_string().contains("TUN's MTU (2017)"), "{e}");
    // The most a 2 KB slot holds is taken.
    s.tun_mtu = 2016;
    assert!(Dataplane::new(&key, s, FakeTun::default(), &lo, vec![], OsEntropy, 0).is_ok());
}

/// The loop's numbers for the TUN's MTU, and the inner sizes of paths: the floor's 1280
/// before a path is in use, then what the path manager confirmed by probes (§8): the
/// size climbs the ladder to the peer's 1472.
#[test]
fn inner_sizes_follow_the_path() {
    assert_eq!(inner::inner_max(1472), 1440);
    let mut w = world(1472);
    assert_eq!(w.a.inner_max(&w.b_id), Some(1280), "no path in use yet");
    assert_eq!(w.a.inner_max(&[0; 16]), None);
    w.establish();
    // Traffic, so the sizes are probed upward (a size a second, §8).
    for _ in 0..40 {
        small_packets_both_ways_quiet(&mut w);
        w.run(5, 100);
    }
    assert_eq!(
        w.a.inner_max(&w.b_id),
        Some(1440),
        "{:?}",
        w.a.paths_of(&w.b_id, w.now)
    );
}

/// A few small packets each way, not checked: traffic for the path manager.
fn small_packets_both_ways_quiet(w: &mut World<FakeTun>) {
    for a_to_b in [true, false] {
        let f = Flow::new(false, false, a_to_b);
        let from = if a_to_b { &mut w.a } else { &mut w.b };
        from.tun_mut().input.push_back(f.read(1, 0, 0, &[9; 64]));
    }
    w.run(2, 1);
    w.a.tun_mut().take();
    w.b.tun_mut().take();
}

/// §3: no IP packet goes on a direct path before a token round trip validates it. A's
/// packets for B wait (held) while the handshake and the first probes run; none is
/// sealed until A's path to B is Validated, then every one arrives.
#[test]
fn no_ip_packet_on_a_direct_path_before_its_validation() {
    let mut w = world(1472);
    let f = Flow::new(false, false, true);
    for i in 0..8u16 {
        w.a.tun_mut()
            .input
            .push_back(f.read(i, 0, 0, &[i as u8; 64]));
    }
    let until = w.now + 30_000;
    let mut sealed_before = 0;
    while !w.a.path_ready(&w.b_id, w.now) {
        assert!(w.now < until, "no validated path: {:?}", w.a.path_stats());
        sealed_before = sealed_before.max(w.a.stats().sealed);
        assert_eq!(
            w.a.stats().sealed,
            0,
            "an IP packet was sealed before the path was validated"
        );
        w.run(1, 1);
    }
    assert_eq!(sealed_before, 0);
    let s = w.a.stats();
    assert_eq!(s.held, 8, "{s:?}");
    assert!(
        s.held_for_path > 0,
        "some waited for the path itself: {s:?}"
    );
    let (pc, ps) = w.a.path_stats();
    assert!(
        ps.probes_sent > 0 && pc.response_accepted > 0,
        "{pc:?} {ps:?}"
    );
    // The path manager's own check refused every send before then.
    assert!(pc.send_refused > 0, "{pc:?}");
    let until = w.now + 5_000;
    while w.b.tun_mut().written.is_empty() {
        assert!(w.now < until, "the held packets never arrived");
        w.run(1, 1);
    }
    w.run(5, 1);
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 8);
    for (i, g) in got.iter().enumerate() {
        assert_eq!(payload(g).1, &[i as u8; 64][..]);
    }
    // And the path data went on is Validated, to B's address through the forwarder.
    let v = w.a.current_path(&w.b_id, w.now).expect("a path in use");
    assert_eq!(v.state, State::Validated);
    let k5net_path::Via::Direct { remote, .. } = v.via else {
        panic!("{v:?}")
    };
    assert_eq!(
        w.a.real_addr(k5net_daemon::paths::socket_of(remote)),
        w.proxy.addr()
    );
}

/// Sends `n` numbered small packets from A to B and from B to A, one pass each, the
/// clock moving `ms` a pass, and returns how many arrived each way.
fn trickle(w: &mut World<FakeTun>, n: u16, ms: u64, base: u16) -> (usize, usize) {
    let (mut ab, mut ba) = (0, 0);
    for i in 0..n {
        for a_to_b in [true, false] {
            let f = Flow::new(false, false, a_to_b);
            let from = if a_to_b { &mut w.a } else { &mut w.b };
            from.tun_mut()
                .input
                .push_back(f.read(base.wrapping_add(i), 0, 0, &[7; 80]));
        }
        w.run(1, ms);
        ab += w.b.tun_mut().take().len();
        ba += w.a.tun_mut().take().len();
    }
    (ab, ba)
}

/// §4, §5: the path in use stops answering (its forwarder is cut): it goes Suspect, its
/// packets are duplicated on the next Validated path (a second forwarder, a second path),
/// then it goes back to Probing and data moves to the other path; traffic continues and
/// no handshake runs. When the cut path answers again it is Validated again.
#[test]
fn a_path_that_stops_answering_fails_over_and_recovers() {
    let mut w = World::with_paths(
        FakeTun::default(),
        FakeTun::default(),
        1472,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
        2,
    );
    w.establish();
    // Both paths Validated: traffic runs for a while, so the second one is too.
    let (ab, ba) = trickle(&mut w, 30, 100, 0);
    assert!(ab >= 29 && ba >= 29, "{ab} {ba}");
    let views = w.a.paths_of(&w.b_id, w.now);
    let direct: Vec<_> = views
        .iter()
        .filter(|v| matches!(v.via, k5net_path::Via::Direct { .. }))
        .collect();
    assert_eq!(direct.len(), 2, "{views:?}");
    assert!(
        direct.iter().all(|v| v.state == State::Validated),
        "{views:?}"
    );
    let used = w.a.current_path(&w.b_id, w.now).unwrap();
    let k5net_path::Via::Direct { remote, .. } = used.via else {
        panic!()
    };
    let used_real = w.a.real_addr(k5net_daemon::paths::socket_of(remote));
    let first = used_real == w.proxy.addr();
    let session = w.a.endpoint().session(&w.b_id, Slot::Current);
    // Cut the path in use.
    if first {
        w.proxy.cut = true;
    } else {
        w.proxy2.as_mut().unwrap().cut = true;
    }
    let dup0 = w.a.stats().duplicated;
    let mut saw_suspect = false;
    let mut moved_at = None;
    let mut arrived = 0;
    for step in 0..60 {
        let (ab, _) = trickle(&mut w, 1, 100, 1000 + step);
        arrived += ab;
        if let Some(v) =
            w.a.paths_of(&w.b_id, w.now)
                .iter()
                .find(|v| v.id == used.id)
        {
            saw_suspect |= v.state == State::Suspect;
        }
        if moved_at.is_none()
            && w.a
                .current_path(&w.b_id, w.now)
                .is_some_and(|v| v.id != used.id)
        {
            moved_at = Some(step);
        }
    }
    let s = w.a.stats();
    println!(
        "failover: suspect seen {saw_suspect}, moved after {moved_at:?} steps of 100 ms, duplicated {}, {arrived} of 60 arrived; {:?}",
        s.duplicated - dup0,
        w.a.path_stats()
    );
    assert!(saw_suspect, "the cut path went Suspect");
    assert!(
        s.duplicated > dup0,
        "packets were duplicated on the next path"
    );
    let moved = moved_at.expect("data moved to the other path");
    assert!(moved <= 40, "moved after {moved} steps");
    // What went on the cut path before it was found Suspect is lost (PB1: at most `rto`
    // plus one probe interval, about 1 s, so about 10 packets here).
    assert!(arrived >= 45, "traffic continued: {arrived} of 60");
    assert_eq!(
        w.a.endpoint().session(&w.b_id, Slot::Current),
        session,
        "no handshake ran"
    );
    let v = w.a.paths_of(&w.b_id, w.now);
    assert!(
        v.iter()
            .any(|x| x.id == used.id && x.state == State::Probing),
        "the cut path is back on the probing schedule: {v:?}"
    );
    // It answers again: Validated again within the schedule's next gaps.
    w.proxy.cut = false;
    if let Some(p) = w.proxy2.as_mut() {
        p.cut = false;
    }
    let mut back = false;
    for step in 0..400 {
        trickle(&mut w, 1, 100, 3000 + step);
        if w.a
            .paths_of(&w.b_id, w.now)
            .iter()
            .any(|x| x.id == used.id && x.state == State::Validated)
        {
            back = true;
            break;
        }
    }
    assert!(
        back,
        "the path recovered: {:?}",
        w.a.paths_of(&w.b_id, w.now)
    );
}

/// §9: the socket's own address disappears and comes back (network-change events, as the
/// event socket reports them): its paths are erased, then made again in Probing and probed
/// at once, and data goes again once one is Validated.
#[test]
fn a_network_change_makes_the_path_manager_probe_again() {
    let mut w = world(1472);
    w.establish();
    let (ab, _) = trickle(&mut w, 5, 10, 0);
    assert_eq!(ab, 5);
    let ip = w.a.local_addrs()[0].ip();
    let mut gone = Changes::new();
    gone.push(Change::Address {
        index: 1,
        addr: ip,
        present: false,
    });
    let s0 = w.a.stats();
    w.a.network_changed(&gone, w.now);
    assert_eq!(w.a.stats().locals_changed, s0.locals_changed + 1);
    assert!(
        !w.a.path_ready(&w.b_id, w.now),
        "the paths from the address that went are gone"
    );
    let mut back = Changes::new();
    back.push(Change::Address {
        index: 1,
        addr: ip,
        present: true,
    });
    let probes0 = w.a.path_stats().1.probes_sent;
    w.a.network_changed(&back, w.now);
    assert_eq!(w.a.stats().locals_changed, s0.locals_changed + 2);
    let until = w.now + 5_000;
    while !w.a.path_ready(&w.b_id, w.now) {
        assert!(w.now < until, "not probed again: {:?}", w.a.path_stats());
        trickle(&mut w, 1, 10, 100);
    }
    assert!(w.a.path_stats().1.probes_sent > probes0, "probed again");
    let (ab, _) = trickle(&mut w, 5, 10, 200);
    assert!(
        ab >= 5,
        "data goes again (and what was held meanwhile): {ab}"
    );
    assert!(w.a.stats().net_changes >= s0.net_changes + 2);
}

/// RFC 6040 on the way in: an ECT(0) inner packet whose outer header arrives marked CE
/// is written to the TUN with CE (the IPv4 checksum still right); a Not-ECT one whose
/// outer is CE is dropped. And on the way out, the outer TOS carries the inner ECN field.
#[test]
fn ecn_ce_on_the_outer_marks_the_inner() {
    let mut w = world(1472);
    w.establish();
    w.proxy.capture = true;
    let f = Flow::new(false, false, true);
    for (id, ecn) in [(1u16, 2u8), (2, 0)] {
        let mut p = f.packet(id, 0, 0, &[3; 100], false);
        p[1] = ecn;
        fix(&mut p);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&p);
        w.a.tun_mut().input.push_back(r);
    }
    w.run(3, 1);
    let captured = std::mem::take(&mut w.proxy.kept);
    w.proxy.capture = false;
    assert!(captured.len() >= 2, "A's packets were kept");
    let from = w.proxy.addr();
    let ecn0 = w.b.ecn_counts();
    for c in &captured {
        w.b.receive_datagrams_tos(&[(&c[..], from, 0x03)], w.now);
    }
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 1, "the ECT(0) one only: {:?}", w.b.stats());
    assert_eq!(got[0][1] & 3, 3, "marked CE");
    assert!(sums_ok(&got[0]), "the IPv4 checksum follows the change");
    assert_eq!(payload(&got[0]).1, &[3; 100][..]);
    let s = w.b.stats();
    assert_eq!(s.ecn_dropped, 1, "Not-ECT inside, CE outside: dropped");
    let e = w.b.ecn_counts();
    assert_eq!(e.dropped(), ecn0.dropped() + 1);
}

/// a latency flow (EF) goes ahead of a bulk backlog read in the same batch,
/// and neither flow is reordered.
#[test]
fn a_latency_flow_goes_ahead_of_a_bulk_backlog() {
    let mut w = world(1472);
    w.establish();
    let bulk = Flow::new(false, false, true);
    let mut lat = Flow::new(false, false, true);
    lat.sport = 5004;
    // 60 bulk packets of 1000 bytes: what loopback's socket buffers hold at once (each
    // datagram costs its buffer about twice its size).
    for i in 0..60u16 {
        w.a.tun_mut()
            .input
            .push_back(bulk.read(i, 0, 0, &[(i % 251) as u8; 1000]));
    }
    for i in 0..5u16 {
        let mut p = lat.packet(500 + i, 0, 0, &[0xEE, i as u8, 0, 0], false);
        p[1] = 46 << 2;
        fix(&mut p);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&p);
        w.a.tun_mut().input.push_back(r);
    }
    let s0 = w.a.stats();
    w.run(3, 1);
    let s = w.a.stats();
    assert_eq!(s.latency - s0.latency, 5, "{s:?}");
    assert_eq!(s.bulk - s0.bulk, 60, "{s:?}");
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 65, "{:?} {:?}", w.a.stats(), w.b.stats());
    let is_lat = |g: &Vec<u8>| u16::from_be_bytes([g[20], g[21]]) == 5004;
    let first_bulk = got.iter().position(|g| !is_lat(g)).unwrap();
    let last_lat = got.iter().rposition(is_lat).unwrap();
    assert!(
        last_lat < first_bulk,
        "every latency packet before the bulk backlog: last latency at {last_lat}, first bulk at {first_bulk}"
    );
    // Neither flow reordered: IPv4 ids in order within each.
    let ids = |want: bool| -> Vec<u16> {
        got.iter()
            .filter(|g| is_lat(g) == want)
            .map(|g| u16::from_be_bytes([g[4], g[5]]))
            .collect()
    };
    assert_eq!(ids(true), (500..505).collect::<Vec<_>>());
    assert_eq!(ids(false), (0..60).collect::<Vec<_>>());
}

/// The TUN kept drained (`Settings::drain`): a bulk backlog and a latency flow behind it
/// arrive whole, the latency packets ahead of the backlog, neither flow reordered.
#[test]
fn drained_a_latency_flow_goes_ahead_of_a_bulk_backlog() {
    let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    settings.drain = true;
    let mut w = World::new(FakeTun::default(), FakeTun::default(), 1472, settings);
    w.establish();
    let bulk = Flow::new(false, false, true);
    let mut lat = Flow::new(false, false, true);
    lat.sport = 5004;
    for i in 0..60u16 {
        w.a.tun_mut()
            .input
            .push_back(bulk.read(i, 0, 0, &[(i % 251) as u8; 1000]));
    }
    for i in 0..5u16 {
        let mut p = lat.packet(500 + i, 0, 0, &[0xEE, i as u8, 0, 0], false);
        p[1] = 46 << 2;
        fix(&mut p);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&p);
        w.a.tun_mut().input.push_back(r);
    }
    w.run(3, 1);
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), 65, "{:?} {:?}", w.a.stats(), w.b.stats());
    let is_lat = |g: &Vec<u8>| u16::from_be_bytes([g[20], g[21]]) == 5004;
    let first_bulk = got.iter().position(|g| !is_lat(g)).unwrap();
    let last_lat = got.iter().rposition(is_lat).unwrap();
    assert!(
        last_lat < first_bulk,
        "latency {last_lat}, bulk {first_bulk}"
    );
    let ids = |want: bool| -> Vec<u16> {
        got.iter()
            .filter(|g| is_lat(g) == want)
            .map(|g| u16::from_be_bytes([g[4], g[5]]))
            .collect()
    };
    assert_eq!(ids(true), (500..505).collect::<Vec<_>>());
    assert_eq!(ids(false), (0..60).collect::<Vec<_>>());
}

/// The TUN kept drained, with far more waiting than the lane's slots: each read that
/// finds every slot taken drops bulk from the head (counted), every other bulk packet is
/// sealed, what arrives of the bulk flow is in order, and the latency packets read last
/// all arrive.
#[test]
fn drained_a_backlog_beyond_the_slots_is_dropped_from_the_head() {
    let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    settings.drain = true;
    settings.tx_slots = 64;
    let mut w = World::new(FakeTun::default(), FakeTun::default(), 1472, settings);
    w.establish();
    let bulk = Flow::new(false, false, true);
    let mut lat = Flow::new(false, false, true);
    lat.sport = 5004;
    let n = 400u16;
    for i in 0..n {
        w.a.tun_mut()
            .input
            .push_back(bulk.read(i, 0, 0, &[(i % 251) as u8; 1000]));
    }
    for i in 0..3u16 {
        let mut p = lat.packet(900 + i, 0, 0, &[0xEE, i as u8, 0, 0], false);
        p[1] = 46 << 2;
        fix(&mut p);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&p);
        w.a.tun_mut().input.push_back(r);
    }
    let s0 = w.a.stats();
    // One pass at a time, the far side taking what came after each.
    let mut got = Vec::new();
    for _ in 0..40 {
        w.step();
        got.extend(w.b.tun_mut().take());
    }
    w.run(2, 1);
    got.extend(w.b.tun_mut().take());
    let s = w.a.stats();
    let dropped = s.traffic_dropped - s0.traffic_dropped;
    let is_lat = |g: &Vec<u8>| u16::from_be_bytes([g[20], g[21]]) == 5004;
    let bulk_ids: Vec<u16> = got
        .iter()
        .filter(|g| !is_lat(g))
        .map(|g| u16::from_be_bytes([g[4], g[5]]))
        .collect();
    let lat_ids: Vec<u16> = got
        .iter()
        .filter(|g| is_lat(g))
        .map(|g| u16::from_be_bytes([g[4], g[5]]))
        .collect();
    assert_eq!(lat_ids, [900, 901, 902], "every latency packet, in order");
    assert!(dropped > 0, "bulk dropped from the head: {s:?}");
    let sealed = s.sealed - s0.sealed;
    assert_eq!(
        sealed - 3 + dropped,
        u64::from(n),
        "each bulk packet sealed or dropped from the head, none lost in the loop: {s:?}"
    );
    // Loopback's socket buffers may lose some of what was sealed on its way; never more
    // than was sealed, and never out of order.
    assert!(bulk_ids.len() as u64 <= sealed - 3 && !bulk_ids.is_empty());
    assert!(
        bulk_ids.windows(2).all(|p| p[0] < p[1]),
        "the bulk flow in order, with gaps: {bulk_ids:?}"
    );
}

/// RFC 6040 on the way out, through the real sockets: the outer TOS is the inner
/// packet's ECN field, read before the packet is sealed. (First light v2 read it from
/// the slot after sealing, so about one packet in eleven went out with the ECN bits of
/// its ciphertext; a Not-ECT packet whose ciphertext gave CE was then dropped by the far
/// side, which collapsed TCP to 0.02 Gb/s.) Several hundred packets of each kind, with
/// payloads that differ, so that a ciphertext byte would show.
#[test]
fn the_outer_ecn_field_is_the_inner_one_for_every_packet() {
    // Straight between the loops' sockets: a forwarder would send everything with TOS 0.
    let mut w = World::direct(
        FakeTun::default(),
        FakeTun::default(),
        1472,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    let e0 = w.b.ecn_counts();
    let d0 = w.b.stats().ecn_dropped;
    let f = Flow::new(false, false, true);
    let mut sent = 0;
    for round in 0..16u16 {
        for k in 0..50u16 {
            let id = round * 50 + k;
            // 400 bytes: bulk (a flow of small packets would be latency-class, and capped).
            let mut p = f.packet(id, 0, 0, &[(id % 251) as u8; 400], false);
            // Even ids Not-ECT, odd ids ECT(0).
            p[1] = if id % 2 == 0 { 0 } else { 2 };
            fix(&mut p);
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&p);
            w.a.tun_mut().input.push_back(r);
            sent += 1;
        }
        w.run(2, 1);
    }
    let got = w.b.tun_mut().take();
    assert_eq!(got.len(), sent, "{:?} {:?}", w.a.stats(), w.b.stats());
    let e = w.b.ecn_counts();
    let cell = |i: usize, o: usize| e.cells[i][o] - e0.cells[i][o];
    assert_eq!(
        w.b.stats().ecn_dropped - d0,
        0,
        "nothing dropped by RFC 6040"
    );
    assert_eq!(
        cell(0, 0),
        (sent / 2) as u64,
        "Not-ECT inside, Not-ECT outside"
    );
    assert_eq!(
        cell(2, 2),
        (sent / 2) as u64,
        "ECT(0) inside, ECT(0) outside"
    );
    for (i, o) in [(0, 1), (0, 2), (0, 3), (2, 0), (2, 1), (2, 3)] {
        assert_eq!(cell(i, o), 0, "inner {i} with outer {o}: {e:?}");
    }
    for g in &got {
        let id = u16::from_be_bytes([g[4], g[5]]);
        assert_eq!(g[1] & 3, if id % 2 == 0 { 0 } else { 2 }, "id {id}");
    }
}

/// First light v2, part 3: new loops over a link of MTU 1300 from the start (a forwarder
/// that drops every datagram over 1272 bytes, as a router does with "don't fragment"
/// set). The handshake goes as fragments once a cookie request is answered and the whole
/// INIT is not (K5P §9.1), the direct path is validated by small probes, 1232 is
/// confirmed and 1408 is not, and `small_path` is set (paths §8).
#[test]
fn a_link_of_1300_from_the_start_comes_up_at_1232() {
    let mut w = world(1472);
    w.proxy.max_len = 1272;
    w.a.connect(&w.b_id, w.now).unwrap();
    let until = w.now + 30_000;
    while !(w.normal() && w.paths_ready()) {
        assert!(
            w.now < until,
            "no normal session and validated paths after 30 s over a 1300 link: dropped {} \
             A {:?} {:?} {:?} B {:?} {:?} {:?}",
            w.proxy.too_long,
            w.a.stats(),
            w.a.path_stats(),
            w.a.paths_of(&w.b_id, w.now),
            w.b.stats(),
            w.b.path_stats(),
            w.b.paths_of(&w.a_id, w.now),
        );
        w.run(1, 1);
    }
    println!(
        "over a 1300 link: a normal session and validated paths after {} ms; dropped {}; \
         A {:?} {:?}",
        w.now,
        w.proxy.too_long,
        w.a.stats(),
        w.a.path_stats()
    );
    // Traffic, so that the path manager probes upward; 1408 is never confirmed.
    let f = Flow::new(false, false, true);
    for i in 0..400u16 {
        w.a.tun_mut().input.push_back(f.read(i, 0, 0, &[1; 64]));
        w.run(1, 25);
    }
    let cur = w.a.current_path(&w.b_id, w.now).expect("a path in use");
    assert_eq!(cur.size, 1232, "{cur:?}");
    assert_eq!(w.a.small_path(&w.b_id), Some(true));
    assert!(
        w.proxy.too_long > 0,
        "the forwarder dropped the larger datagrams"
    );
}

/// One read from the TUN that fills more slots than the senders' bulk queue is set to
/// hold is sent whole: the loop sizes a peer's bulk queue to its batch. (Before, the
/// rest of every full read was dropped before anything went: half of each read of 512 in
/// the benchmark harness, with the default queue of 256.) Here a queue of 16 and a batch
/// of 48, so that the forwarder's socket holds what one pass sends.
#[test]
fn a_read_larger_than_the_bulk_queue_setting_is_sent_whole() {
    let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    settings.tx_slots = 48;
    settings.traffic.bulk_cap = 16;
    let mut w = World::new(FakeTun::default(), FakeTun::default(), 1472, settings);
    w.establish();
    let f = Flow::new(false, false, true);
    let d0 = w.a.stats().traffic_dropped;
    let n = 48u16;
    for i in 0..n {
        w.a.tun_mut()
            .input
            .push_back(f.read(i, 0, 0, &[(i % 251) as u8; 1000]));
    }
    w.run(4, 1);
    let s = w.a.stats();
    assert_eq!(s.traffic_dropped - d0, 0, "{s:?}");
    let got = w.b.tun_mut().take();
    assert_eq!(
        got.len(),
        usize::from(n),
        "{:?} {:?}",
        w.a.stats(),
        w.b.stats()
    );
    let ids: Vec<u16> = got
        .iter()
        .map(|g| u16::from_be_bytes([g[4], g[5]]))
        .collect();
    assert_eq!(ids, (0..n).collect::<Vec<_>>(), "in order");
}

/// Paths d8: probes, K5P's handshake messages and control frames never wait on the pacer.
/// A's data to B loses one packet in four, so A's pacer switches on (loss above
/// 0.5 % for a full second) and holds A's bulk backlog; over the next 6 seconds, with the
/// backlog never empty, A's probes (its path's measurement, §6) and control frames (its
/// reports on B's trickle back, §7.3) still go, one datagram each outside the batch, and
/// a new handshake's INIT leaves in the very pass it is made.
#[test]
fn probes_handshakes_and_control_frames_never_wait_on_the_pacer() {
    let mut w = world(1472);
    // Pacing on the evidence (the default, set here all the same): the evidence is the
    // lane records, by counter (paths draft 10), so this also shows they reach the pacer.
    w.a.set_pacer(k5net_traffic::PacerConfig::ON);
    w.establish();
    w.proxy.drop_data_every = 4;
    let bulk = Flow::new(false, false, true);
    let back = Flow::new(false, false, false);
    let mut id = 0u16;
    let mut feed = |w: &mut World<FakeTun>, n: usize| {
        for _ in 0..n {
            w.a.tun_mut()
                .input
                .push_back(bulk.read(id, 0, 0, &[(id % 251) as u8; 1000]));
            id = id.wrapping_add(1);
        }
        w.b.tun_mut()
            .input
            .push_back(back.read(id, 0, 0, &[1; 400]));
    };
    // Until the pacer is on (at most 10 s): 4 packets every 10 ms.
    let until = w.now + 10_000;
    while !w.a.traffic(&w.b_id).unwrap().pacer().is_on() {
        assert!(
            w.now < until,
            "the pacer never switched on: {:?}",
            w.a.traffic(&w.b_id).unwrap().pacer().stats()
        );
        feed(&mut w, 4);
        w.run(1, 10);
        w.b.tun_mut().take();
        w.a.tun_mut().take();
    }
    let rate = w.a.traffic(&w.b_id).unwrap().pacer().rate();
    // Now far more than the pacer lets through, so its queue never empties.
    let (s0, u0, p0) = (w.a.stats(), w.a.udp_stats().0.unwrap(), w.a.path_stats().1);
    for step in 0..600 {
        feed(&mut w, 20);
        w.run(1, 10);
        w.b.tun_mut().take();
        w.a.tun_mut().take();
        let (_, queued) = w.a.traffic(&w.b_id).unwrap().queued();
        assert!(
            queued > 0,
            "step {step}: the backlog emptied, rate {rate:?}"
        );
        assert!(w.a.traffic(&w.b_id).unwrap().pacer().is_on(), "step {step}");
    }
    let (s1, u1, p1) = (w.a.stats(), w.a.udp_stats().0.unwrap(), w.a.path_stats().1);
    let probes = p1.probes_sent - p0.probes_sent;
    let one_offs = u1.single_sends - u0.single_sends;
    let dup = s1.duplicated - s0.duplicated;
    println!(
        "pacing at {rate:?} B/s: {probes} probes and {one_offs} single datagrams in 6 s, \
         {dup} duplicates, paced trains {}",
        s1.paced - s0.paced
    );
    assert!(s1.paced > s0.paced, "the pacer cut trains short");
    assert!(probes >= 1, "a probe went while the pacer held the backlog");
    // Reports twice a second, less the probes and any duplicates: control frames.
    assert!(
        one_offs >= probes + dup + 6,
        "control frames went while the pacer held the backlog: {one_offs} single datagrams, \
         {probes} probes"
    );
    // A handshake: its INIT goes in the pass that makes it, the backlog still waiting.
    let from_a = w.proxy.from_a;
    let u2 = w.a.udp_stats().0.unwrap();
    w.a.connect(&w.b_id, w.now).unwrap();
    let u3 = w.a.udp_stats().0.unwrap();
    assert!(
        u3.single_sends > u2.single_sends,
        "the INIT was sent at once: {u2:?} {u3:?}"
    );
    assert!(
        w.a.traffic(&w.b_id).unwrap().queued().1 > 0,
        "bulk still waits"
    );
    // On macOS loopback hands a datagram over a moment later (`World::catch_up`): pump
    // until it is there, for at most a second of the wall clock, without a pass of
    // either loop.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while w.proxy.from_a == from_a && std::time::Instant::now() < deadline {
        w.pass_only();
        std::thread::sleep(std::time::Duration::from_micros(100));
    }
    assert!(w.proxy.from_a > from_a, "and reached the forwarder");
}

/// Lane records end to end (`spec/k5p-paths-v1.md` §7.3, draft 10): with traffic both
/// ways on a clean path, each machine puts lane records in its reports, and the other
/// takes them against what it put on the wire, probes, control frames and IP packets
/// alike: intervals with no loss, none ignored, and the pacer (on by default) never sees
/// a lossy one.
#[test]
fn lane_records_flow_and_show_no_loss_on_a_clean_path() {
    let mut w = world(1472);
    w.establish();
    let bulk = Flow::new(false, false, true);
    let back = Flow::new(false, false, false);
    let (a0, b0) = (w.a.stats(), w.b.stats());
    let mut id = 0u16;
    for _ in 0..400 {
        for _ in 0..10 {
            w.a.tun_mut()
                .input
                .push_back(bulk.read(id, 0, 0, &[(id % 251) as u8; 1000]));
            id = id.wrapping_add(1);
        }
        w.b.tun_mut()
            .input
            .push_back(back.read(id, 0, 0, &[1; 400]));
        w.run(1, 10);
        w.a.tun_mut().take();
        w.b.tun_mut().take();
    }
    let (a1, b1) = (w.a.stats(), w.b.stats());
    let d = |x: u64, y: u64| y - x;
    for (who, s0, s1) in [("a", a0, a1), ("b", b0, b1)] {
        println!(
            "{who}: lane records sent {}, taken {}, intervals {} ({} of no loss), ignored: \
             stale {}, ahead {}, more {}",
            d(s0.lane_records_sent, s1.lane_records_sent),
            d(s0.lane_records_taken, s1.lane_records_taken),
            d(s0.lane_intervals, s1.lane_intervals),
            d(s0.lane_intervals_no_loss, s1.lane_intervals_no_loss),
            d(s0.lane_records_stale, s1.lane_records_stale),
            d(s0.lane_records_ahead, s1.lane_records_ahead),
            d(s0.lane_records_more, s1.lane_records_more),
        );
        assert!(
            d(s0.lane_records_sent, s1.lane_records_sent) >= 4,
            "{who} sent records"
        );
        assert!(
            d(s0.lane_intervals, s1.lane_intervals) >= 4,
            "{who} took intervals"
        );
        assert_eq!(
            (
                d(s0.lane_records_stale, s1.lane_records_stale),
                d(s0.lane_records_ahead, s1.lane_records_ahead),
                d(s0.lane_records_more, s1.lane_records_more)
            ),
            (0, 0, 0),
            "{who}: no record ignored"
        );
    }
    let p = w.a.traffic(&w.b_id).unwrap().pacer();
    println!(
        "a's pacer: {:?}, last loss {:?}",
        p.stats(),
        p.last_loss_ppm()
    );
    assert!(p.config().enabled, "pacing is on by default");
    assert!(p.stats().reports >= 4);
    assert_eq!((p.stats().lossy, p.stats().turned_on), (0, 0));
    assert_eq!(p.last_loss_ppm(), Some(0));
}

/// Both machines start a handshake at the same moment (first light's nodes each connect
/// when their loop starts): simultaneous initiation (K5P §4.10) must still end in a normal
/// session and validated paths both ways.
#[test]
fn both_machines_starting_at_once_come_up() {
    let mut w = world(1472);
    w.a.connect(&w.b_id, w.now).unwrap();
    w.b.connect(&w.a_id, w.now).unwrap();
    let until = w.now + 30_000;
    while !(w.normal() && w.paths_ready()) {
        assert!(
            w.now < until,
            "no normal session and validated paths after 30 s with both starting: \
             A {:?} {:?} {:?} B {:?} {:?} {:?}",
            w.a.stats(),
            w.a.path_stats(),
            w.a.paths_of(&w.b_id, w.now),
            w.b.stats(),
            w.b.path_stats(),
            w.b.paths_of(&w.a_id, w.now),
        );
        w.run(1, 1);
    }
    println!("both starting: up after {} ms", w.now);
}

/// A local address carries its interface's prefix length to the path manager
/// (loopback's 127.0.0.1 is a /8: 96 + 8 in the 16-byte form), not a host prefix.
#[test]
fn local_addresses_carry_their_prefix_lengths() {
    let key = NodeKey::generate().unwrap();
    let lo = ["127.0.0.1:0".parse().unwrap()];
    let dp = Dataplane::new(
        &key,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &lo,
        vec![],
        OsEntropy,
        0,
    )
    .unwrap();
    let locals = dp.path_manager().locals().to_vec();
    assert_eq!(locals.len(), 1, "{locals:?}");
    assert_eq!(locals[0].prefix, 96 + 8, "{locals:?}");
}

/// Handle contract 1 (`k5p::handle`): while the lanes seal and open through their own
/// handles, the endpoint's timer call runs at least every `TICK_MS` (100 ms), so the
/// timers of K5P §5 see what the handles did; and the loop's deadline says so, so a loop
/// that waits wakes for it. With no traffic through a handle, it runs only at its own
/// deadlines.
#[test]
fn the_endpoint_ticks_every_100_ms_while_handles_carry_traffic() {
    let mut w = world(1472);
    w.establish();
    let (fa, fb) = (
        Flow::new(false, false, true),
        Flow::new(false, false, false),
    );
    let send = |w: &mut World<FakeTun>, i: u16| {
        w.a.tun_mut().input.push_back(fa.read(i, 0, 0, &[1; 200]));
        w.b.tun_mut().input.push_back(fb.read(i, 0, 0, &[2; 200]));
    };
    // Warm up: the lanes take their handles at the first packets.
    for i in 0..5 {
        send(&mut w, i);
        w.run(1, 10);
    }
    let (sa, sb) = (w.a.stats(), w.b.stats());
    // Three seconds of the clock, 10 ms a pass, a packet each way at every pass; the
    // instant of each tick is when the tick counter moves.
    let mut last = [(sa.ticks, w.now), (sb.ticks, w.now)];
    let mut gaps = [0u64; 2];
    let start = w.now;
    for i in 0..300u16 {
        send(&mut w, 100 + i);
        w.run(1, 10);
        for (side, t) in [w.a.stats().ticks, w.b.stats().ticks]
            .into_iter()
            .enumerate()
        {
            if t != last[side].0 {
                gaps[side] = gaps[side].max(w.now - last[side].1);
                last[side] = (t, w.now);
            }
        }
    }
    let (ea, eb) = (w.a.stats(), w.b.stats());
    let span = w.now - start;
    println!(
        "ticks in {span} ms: a {} b {}; longest gap a {} ms, b {} ms; through handles: a \
         sealed {} opened {}, b sealed {} opened {}",
        ea.ticks - sa.ticks,
        eb.ticks - sb.ticks,
        gaps[0],
        gaps[1],
        ea.handle_sealed - sa.handle_sealed,
        ea.handle_opened - sa.handle_opened,
        eb.handle_sealed - sb.handle_sealed,
        eb.handle_opened - sb.handle_opened,
    );
    for (name, s0, s1) in [("a", sa, ea), ("b", sb, eb)] {
        assert_eq!(
            s1.handle_sealed - s0.handle_sealed,
            300,
            "{name}: every packet sealed through the lane's handle"
        );
        assert_eq!(
            s1.handle_opened - s0.handle_opened,
            300,
            "{name}: every packet opened through the lane's handle"
        );
        assert_eq!(s1.sealed - s0.sealed, 300);
        assert!(
            s1.ticks - s0.ticks >= span / TICK_MS - 1,
            "{name}: a tick at least every {TICK_MS} ms: {} in {span} ms",
            s1.ticks - s0.ticks
        );
    }
    assert!(
        gaps[0] <= TICK_MS && gaps[1] <= TICK_MS,
        "never more than {TICK_MS} ms between ticks: {gaps:?}"
    );
    // The deadline: right after a packet through a handle, at most TICK_MS away.
    send(&mut w, 1000);
    w.run(1, 1);
    let now = w.now;
    assert!(
        w.a.next_deadline(now).is_some_and(|d| d <= now + TICK_MS),
        "the loop wakes for the next tick: {:?} at {now}",
        w.a.next_deadline(now)
    );
    // Quiet: three seconds with nothing sent. One more tick for what the handles did,
    // then only the endpoint's own deadlines.
    let q0 = w.a.stats().ticks;
    w.run(300, 10);
    let quiet = w.a.stats().ticks - q0;
    assert!(
        quiet < 10,
        "with no traffic through a handle, no tick every {TICK_MS} ms: {quiet} in 3 s"
    );
}

/// Rehandshakes leave no ledger or mark clock of an erased session behind: each is
/// forgotten when its session's keys are erased. (The soak test found them kept for 200
/// s after their session, over 1,400 at once in a storm of short sessions.)
#[test]
fn an_erased_session_leaves_no_ledger_behind() {
    let mut w = world(1472);
    w.establish();
    let mut handshakes = 0;
    for round in 0..8u16 {
        w.a.connect(&w.b_id, w.now).unwrap();
        // 15 s of traffic both ways: the new session carries it, and the previous one,
        // quiet for 10 s, is erased.
        let (ab, ba) = trickle(&mut w, 150, 100, round * 150);
        assert!(ab > 100 && ba > 100, "round {round}: {ab} and {ba} across");
        handshakes = w.a.stats().established;
    }
    assert!(
        handshakes >= 8,
        "a session a round: {handshakes} established"
    );
    for (side, l) in [("A", &w.a), ("B", &w.b)] {
        let t = l.table_sizes();
        assert!(
            t.ledgers <= 2 && t.clocks <= 2,
            "{side}: {} ledgers and {} mark clocks after {handshakes} sessions: those of \
             the erased sessions were kept",
            t.ledgers,
            t.clocks
        );
    }
}

/// A flow that keeps sending through a cut longer than `REJECT_AFTER`: its session ends
/// and its packets are held, each behind the earlier ones of its lane. When the path
/// comes back, a packet that can't go still asks K5P for a handshake (K5P's own retries
/// stop with the session), so the flow is delivered again within K5P's back-off. (Job
/// 20's first held-behind rule asked only with the first held packet: while the flow kept
/// its lane's hold from emptying nothing asked again, and the 2-hour soak saw pairs
/// silent both ways for up to 219 s.)
#[test]
fn a_flow_held_after_its_session_ended_starts_the_next_handshake() {
    use k5p::session::REJECT_AFTER_MS;
    let mut w = world(1472);
    w.establish();
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    let send = |w: &mut World<FakeTun>, id: &mut u16| {
        w.a.tun_mut()
            .input
            .push_back(f.read(*id, 0, 0, &[*id as u8; 64]));
        *id = id.wrapping_add(1);
        w.run(10, 10);
        w.b.tun_mut().take().len()
    };
    let mut got = 0;
    for _ in 0..10 {
        got += send(&mut w, &mut id);
    }
    assert!(got > 0, "the flow is delivered before the cut");
    w.proxy.cut = true;
    let until = w.now + REJECT_AFTER_MS + 5_000;
    while w.now < until {
        assert_eq!(send(&mut w, &mut id), 0, "nothing crosses the cut");
    }
    assert!(
        w.a.endpoint().session(&w.b_id, Slot::Current).is_none(),
        "the session is gone"
    );
    assert!(
        w.a.stats().held_behind > 0,
        "packets waited behind held ones"
    );
    w.proxy.cut = false;
    let back = w.now;
    let mut after = 0;
    while after == 0 {
        assert!(
            w.now < back + 75_000,
            "nothing delivered 75 s after the path came back: A {:?} {:?}",
            w.a.stats(),
            w.a.endpoint().session(&w.b_id, Slot::Current)
        );
        after += send(&mut w, &mut id);
    }
    println!(
        "delivered again {} ms after the path came back",
        w.now - back
    );
}

/// Event B of the 2-hour soak (seed 1002), its loop half: on a path marked small (the
/// handshake goes as fragments, and with no cookie held the initiator sends a cookie
/// request and nothing else, K5P §9.1), a cut longer than `REJECT_AFTER` erases both
/// machines' sessions. When the path comes back, A's cookie requests reach B, which has
/// no session with A: B's endpoint answers each with a COOKIE-REPLY, and the loop puts it
/// on the wire (counted by type where the endpoint makes it, and seen by the forwarder),
/// so the handshake goes on and A's flow is delivered again.
#[test]
fn a_cookie_request_with_no_session_gets_a_cookie_reply_on_the_wire_on_a_small_path() {
    use k5p::session::REJECT_AFTER_MS;
    // A path of 1232: below a whole INIT (1408), so marked small from the start.
    let mut w = world(1232);
    w.establish();
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    let send = |w: &mut World<FakeTun>, id: &mut u16| {
        w.a.tun_mut()
            .input
            .push_back(f.read(*id, 0, 0, &[*id as u8; 64]));
        *id = id.wrapping_add(1);
        w.run(10, 10);
        w.b.tun_mut().take().len()
    };
    assert!((0..10).map(|_| send(&mut w, &mut id)).sum::<usize>() > 0);
    w.proxy.cut = true;
    let until = w.now + REJECT_AFTER_MS + 20_000;
    while w.now < until {
        assert_eq!(send(&mut w, &mut id), 0, "nothing crosses the cut");
    }
    for (side, l, peer) in [("A", &w.a, &w.b_id), ("B", &w.b, &w.a_id)] {
        for slot in [Slot::Current, Slot::Previous] {
            assert!(
                l.endpoint().session(peer, slot).is_none(),
                "{side} still has a session in {slot:?} after the cut"
            );
        }
    }
    let (creq0, creply0) = (w.proxy.types_from_a[7], w.proxy.types_from_b[3]);
    let made0 = w.b.stats().out_cookie_reply;
    w.proxy.cut = false;
    let back = w.now;
    // A's next cookie request, then B's reply on the wire.
    while w.proxy.types_from_a[7] == creq0 {
        assert!(
            w.now < back + 20_000,
            "A sent no cookie request in 20 s: A {:?}",
            w.a.stats()
        );
        send(&mut w, &mut id);
    }
    let asked = w.now;
    while w.proxy.types_from_b[3] == creply0 {
        assert!(
            w.now < asked + 2_000,
            "B put no cookie reply on the wire within 2 s of A's cookie request: B made {} \
             (before {made0}), sent {:?}, endpoint {:?}",
            w.b.stats().out_cookie_reply,
            w.b.stats(),
            w.b.observer().endpoint_counters()
        );
        send(&mut w, &mut id);
    }
    assert!(
        w.b.stats().out_cookie_reply > made0,
        "B's endpoint made the cookie reply the wire carried"
    );
    let mut after = 0;
    while after == 0 {
        assert!(
            w.now < back + 30_000,
            "nothing delivered 30 s after the path came back: A {:?}",
            w.a.stats()
        );
        after += send(&mut w, &mut id);
    }
    println!(
        "cookie request {} ms after the path came back, its reply at once; delivered again \
         {} ms after it came back",
        asked - back,
        w.now - back
    );
}

/// The loop's half of K5P draft 41's standing want: with no session and the peer's hold
/// full (a flow that keeps sending through a cut longer than `REJECT_AFTER`), the loop
/// gave the endpoint one want when the session was gone, and never calls `connect()`
/// again: the endpoint starts the next attempt itself when the back-off's wait ends (at
/// most 8 s with no session, plus a quarter), so the path coming back is used within
/// about one wait and one attempt.
#[test]
fn with_the_hold_full_and_no_session_an_attempt_starts_when_the_back_off_ends() {
    use k5net_daemon::dataplane::HOLD_PACKETS;
    use k5p::session::REJECT_AFTER_MS;
    let mut w = world(1472);
    w.establish();
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    // Four packets every 100 ms: 80 in the 2 s a held packet waits, so the hold (32)
    // stays full.
    let send = |w: &mut World<FakeTun>, id: &mut u16| {
        for _ in 0..4 {
            w.a.tun_mut()
                .input
                .push_back(f.read(*id, 0, 0, &[*id as u8; 64]));
            *id = id.wrapping_add(1);
        }
        w.run(10, 10);
        w.b.tun_mut().take().len()
    };
    assert!((0..10).map(|_| send(&mut w, &mut id)).sum::<usize>() > 0);
    assert_eq!(w.a.stats().wants_given, 0, "no want while a session exists");
    w.proxy.cut = true;
    let until = w.now + REJECT_AFTER_MS + 30_000;
    while w.now < until {
        assert_eq!(send(&mut w, &mut id), 0, "nothing crosses the cut");
    }
    assert!(w.a.endpoint().session(&w.b_id, Slot::Current).is_none());
    assert_eq!(
        w.a.table_sizes().held,
        HOLD_PACKETS,
        "the hold is full when the path comes back"
    );
    let given = w.a.stats().wants_given;
    assert_eq!(given, 1, "one want given for the whole cut");
    assert_eq!(w.a.endpoint().wants(&w.b_id), Some(true), "it stands");
    let inits = w.a.stats().out_init;
    w.proxy.cut = false;
    let back = w.now;
    while !w.normal() {
        assert!(
            w.now < back + 20_000,
            "no normal session 20 s after the path came back: A {:?}",
            w.a.stats()
        );
        send(&mut w, &mut id);
        assert_eq!(
            w.a.stats().wants_given,
            given,
            "the loop called connect() again"
        );
    }
    let up = w.now;
    assert!(
        w.a.stats().out_init > inits,
        "the endpoint started the attempt itself"
    );
    let mut after = 0;
    while after == 0 {
        assert!(
            w.now < back + 25_000,
            "nothing delivered 25 s after the path came back"
        );
        after += send(&mut w, &mut id);
    }
    assert_eq!(w.a.stats().wants_given, given);
    assert_eq!(
        w.a.endpoint().wants(&w.b_id),
        Some(false),
        "met by the session"
    );
    println!(
        "a normal session {} ms after the path came back, delivery {} ms after; INITs \
         during the cut and after: {}",
        up - back,
        w.now - back,
        w.a.stats().out_init - inits
    );
}

/// A standing want ends when the loop has had nothing for the peer for a minute
/// (`WANT_IDLE_MS`): the endpoint starts no more attempts for it.
#[test]
fn a_want_with_nothing_held_for_a_minute_is_withdrawn() {
    use k5net_daemon::dataplane::WANT_IDLE_MS;
    let mut w = world(1472);
    w.proxy.cut = true;
    // One packet with no session: held, and the endpoint is given a want.
    let f = Flow::new(false, false, true);
    w.a.tun_mut().input.push_back(f.read(1, 0, 0, &[1; 64]));
    w.run(1, 1);
    assert_eq!(w.a.stats().wants_given, 1);
    assert_eq!(w.a.endpoint().wants(&w.b_id), Some(true));
    let given_at = w.now;
    while w.now < given_at + WANT_IDLE_MS - 2_000 {
        w.run(100, 10);
        assert_eq!(
            w.a.endpoint().wants(&w.b_id),
            Some(true),
            "withdrawn early, at {}",
            w.now - given_at
        );
    }
    while w.a.endpoint().wants(&w.b_id) == Some(true) {
        assert!(
            w.now < given_at + WANT_IDLE_MS + 2_000,
            "not withdrawn a minute after the last held packet"
        );
        w.run(10, 10);
    }
    assert_eq!(w.a.stats().wants_withdrawn, 1);
    // A handshake under way goes on to its end (at most 5 s); then nothing starts.
    w.run(600, 10);
    let inits = w.a.stats().out_init;
    w.run(3_000, 10);
    assert_eq!(
        w.a.stats().out_init,
        inits,
        "an attempt started after the want was withdrawn"
    );
}

/// Runs the world 1 ms a pass until A has a normal session and both have a Validated
/// path, at most `secs`; at every pass, whether A or B held a restricted session with
/// the other. Returns (ms taken, a restricted session seen, A's sessions established).
fn until_normal_watching_restricted(w: &mut World<FakeTun>, secs: u64) -> (u64, bool, u64) {
    let t0 = w.now;
    let mut restricted = false;
    while !(w.normal() && w.paths_ready()) {
        assert!(
            w.now < t0 + secs * 1_000,
            "no normal session {secs} s after the restart: A {:?}",
            w.a.stats()
        );
        w.run(1, 1);
        for slot in Slot::RESTRICTED {
            restricted |= w.a.endpoint().session(&w.b_id, slot).is_some();
            restricted |= w.b.endpoint().session(&w.a_id, slot).is_some();
        }
        restricted |= matches!(
            w.a.endpoint().session(&w.b_id, Slot::Current),
            Some((_, k5p::session::Kind::Restricted))
        );
    }
    (w.now - t0, restricted, w.a.stats().established)
}

/// A machine restarted with the pair keys its key file kept. A's stored keys
/// are taken as the daemon takes them at each `KeysChanged` (`take_changed_keys`),
/// written to a key file and read back; A is made again from that file while B still
/// holds the old session. A's first handshake names the stored key: ONE normal
/// handshake, no restricted session at either end, and then K5P §8.4's refresh (a key
/// read from disk has no age) replaces the key, which changes the stored keys again.
/// The same restart from a key file WITHOUT the pair keys (a version 1 file, as before)
/// gets a restricted session first.
#[test]
fn a_restart_with_its_pair_keys_kept_is_one_normal_handshake() {
    use k5net_daemon::keyfile::{self, KeyFile};
    let mut w = world(1472);
    w.establish();
    let changed = w.a.take_changed_keys();
    let mine = changed
        .iter()
        .find(|(p, _)| *p == w.b_id)
        .expect("A's stored keys changed for B at the first exchange");
    assert!(mine.1.current.is_some(), "a current key to keep");
    assert!(w.a.take_changed_keys().is_empty(), "taken once");
    let stored_id = w.a.endpoint().pair_keys(&w.b_id).unwrap().current;
    // The daemon's key file, in a directory of its own.
    let dir = std::env::temp_dir().join(format!("k5net-restart-{}", hex(&w.a_id)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut kf = KeyFile::new(&dir, w.key_a.take().unwrap());
    for (peer, k) in changed {
        kf.set_pair(peer, k).unwrap();
    }
    let text = std::fs::read_to_string(keyfile::path(&dir)).unwrap();
    assert!(
        text.starts_with("k5net-key 3\n"),
        "{}",
        text.lines().next().unwrap()
    );
    assert_eq!(text.lines().filter(|l| l.starts_with("pair ")).count(), 1);
    let loaded = keyfile::load(&keyfile::path(&dir)).unwrap();

    // The restart, B still up with its old session.
    w.run(1_000, 1);
    w.restart_a(&loaded, FakeTun::default());
    w.a.connect(&w.b_id, w.now).unwrap();
    let (ms, restricted, established) = until_normal_watching_restricted(&mut w, 30);
    assert!(
        !restricted,
        "a restricted session after a restart with keys kept"
    );
    assert_eq!(established, 1, "one handshake: normal at once");
    // (Normal at once means B held the key A named: the stored one. Its refresh may
    // already have run by the time the paths are Validated.)
    // §8.4's restart trigger ("this process has restarted since the key was made") is
    // the refresher's: if A is the pair's refresher, the key read from disk is refreshed
    // on that session and the new keys are stored again; if B is, B's key was made by
    // its own running process, and nothing is owed.
    let refresher = w.a.endpoint().pair_keys(&w.b_id).unwrap().refresher;
    let t0 = w.now;
    if refresher {
        while w.a.endpoint().pair_keys(&w.b_id).unwrap().current == stored_id {
            assert!(
                w.now < t0 + 30_000,
                "the key read from disk was not refreshed"
            );
            w.run(10, 10);
        }
        let again = w.a.take_changed_keys();
        assert!(
            again
                .iter()
                .any(|(p, k)| *p == w.b_id && k.current.is_some()),
            "the refreshed key is to be stored"
        );
    }
    // Either way, 10 s more with no restricted session at either end.
    let t1 = w.now;
    while w.now < t1 + 10_000 {
        w.run(10, 10);
        for slot in Slot::RESTRICTED {
            assert!(w.a.endpoint().session(&w.b_id, slot).is_none());
            assert!(w.b.endpoint().session(&w.a_id, slot).is_none());
        }
    }
    println!(
        "keys kept: a normal session {ms} ms after the restart, {established} handshake, \
         no restricted session; A is the refresher: {refresher}{}",
        if refresher {
            format!(", the stored key refreshed {} ms after", t1 - t0)
        } else {
            String::new()
        }
    );

    // The same restart with no pair keys in the file: restricted first.
    let mut bare = keyfile::load(&keyfile::path(&dir)).unwrap();
    bare.pairs.clear();
    w.run(1_000, 1);
    w.restart_a(&bare, FakeTun::default());
    w.a.connect(&w.b_id, w.now).unwrap();
    let t0 = w.now;
    let first = loop {
        assert!(
            w.now < t0 + 30_000,
            "no session at all 30 s after a restart without keys"
        );
        w.run(1, 1);
        let restricted = Slot::RESTRICTED
            .iter()
            .any(|s| w.a.endpoint().session(&w.b_id, *s).is_some());
        if restricted {
            break "restricted";
        }
        if let Some((_, k)) = w.a.endpoint().session(&w.b_id, Slot::Current) {
            break if k == k5p::session::Kind::Normal {
                "normal"
            } else {
                "restricted"
            };
        }
    };
    assert_eq!(
        first, "restricted",
        "with no pair key kept, the first session is restricted"
    );
    println!(
        "keys not kept: a restricted session {} ms after the restart",
        w.now - t0
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Job 23's open question 5, the race on `Forget`: a lane takes B's changed pair keys
/// (`take_changed_keys`), the control plane forgets B (k5-p first, then the key file, as
/// `node::run` does), and only then does the lane write what it took. The key file
/// refuses the late write: B's lines stay out of the file on disk. Admitted again, B's
/// keys are written.
#[test]
fn a_lane_s_late_write_after_a_forget_is_refused() {
    use k5net_daemon::keyfile::{self, KeyFile};
    use k5net_daemon::node::run::Plane;
    let mut w = world(1472);
    w.establish();
    let dir = std::env::temp_dir().join(format!("k5net-forget-{}", hex(&w.a_id)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut kf = KeyFile::new(&dir, w.key_a.take().unwrap());
    // The lane takes B's change; another lane had written the same keys before.
    let taken = w.a.take_changed_keys();
    let (peer, keys) = taken
        .into_iter()
        .find(|(p, _)| *p == w.b_id)
        .expect("A's stored keys changed for B at the first exchange");
    assert!(keys.current.is_some());
    let again = keyfile::PairKeys {
        current: keys.current.clone(),
        previous: keys.previous.clone(),
    };
    assert!(kf.set_pair(peer, keys).unwrap());
    // The Forget: k5-p, then the key file.
    let b_id = w.b_id;
    w.a.observer().forget(&b_id, w.now);
    assert!(kf.forget(b_id).unwrap(), "B's lines removed at once");
    // The lane's write of what it took before the Forget.
    assert!(
        !kf.set_pair(peer, again).unwrap(),
        "the late write is refused"
    );
    let text = std::fs::read_to_string(keyfile::path(&dir)).unwrap();
    assert_eq!(
        text.lines().filter(|l| l.starts_with("pair ")).count(),
        0,
        "the Forget's removal stands on disk"
    );
    assert!(
        keyfile::load(&keyfile::path(&dir))
            .unwrap()
            .pair(&b_id)
            .is_none()
    );
    // Admitted again: B's keys are taken.
    kf.admit(&b_id);
    let fresh = keyfile::PairKeys {
        current: Some(k5p_crypto::Zeroizing::new([0x5a; 32])),
        previous: None,
    };
    assert!(kf.set_pair(b_id, fresh).unwrap());
    assert!(
        keyfile::load(&keyfile::path(&dir))
            .unwrap()
            .pair(&b_id)
            .is_some()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A `Forget` that comes while B's change waits to be taken leaves nothing of B to take:
/// its keys are gone from k5-p, and so is the change.
#[test]
fn a_forget_leaves_no_change_of_the_peer_to_take() {
    use k5net_daemon::node::run::Plane;
    let mut w = world(1472);
    w.establish();
    assert!(w.a.keys_changed_waiting(), "B's change waits to be taken");
    let b_id = w.b_id;
    w.a.observer().forget(&b_id, w.now);
    let changed = w.a.take_changed_keys();
    assert!(
        changed.iter().all(|(p, _)| *p != b_id),
        "a change of a forgotten peer to take"
    );
}

/// A forgotten peer's slot is freed (k5-p holds nothing of it after the `Forget`), no
/// view lists it, and the next peer added takes it rather than the table growing: B
/// forgotten at both ends and added again, in the slot it had, with a session and data
/// both ways through the lanes' new copies of the slot.
#[test]
fn a_forgotten_peer_s_slot_is_freed_and_the_next_peer_takes_it() {
    use k5net_daemon::dataplane::Slots;
    use k5net_daemon::node::run::Plane;
    let mut w = world(1472);
    w.establish();
    let one = Slots {
        held: 1,
        dead: 0,
        free: 0,
        all: 1,
    };
    assert_eq!(w.a.observer().slots(), one);
    let (a_id, b_id) = (w.a_id, w.b_id);
    w.a.observer().forget(&b_id, w.now);
    w.b.observer().forget(&a_id, w.now);
    let freed = Slots {
        held: 0,
        dead: 0,
        free: 1,
        all: 1,
    };
    assert_eq!(
        w.a.observer().slots(),
        freed,
        "A's slot for B is freed at once"
    );
    assert_eq!(
        w.b.observer().slots(),
        freed,
        "B's slot for A is freed at once"
    );
    assert!(w.a.observer().peers().is_empty(), "a free slot is no peer");
    w.run(5, 1);
    // Admitted again: each takes the free slot.
    let (pa, pb) = (w.peer_of(true), w.peer_of(false));
    w.a.add_peer(pb, w.now).expect("B added again at A");
    w.b.add_peer(pa, w.now).expect("A added again at B");
    assert_eq!(w.a.observer().slots(), one, "B took the free slot at A");
    assert_eq!(w.b.observer().slots(), one, "A took the free slot at B");
    w.establish();
    small_packets_both_ways(&mut w, 0x5c);
    assert_eq!(w.a.observer().slots(), one);
}

/// K5P §4 (draft 46) and relay §5, belt and braces: a datagram whose source address
/// begins `FF` (multicast; and the first byte of every relayed source's name) is dropped
/// as it comes off the socket, counted, and reaches neither k5-p nor the path layer. The
/// same bytes from an ordinary address reach k5-p (which drops them as for no session).
#[test]
fn a_source_that_begins_ff_is_dropped_off_the_socket() {
    let mut w = world(1472);
    w.establish();
    let mut junk = vec![0u8; 64];
    junk[0] = 0x06;
    junk[4..8].copy_from_slice(&[0xEE; 4]);
    let real: std::net::SocketAddr = "[2001:2::9]:51820".parse().unwrap();
    let multicast: std::net::SocketAddr = "[ff02::1]:51820".parse().unwrap();
    let name: std::net::SocketAddr = "[ff12:3456:789a:bcde:f012:3456:789a:bcde]:0"
        .parse()
        .unwrap();
    let (ff0, ep0) = (
        w.a.stats().ff_source,
        w.a.observer().endpoint_counters().dropped,
    );
    w.a.receive_datagrams(&[(&junk, real)], w.now);
    assert_eq!(w.a.stats().ff_source, ff0);
    assert_eq!(
        w.a.observer().endpoint_counters().dropped,
        ep0 + 1,
        "from an ordinary address the datagram reaches k5-p"
    );
    let paths0 = w.a.path_stats().0;
    w.a.receive_datagrams(&[(&junk, multicast), (&junk, name)], w.now);
    assert_eq!(w.a.stats().ff_source, ff0 + 2, "both counted");
    assert_eq!(
        w.a.observer().endpoint_counters().dropped,
        ep0 + 1,
        "neither reached k5-p"
    );
    assert_eq!(w.a.path_stats().0, paths0, "nor the path layer");
    assert!(k5net_daemon::dataplane::ff_source(multicast));
    assert!(!k5net_daemon::dataplane::ff_source(real));
    assert!(!k5net_daemon::dataplane::ff_source(
        "255.255.255.255:1".parse().unwrap()
    ));
}

/// A panic while the shared lock is held, made by the development hook in place of a
/// bug: it is caught where the lock is held, counted, and its batch dropped. The lock is
/// not poisoned, and the loop goes on serving its peer: packets both ways on the session
/// it had, and the new handshake of the peer after a restart.
#[test]
fn a_panic_under_the_lock_drops_its_batch_and_the_loop_goes_on() {
    let mut w = world(1472);
    w.establish();
    let key_a = w.key_a.take().expect("A's key");
    let mut junk = vec![0u8; 64];
    junk[0] = 0x5A;
    let from: std::net::SocketAddr = "198.18.7.7:4000".parse().unwrap();
    w.b.panic_on_datagram(Some(0x5A));
    let before = w.b.stats().rx_panics;
    w.b.receive_datagrams(&[(&junk, from)], w.now);
    assert_eq!(w.b.stats().rx_panics, before + 1, "caught and counted");
    w.b.receive_datagrams(&[(&junk, from), (&junk, from)], w.now);
    assert_eq!(w.b.stats().rx_panics, before + 2, "once for its batch");
    w.b.panic_on_datagram(None);
    small_packets_both_ways(&mut w, 0x6C);
    // A restarts with no pair key kept: B answers its new handshake.
    w.run(1_000, 1);
    w.restart_a(&key_a, FakeTun::default());
    w.establish();
    small_packets_both_ways(&mut w, 0x6D);
    assert_eq!(w.b.stats().rx_panics, before + 2, "no other panic");
}

/// A panic on the TUN side while the shared lock is held (a packet read
/// from the TUN, classified, queued and sealed), made by the development hook in place of
/// a bug: caught where the lock is held, counted, its batch dropped; the lock is not
/// poisoned, and the loop goes on both ways. With the TUN read packet by packet and with
/// its queue kept drained (`Settings::drain`), which take the lock in their own places.
#[test]
fn a_panic_on_the_tun_side_under_the_lock_drops_its_batch_and_the_loop_goes_on() {
    for drain in [false, true] {
        let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        settings.drain = drain;
        let mut w = World::new(FakeTun::default(), FakeTun::default(), 1472, settings);
        w.establish();
        small_packets_both_ways(&mut w, 0x6A);
        w.a.panic_on_inner(Some(0xEE));
        let before = w.a.stats().tx_panics;
        let f = Flow::new(false, false, true);
        for (i, last) in [0x01u8, 0xEE, 0x02].into_iter().enumerate() {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(i as u16, 0, 0, &[last; 100], false));
            w.a.tun_mut().input.push_back(r);
        }
        w.run(5, 1);
        assert_eq!(
            w.a.stats().tx_panics,
            before + 1,
            "caught and counted once for its batch (drain {drain})"
        );
        assert!(
            w.b.tun_mut().take().is_empty(),
            "the batch dropped whole (drain {drain})"
        );
        w.a.panic_on_inner(None);
        small_packets_both_ways(&mut w, 0x6B);
        assert_eq!(
            w.a.stats().tx_panics,
            before + 1,
            "no other panic (drain {drain})"
        );
        assert_eq!(w.b.stats().rx_panics, 0);
    }
}

/// The receive-path review's N2: a panic in the timer pass (the endpoint's and the
/// paths' timers, and the housekeeping), made by the development hook in place of a bug,
/// is caught where the shared lock is held, as a received batch's is: counted once a
/// pass, the lock not poisoned, and the loop goes on both ways, timers included.
#[test]
fn a_panic_in_the_timer_pass_is_caught_under_the_lock_and_the_loop_goes_on() {
    let mut w = world(1472);
    w.establish();
    small_packets_both_ways(&mut w, 0x6E);
    let before = w.b.stats().timer_panics;
    w.b.panic_on_timers(true);
    w.run(3, 1);
    let caught = w.b.stats().timer_panics - before;
    assert!(caught >= 1, "caught and counted: {caught}");
    w.b.panic_on_timers(false);
    let after = w.b.stats().timer_panics;
    small_packets_both_ways(&mut w, 0x6F);
    // Thirty seconds on, past timers of B's own (a keepalive's ten seconds): its timers
    // run again, and nothing else panics.
    w.run(300, 100);
    small_packets_both_ways(&mut w, 0x70);
    assert_eq!(w.b.stats().timer_panics, after, "no other panic");
    assert_eq!(
        (w.a.stats().rx_panics, w.b.stats().rx_panics),
        (0, 0),
        "nor any other"
    );
}

/// Paths §9 (job 72b): the hint goes to the key store. When lane 0's
/// direct path becomes Validated the path manager writes it (`Wire::Hint`), and the data
/// loop hands it to whoever keeps the key file (`take_changed_hints`, under the flag the
/// pair keys use), the latest for each peer: the address the path manager holds as the
/// hint, of the kind it holds. When that path stops being Validated or Suspect it is
/// written again.
#[test]
fn the_hint_is_handed_to_the_key_store_when_written() {
    let mut w = world(1472);
    w.establish();
    let (ab, _) = trickle(&mut w, 5, 10, 0);
    assert_eq!(ab, 5);
    assert!(w.a.keys_changed_waiting(), "the flag is up");
    let changed = w.a.take_changed_hints();
    let held = w.a.hint_of(&w.b_id, w.now).expect("A holds a hint for B");
    assert_eq!(
        changed,
        vec![(w.b_id, Some(held.0))],
        "one hint, the one the path manager holds"
    );
    assert!(w.a.take_changed_hints().is_empty(), "taken once");
    // The path stops answering: once it leaves Validated and Suspect, the hint is written
    // again, as of then.
    w.proxy.cut = true;
    let mut again = Vec::new();
    for step in 0..200 {
        trickle(&mut w, 1, 50, 500 + step);
        again.extend(w.a.take_changed_hints());
        if !again.is_empty() {
            break;
        }
    }
    assert_eq!(
        again,
        vec![(w.b_id, Some(held.0))],
        "written again at the step to Probing"
    );
    let (_, age) = w.a.hint_of(&w.b_id, w.now).expect("still held");
    assert!(age < 1_000, "its age starts again from then: {age} ms");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------
// The control plane's side (`k5net_daemon::node`) on two real loops: the lanes tell the
// control thread each session and each control frame; its effects reach k5-p and the
// path manager; a `Forget` erases the peer at once and the node is told its sessions
// down. The node is a fake (tests only).

mod control_plane {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use k5net_daemon::node::run::{self, Handle};
    use k5net_daemon::node::{ControlNode, Effect, Input, Now, PeerId, SessionKind};
    use k5p::session::Slot;
    use k5p_crypto::{Provider, RustCrypto};

    use super::*;

    /// The world's virtual clock, for the control threads.
    static NOW: AtomicU64 = AtomicU64::new(0);

    fn now() -> u64 {
        NOW.load(Ordering::Relaxed)
    }

    type Log = Arc<Mutex<Vec<String>>>;
    type Script = Box<dyn FnMut(&Input<'_>) -> Vec<Effect> + Send>;

    struct Fake {
        log: Log,
        script: Script,
    }

    impl ControlNode for Fake {
        fn handle<P: Provider>(&mut self, _p: &P, _now: Now, input: Input<'_>) -> Vec<Effect> {
            self.log
                .lock()
                .unwrap()
                .push(run::describe_input(&input, true, None));
            (self.script)(&input)
        }
        fn next_deadline(&self) -> Option<u64> {
            None
        }
        fn sign<P: Provider>(
            &mut self,
            _p: &P,
            _now: Now,
            _key: k5net_daemon::node::Key<'_>,
            _fresh: &mut dyn k5net_daemon::node::FreshBytes,
        ) -> Vec<Effect> {
            Vec::new()
        }
    }

    fn dir(name: &str) -> PathBuf {
        let mut n = [0u8; 8];
        k5net_daemon::random::os_random(&mut n).unwrap();
        std::env::temp_dir().join(format!(
            "k5net-test-cp-{name}-{}",
            k5net_daemon::hex::encode(&n)
        ))
    }

    fn node(name: &str, script: Script) -> (Handle, Log, PathBuf) {
        let log: Log = Arc::default();
        let d = dir(name);
        let h = run::spawn(
            Fake {
                log: Arc::clone(&log),
                script,
            },
            RustCrypto,
            {
                let mut s =
                    run::Settings::new(d.clone(), k5net_daemon::node::Role::Member, [0x4D; 16]);
                s.clock = Some(now);
                s
            },
        )
        .unwrap();
        (h, log, d)
    }

    fn has(log: &Log, prefix: &str) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with(prefix))
            .count()
    }

    /// Steps the world until `f` holds (at most 40 s of its clock and 60 s of the wall).
    fn run_until(w: &mut World<FakeTun>, what: &str, mut f: impl FnMut(&World<FakeTun>) -> bool) {
        let (until, t0) = (w.now + 40_000, Instant::now());
        while !f(w) {
            if w.now >= until || t0.elapsed() >= Duration::from_secs(60) {
                // Each read takes its loop's lock and lets it go before the next.
                let a = w.a.endpoint().session(&w.b_id, Slot::Current);
                let b = w.b.endpoint().session(&w.a_id, Slot::Current);
                let ready = w.paths_ready();
                panic!(
                    "timed out: {what} (clock {}; A's current {a:?}, B's {b:?}; paths ready \
                     {ready}; A {:?}; B {:?})",
                    w.now,
                    w.a.stats(),
                    w.b.stats()
                );
            }
            w.run(1, 1);
            NOW.store(w.now, Ordering::Relaxed);
            std::thread::yield_now();
        }
    }

    #[test]
    fn sessions_and_frames_reach_the_node_and_its_effects_reach_k5p() {
        let mut w = world(1472);
        NOW.store(w.now, Ordering::Relaxed);
        let (a_id, b_id): (PeerId, PeerId) = (w.a_id, w.b_id);
        // A's node sends B a HEAD when told its normal session is up. Each node gives its
        // endpoint a roster position at start, which the other's node is then shown.
        // The same epoch at both, each with a head8 of its own: under K5P draft 105 a
        // machine takes no part in a pair-key exchange in a session whose handshake showed
        // the peer's roster epoch above its own, until it is level. With different epochs
        // the one behind never gets level here (a fake node fetches no log), so the
        // restricted session of first contact never goes normal (the one behind drops
        // the refresher's PK1), and it is gone before the 40 s wait ends (draft 103).
        // The head8s, which differ, show that each node is shown the other's position
        // (ruling C1), not its own.
        let (ha, la, da) = node(
            "a",
            Box::new(move |i| match i {
                Input::Start { .. } => vec![Effect::Roster {
                    epoch: 17,
                    head8: [0xA1; 8],
                }],
                Input::SessionUp {
                    peer,
                    kind: SessionKind::Normal,
                    ..
                } if *peer == b_id => vec![Effect::Send {
                    peer: b_id,
                    ctype: 0x10,
                    body: vec![0x48, 0x45, 0x41, 0x44],
                }],
                _ => Vec::new(),
            }),
        );
        // B's node forgets A when it gets that frame.
        let (hb, lb, db) = node(
            "b",
            Box::new(move |i| match i {
                Input::Start { .. } => vec![Effect::Roster {
                    epoch: 17,
                    head8: [0xB4; 8],
                }],
                Input::Frame { ctype: 0x10, .. } => vec![Effect::Forget { peer: a_id }],
                _ => Vec::new(),
            }),
        );
        let (oa, ob) = (w.a.observer(), w.b.observer());
        oa.set_node_inbox(ha.inbox());
        ob.set_node_inbox(hb.inbox());
        // `plane_up` returns once the mirror is given, so the first INIT (of a restricted
        // session: no pair key yet) carries the roster position. Before it waited, an
        // INIT could go first and carry zeros: k5-p sends the position it holds in every
        // payload, of every kind of handshake.
        assert!(ha.plane_up(Box::new(w.a.observer())));
        assert!(hb.plane_up(Box::new(w.b.observer())));
        eprintln!("CP the nodes are up");
        w.a.connect(&b_id, w.now).unwrap();
        // A's node is told of its normal session with B, and sends the HEAD at once.
        let a_up = format!(
            "session-up peer={} session=",
            k5net_daemon::hex::encode(&b_id)
        );
        run_until(&mut w, "A's node told of a normal session", |_| {
            la.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with(&a_up) && l.contains("kind=Normal"))
        });
        // SessionUp shows the PEER's roster position (ruling C1): A, the initiator, B's
        // from the RESP; B, the responder, A's from the INIT it answered.
        assert!(
            la.lock().unwrap().iter().any(|l| l.starts_with(&a_up)
                && l.ends_with("kind=Normal epoch=17 head8=b4b4b4b4b4b4b4b4")),
            "{:?}",
            la.lock().unwrap()
        );
        eprintln!("CP A's normal session at {}", w.now);
        let frame = format!("frame peer={} session=", k5net_daemon::hex::encode(&a_id));
        run_until(&mut w, "B's node gets A's HEAD", |_| has(&lb, &frame) >= 1);
        assert!(
            lb.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with(&frame) && l.ends_with("ctype=0x10 body=48454144")),
            "{:?}",
            lb.lock().unwrap()
        );
        eprintln!("CP B has the HEAD at {}", w.now);
        // The Forget: B's k5-p has nothing of A any more, and B's node was told every
        // session with A down (k5-p's erasure gives no event; the control thread does).
        let a_down = format!("session-down peer={}", k5net_daemon::hex::encode(&a_id));
        let b_ups = has(
            &lb,
            &format!("session-up peer={}", k5net_daemon::hex::encode(&a_id)),
        );
        run_until(&mut w, "B's node told A's sessions down", |_| {
            has(&lb, &a_down) == b_ups
        });
        assert!(b_ups >= 1);
        let b_up = format!("session-up peer={}", k5net_daemon::hex::encode(&a_id));
        assert!(
            lb.lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with(&b_up) && l.contains("kind=Restricted")),
            "the first session is restricted, and its INIT carried the position too: {:?}",
            lb.lock().unwrap()
        );
        assert!(
            lb.lock()
                .unwrap()
                .iter()
                .filter(|l| l.starts_with(&b_up))
                .all(|l| l.ends_with("epoch=17 head8=a1a1a1a1a1a1a1a1")),
            "{:?}",
            lb.lock().unwrap()
        );
        assert!(w.b.endpoint().session(&a_id, Slot::Current).is_none());
        assert_eq!(ob.node_counts().forgotten, 1);
        assert!(ob.node_counts().frames >= 1);
        assert_eq!(oa.node_counts().forgotten, 0);
        // Nothing of B's node's was refused or dropped.
        let v = hb.view();
        assert_eq!((v.counters.send_refused, v.frames_dropped), (0, 0));
        eprintln!("CP checks done at {}", w.now);
        drop((ha, hb));
        eprintln!("CP the nodes are stopped");
        let _ = std::fs::remove_dir_all(da);
        let _ = std::fs::remove_dir_all(db);
    }

    /// A's inner UDP packets to B, `n` of them; how many B's TUN got.
    fn a_sends(w: &mut World<FakeTun>, n: u16, tag: u8) -> usize {
        let f = Flow::new(false, false, true);
        for i in 0..n {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(i, 0, 0, &[tag ^ i as u8; 100], false));
            w.a.tun_mut().input.push_back(r);
        }
        w.run(5, 1);
        w.b.tun_mut().take().len()
    }

    /// In the data loop: B takes A's direct lease out (the relayed one
    /// in); A's data, which comes direct, is dropped at B after it authenticates and is
    /// counted, and a control frame on the same path still arrives; with the lease back
    /// in, the data does too. (These loops have no hub, so every packet in comes on a
    /// direct path; the relayed kind's case is the path layer's own test,
    /// `data_in_follows_the_lease_of_its_kind_of_path`. PN55's parts are the next test.)
    #[test]
    fn data_in_on_a_path_whose_lease_is_out_is_dropped_and_control_still_arrives() {
        use k5net_daemon::node::run::Plane;
        use k5net_daemon::node::{Lease, PeerRecord};
        let mut w = world(1472);
        w.establish();
        assert_eq!(
            a_sends(&mut w, 10, 1),
            10,
            "data crosses with both leases in"
        );
        let p = RustCrypto;
        let ka = w.key_a.as_ref().expect("A's key");
        let record = PeerRecord {
            hub: false,
            role: 2,
            static_key: ka.static_public(&p),
            kem_key: ka.kem(&p).ek.to_vec().into_boxed_slice(),
            suites: 1,
            v4: [0; 4],
            v6: [0; 16],
            hub_addr: None,
        };
        let (a_id, b_id) = (w.a_id, w.b_id);
        let mut ob = w.b.observer();
        ob.admit(
            &a_id,
            &record,
            false,
            Lease {
                direct: false,
                relayed: true,
            },
            w.now,
        );
        let before = w.b.stats().data_no_lease;
        assert_eq!(
            a_sends(&mut w, 10, 2),
            0,
            "data in on a direct path with its lease out"
        );
        assert_eq!(w.b.stats().data_no_lease - before, 10);
        // A control frame on the same path is delivered.
        let (hb, lb, db) = node("lease", Box::new(|_| Vec::new()));
        ob.set_node_inbox(hb.inbox());
        let mut oa = w.a.observer();
        oa.send(&b_id, 0x10, b"HEAD", w.now)
            .expect("A sends a HEAD");
        let frame = format!("frame peer={} session=", k5net_daemon::hex::encode(&a_id));
        run_until(&mut w, "B's node gets the HEAD", |_| has(&lb, &frame) >= 1);
        // The direct lease back in: the data is delivered again.
        ob.admit(
            &a_id,
            &record,
            false,
            Lease {
                direct: true,
                relayed: false,
            },
            w.now,
        );
        assert_eq!(
            a_sends(&mut w, 10, 3),
            10,
            "data in with the direct lease back"
        );
        assert_eq!(w.b.stats().data_no_lease - before, 10);
        drop(hb);
        let _ = std::fs::remove_dir_all(db);
    }

    /// A's IP packets to B, one for each of `fill`, each with 800 bytes of payload of
    /// that byte: sealed by A and kept by the forwarder, not forwarded, in the order A
    /// sent them (what A put on the wire that is longer than 600 bytes and not a probe).
    /// The forwarder is left capturing: nothing more of A's reaches B until the test
    /// turns it off, so what B records next is what the test hands over.
    fn a_seals(w: &mut World<FakeTun>, fill: &[u8]) -> Vec<Vec<u8>> {
        let f = Flow::new(false, false, true);
        for (i, b) in fill.iter().enumerate() {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(i as u16, 0, 0, &[*b; 800], false));
            w.a.tun_mut().input.push_back(r);
        }
        w.proxy.kept.clear();
        w.proxy.capture = true;
        w.run(1, 1);
        let kept = std::mem::take(&mut w.proxy.kept);
        let data: Vec<Vec<u8>> = kept
            .into_iter()
            .filter(|p| p.len() > 600 && p[1] & 4 == 0)
            .collect();
        assert_eq!(data.len(), fill.len(), "A sealed each IP packet");
        data
    }

    /// PN55 (`spec/k5p-paths-v1.md` §5, draft 24): IP that arrives on a direct path whose
    /// lease is out at the receiver is dropped after it authenticates, and counted.
    /// (a) B's direct lease for A out, its relayed one in. A's IP packets on the direct
    /// path, the first opened by B's endpoint and the second by B's lane's handle (the
    /// two places the daemon judges the lease): each authenticates and is dropped and
    /// counted, nothing reaches B's TUN, the direct path is marked alive, and the packet
    /// is in the `rx_packets` B's next `REPORT` gives for the path's tag. The same bytes
    /// again are replays. A's `HEAD` on that path is delivered, and A's probe requests on
    /// it are answered. (b) An IP packet from an address for which B's table holds no
    /// path: dropped and counted the same, and no path is made for that address. (c) The
    /// direct lease back: delivered.
    #[test]
    fn pn55_ip_on_a_direct_path_whose_lease_is_out_is_dropped_after_it_authenticates() {
        use k5net_daemon::node::run::Plane;
        use k5net_daemon::node::{Lease, PeerRecord};
        use k5net_path::{PathView, Table, Via};
        let mut w = world(1472);
        w.establish();
        // A's requests name its direct path's tag to B (§7.2). A sends them while it has
        // traffic: here B's IP to A, so that B's lane has opened no IP packet yet and
        // has no handle.
        let back = Flow::new(false, false, false);
        for i in 0..7u16 {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&back.packet(i, 0, 0, &[0x50; 100], false));
            w.b.tun_mut().input.push_back(r);
            w.run(10, 100);
        }
        assert_eq!(w.a.tun_mut().take().len(), 7, "B's IP reaches A");
        let (a_id, b_id) = (w.a_id, w.b_id);
        fn direct(v: Vec<PathView>) -> Vec<PathView> {
            v.into_iter()
                .filter(|p| {
                    p.table == Table::Pair
                        && matches!(p.via, Via::Direct { .. })
                        && p.state == State::Validated
                })
                .collect()
        }
        let a_paths = direct(w.a.paths_of(&b_id, w.now));
        assert_eq!(a_paths.len(), 1, "A's direct path: {a_paths:?}");
        let tag = a_paths[0].tag.expect("A's direct path has a tag");
        let b_direct = |w: &World<FakeTun>| {
            let v = direct(w.b.paths_of(&a_id, w.now));
            assert_eq!(v.len(), 1, "B's direct path: {v:?}");
            v[0]
        };
        let path = b_direct(&w).id;
        // What B's next REPORT gives as `rx_packets` for A's tag.
        let reported = |w: &World<FakeTun>| {
            w.b.path_manager()
                .tag_counts(&a_id, tag)
                .expect("A has named its tag to B")
                .0
        };
        assert!(w.b.tun_mut().take().is_empty());

        // (a) B's direct lease for A goes out; its relayed one holds.
        let p = RustCrypto;
        let ka = w.key_a.as_ref().expect("A's key");
        let record = PeerRecord {
            hub: false,
            role: 2,
            static_key: ka.static_public(&p),
            kem_key: ka.kem(&p).ek.to_vec().into_boxed_slice(),
            suites: 1,
            v4: [0; 4],
            v6: [0; 16],
            hub_addr: None,
        };
        let mut ob = w.b.observer();
        let lease = |direct| Lease {
            direct,
            relayed: true,
        };
        ob.admit(&a_id, &record, false, lease(false), w.now);
        let data = a_seals(&mut w, &[0x51, 0x52, 0x53]);
        for (k, d) in data[..2].iter().enumerate() {
            let s0 = w.b.stats();
            // One lock at a time: each read takes its loop's lock and lets it go.
            let dropped = w.b.endpoint().counters().dropped;
            let counted = reported(&w);
            w.proxy.inject_to_b(d);
            w.run(1, 7);
            let s1 = w.b.stats();
            assert!(
                w.b.tun_mut().take().is_empty(),
                "packet {k}: nothing reaches B's TUN"
            );
            assert_eq!(
                s1.data_no_lease - s0.data_no_lease,
                1,
                "packet {k}: dropped and counted"
            );
            assert_eq!(
                w.b.endpoint().counters().dropped,
                dropped,
                "packet {k}: it authenticated"
            );
            // The first is opened by B's endpoint, which then gives the lane a handle;
            // the second by that handle.
            assert_eq!(
                s1.handle_opened - s0.handle_opened,
                k as u64,
                "packet {k}: opened by the handle"
            );
            let b = b_direct(&w);
            assert_eq!(b.id, path);
            assert_eq!(b.alive_at, Some(w.now), "packet {k}: its path marked alive");
            assert_eq!(
                reported(&w),
                counted + 1,
                "packet {k}: in rx_packets for the path's tag"
            );
        }
        // The same bytes again: replays, dropped before anything else.
        let s0 = w.b.stats();
        let dropped = w.b.endpoint().counters().dropped;
        let counted = reported(&w);
        w.proxy.inject_to_b(&data[0]);
        w.proxy.inject_to_b(&data[1]);
        w.run(1, 7);
        assert_eq!(
            w.b.endpoint().counters().dropped,
            dropped + 2,
            "the counters were taken: both are replays"
        );
        assert_eq!(w.b.stats().data_no_lease, s0.data_no_lease);
        assert_eq!(reported(&w), counted);
        assert!(w.b.tun_mut().take().is_empty());

        // (b) A's third packet from an address for which B's table holds no path.
        let unknown: std::net::SocketAddr = "198.18.0.77:40000".parse().unwrap();
        let (s0, dropped) = (w.b.stats(), w.b.endpoint().counters().dropped);
        let paths0 = w.b.paths_of(&a_id, w.now).len();
        w.now += 7;
        assert_eq!(w.b.receive_datagrams(&[(&data[2], unknown)], w.now), 1);
        assert!(
            w.b.tun_mut().take().is_empty(),
            "(b): nothing reaches B's TUN"
        );
        assert_eq!(
            w.b.stats().data_no_lease - s0.data_no_lease,
            1,
            "(b): dropped and counted"
        );
        assert_eq!(
            w.b.endpoint().counters().dropped,
            dropped,
            "(b): it authenticated"
        );
        let after = w.b.paths_of(&a_id, w.now);
        assert_eq!(after.len(), paths0, "(b): no path made: {after:?}");
        let there = k5net_daemon::paths::addr_of(unknown);
        assert!(
            !after
                .iter()
                .any(|p| matches!(p.via, Via::Direct { remote, .. } if remote == there)),
            "(b): no path for that address"
        );

        // A's HEAD on the direct path is delivered.
        w.proxy.capture = false;
        w.proxy.kept.clear();
        let (hb, lb, db) = node("pn55", Box::new(|_| Vec::new()));
        ob.set_node_inbox(hb.inbox());
        let mut oa = w.a.observer();
        oa.send(&b_id, 0x10, b"HEAD", w.now)
            .expect("A sends a HEAD");
        let frame = format!("frame peer={} session=", k5net_daemon::hex::encode(&a_id));
        run_until(&mut w, "B's node gets the HEAD", |_| has(&lb, &frame) >= 1);

        // A's requests on the direct path are answered, while its IP is dropped (A
        // measures the path it uses every 5 seconds while it has traffic, §6).
        let (asked, answered) = (
            w.b.path_stats().0.requests_answered,
            w.a.path_stats().0.response_accepted,
        );
        let s0 = w.b.stats();
        let f = Flow::new(false, false, true);
        for i in 0..14u16 {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(100 + i, 0, 0, &[0x54; 100], false));
            w.a.tun_mut().input.push_back(r);
            w.run(5, 100);
        }
        assert!(w.b.tun_mut().take().is_empty(), "A's IP is still dropped");
        assert_eq!(w.b.stats().data_no_lease - s0.data_no_lease, 14);
        assert!(
            w.b.path_stats().0.requests_answered > asked,
            "B answers A's requests on the direct path"
        );
        assert!(
            w.a.path_stats().0.response_accepted > answered,
            "and A takes the answers"
        );
        assert_eq!(b_direct(&w).id, path, "the direct path stays Validated");

        // (c) The direct lease back: A's IP on the direct path is delivered.
        ob.admit(&a_id, &record, false, lease(true), w.now);
        let before = w.b.stats().data_no_lease;
        assert_eq!(a_sends(&mut w, 10, 5), 10, "(c): delivered");
        assert_eq!(w.b.stats().data_no_lease, before);
        drop(hb);
        let _ = std::fs::remove_dir_all(db);
    }
}

/// Control §3.4: "a new key submitted and not yet applied is kept on disk beside the
/// current one, so a restart in between loses neither". A data loop made from a key file
/// that holds next keys (a rotation submitted and not applied) answers an INIT addressed
/// to the new key, as it did before the restart. Made from the same key file without
/// them, it answers none.
#[test]
fn a_loop_made_with_next_keys_answers_an_init_to_the_new_key() {
    let p = k5p_crypto::RustCrypto;
    let next = k5net_daemon::keyfile::NextKeys::generate().unwrap();
    let seen = (next.static_public(&p), Box::new(next.kem(&p).ek));
    for pending in [true, false] {
        let mut ka = NodeKey::generate().unwrap();
        if pending {
            ka.next = Some(next.clone());
        }
        let kb = NodeKey::generate().unwrap();
        let mut w = World::of_keys(
            FakeTun::default(),
            FakeTun::default(),
            1472,
            Settings::new(NETWORK, k5net_io::GroConfig::ALL),
            1,
            ka,
            kb,
            Some(seen.clone()),
        );
        let a = w.a_id;
        for _ in 0..300 {
            let now = w.now;
            let _ = w.b.observer().connect_by_hand(&a, now);
            w.run(1, 10);
            if Slot::ALL
                .iter()
                .any(|s| w.b.endpoint().session(&a, *s).is_some())
            {
                break;
            }
        }
        let made = Slot::ALL
            .iter()
            .any(|s| w.b.endpoint().session(&a, *s).is_some());
        assert_eq!(
            made,
            pending,
            "pending {pending}: a session from B to A's new key: {:?} {:?}",
            w.a.stats(),
            w.b.stats()
        );
    }
}

/// The exit's drain (control draft 145), as the control thread runs it before the
/// process ends with the restart status: a control frame given to A's loop for B, and B
/// forgotten after it, as the node's step does at its own device-key replacement. The
/// frame is in lane 0's outbox, made and not yet sent. `drain` runs on a thread of its
/// own; lane 0 passes only once that thread waits for it (or has already returned), so a
/// drain that did not wait for the lane returns with the frame still in the outbox. The
/// result: what `drain` returned, the outbox's depth when it returned, and the datagrams
/// lane 0 had sent before and after.
fn drained_after_a_forget<R: Send + 'static>(
    drain: impl FnOnce(&mut k5net_daemon::dataplane::Observer<OsEntropy>, u64) -> R + Send + 'static,
) -> (R, usize, u64, u64) {
    use k5net_daemon::node::run::Plane;
    use std::time::{Duration, Instant};
    let mut w = world(1472);
    w.establish();
    let b_id = w.b_id;
    let sent0 = w.a.udp_stats().0.expect("lane 0's socket").sent;
    let mut obs = w.a.observer();
    obs.send(&b_id, 0x10, &[0x5A; 40], w.now)
        .expect("a control frame on the session with B");
    assert!(
        obs.outbox_len() >= 1,
        "the frame is in lane 0's outbox, not yet sent"
    );
    assert_eq!(
        w.a.udp_stats().0.expect("lane 0's socket").sent,
        sent0,
        "nothing sent before lane 0's pass"
    );
    obs.forget(&b_id, w.now);
    let now = w.now;
    let watch = w.a.observer();
    let thread = std::thread::spawn(move || {
        let r = drain(&mut obs, now);
        (r, obs.outbox_len())
    });
    let end = Instant::now() + Duration::from_secs(5);
    while !thread.is_finished() && !watch.draining() {
        assert!(Instant::now() < end, "the drain neither waits nor returns");
        std::thread::sleep(Duration::from_millis(1));
    }
    while !thread.is_finished() {
        assert!(Instant::now() < end, "the drain did not return");
        w.a.poll(w.now).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let (r, left) = thread.join().expect("the drain's thread");
    let sent1 = w.a.udp_stats().0.expect("lane 0's socket").sent;
    (r, left, sent0, sent1)
}

/// `Observer::drain_unsent` returns done, within its bound, only once lane 0 has sent
/// what its outbox held: the outbox is empty when it returns, and the frame has left
/// lane 0's socket, though B was forgotten after it was made.
#[test]
fn the_drain_before_an_exit_waits_until_the_outbox_has_been_sent() {
    let (d, left, sent0, sent1) = drained_after_a_forget(|obs, _| {
        obs.drain_unsent(std::time::Duration::from_millis(
            k5net_daemon::dataplane::HOLD_MS,
        ))
    });
    assert!(d.done, "the drain ran out of its bound: {d:?}");
    assert!(d.outbox_before >= 1, "{d:?}");
    assert_eq!(d.lanes_behind, 0, "{d:?}");
    assert_eq!(left, 0, "datagrams in the outbox when the drain returned");
    assert!(
        sent1 > sent0,
        "the frame left lane 0's socket ({sent0} → {sent1})"
    );
}

/// The same through the plane's `before_exit`, what `node::run` calls just before
/// `std::process::exit` with the restart status.
#[test]
fn the_plane_s_before_exit_sends_the_outbox_first() {
    use k5net_daemon::node::run::Plane;
    let ((), left, sent0, sent1) = drained_after_a_forget(|obs, now| obs.before_exit(now));
    assert_eq!(left, 0, "datagrams in the outbox when before_exit returned");
    assert!(
        sent1 > sent0,
        "the frame left lane 0's socket ({sent0} → {sent1})"
    );
}

/// A stand-in TUN whose read side can end: then every read comes back with 0 bytes and
/// no error, as a macOS 26 utun's did (its loop read it again at once, for ever, at 100%
/// CPU, and never read a packet). Its reads are counted.
#[derive(Default)]
struct EndingTun {
    tun: FakeTun,
    ended: bool,
    reads: u64,
    /// It can be reopened (as a utun given a reopener): a reopen gives a device that reads.
    reopenable: bool,
    /// Times it was asked to reopen.
    reopens: u64,
    /// Ended reads fail with this error instead of reading 0 bytes.
    error: Option<std::io::ErrorKind>,
}

impl k5net_io::PacketSource for EndingTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        assert!(
            self.reads <= 100_000,
            "the TUN was read {} times: the loop spins on it",
            self.reads
        );
        if self.ended {
            return match self.error {
                Some(kind) => Err(kind.into()),
                None => Ok(0),
            };
        }
        self.tun.read_packet(buf)
    }

    fn reopen(&mut self) -> std::io::Result<Option<(String, String)>> {
        if !self.reopenable {
            return Ok(None);
        }
        self.reopens += 1;
        self.ended = false;
        Ok(Some(("stand-in0".into(), "stand-in1".into())))
    }
}

impl k5net_io::PacketSink for EndingTun {
    fn write_packet(&mut self, parts: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.tun.write_packet(parts)
    }
}

/// A TUN whose reads come back with nothing (0 bytes, no error) is a failed read: the
/// loop counts it, goes on (what arrives is still opened and written to the TUN), leaves
/// the TUN alone for `TUN_REST_MS` at a time instead of reading it again at once, and
/// reads it again after that: once the device gives packets again, they are sent.
#[test]
fn a_tun_that_reads_nothing_is_rested_not_spun_on_and_the_loop_goes_on() {
    use k5net_daemon::dataplane::TUN_REST_MS;
    let mut w = World::new(
        EndingTun::default(),
        EndingTun::default(),
        1500,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    w.a.tun_mut().ended = true;
    let reads0 = w.a.tun().reads;
    // A second of passes, 1 ms apart: A's TUN is read once, then left alone.
    w.run(999, 1);
    let reads = w.a.tun().reads - reads0;
    assert!(
        (1..=2).contains(&reads),
        "{reads} reads of a TUN that reads nothing, in {TUN_REST_MS} ms"
    );
    let failed = w.a.stats().tun_read_failed;
    assert!((1..=2).contains(&failed), "{failed} failed reads counted");
    // B to A still arrives, and is written to A's TUN.
    let f = Flow::new(false, false, false);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&f.packet(1, 0, 0, &[0x5A; 100], false));
    w.b.tun_mut().tun.input.push_back(r);
    w.run(5, 1);
    assert_eq!(
        w.a.tun_mut().tun.take().len(),
        1,
        "B to A while A's TUN rests"
    );
    // The device gives packets again: after the rest, A reads and sends them.
    w.a.tun_mut().ended = false;
    let f = Flow::new(false, false, true);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&f.packet(2, 0, 0, &[0xA5; 100], false));
    w.a.tun_mut().tun.input.push_back(r);
    w.run(TUN_REST_MS as usize + 10, 1);
    let got = w.b.tun_mut().tun.take();
    assert_eq!(got.len(), 1, "A to B once A's TUN is read again");
    assert_eq!(payload(&got[0]).1, &[0xA5; 100][..]);
}

/// A device whose reads come back with nothing for good (macOS 26's utun whose read side
/// ended): after `TUN_REOPEN_AFTER` failed reads in a row, about 3 s, the loop asks for a
/// fresh device exactly once, and then reads from it: what A sends goes out again. It is
/// counted, and not asked again while the new device reads.
#[test]
fn a_tun_that_reads_nothing_for_3_s_is_reopened_once_and_the_new_one_is_read() {
    use k5net_daemon::dataplane::{TUN_REOPEN_AFTER, TUN_REST_MS};
    let mut w = World::new(
        EndingTun::default(),
        EndingTun::default(),
        1500,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    w.a.tun_mut().reopenable = true;
    w.a.tun_mut().ended = true;
    // Just short of the third rest's end: no reopen yet.
    let rests = u64::from(TUN_REOPEN_AFTER);
    w.run((rests * TUN_REST_MS) as usize - 10, 1);
    assert_eq!(w.a.tun().reopens, 0, "reopened before {rests} rests");
    assert_eq!(w.a.stats().tun_failing, rests);
    // The third rest ends: one reopen, then the new device is read.
    let f = Flow::new(false, false, true);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&f.packet(3, 0, 0, &[0xC3; 100], false));
    w.a.tun_mut().tun.input.push_back(r);
    w.run(50, 1);
    assert_eq!(w.a.tun().reopens, 1);
    let st = w.a.stats();
    assert_eq!((st.tun_reopens, st.tun_failing), (1, 0));
    let got = w.b.tun_mut().tun.take();
    assert_eq!(got.len(), 1, "A to B from the reopened device");
    assert_eq!(payload(&got[0]).1, &[0xC3; 100][..]);
    // Reading again: no more reopens.
    w.run(5_000, 1);
    assert_eq!(w.a.tun().reopens, 1);
}

/// A device whose reads come back with nothing for less than `TUN_REOPEN_AFTER` rests,
/// and then read again, is never reopened, and the failures in a row go back to 0.
#[test]
fn a_tun_that_recovers_within_3_s_is_not_reopened() {
    use k5net_daemon::dataplane::{TUN_REOPEN_AFTER, TUN_REST_MS};
    let mut w = World::new(
        EndingTun::default(),
        EndingTun::default(),
        1500,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    w.a.tun_mut().reopenable = true;
    w.a.tun_mut().ended = true;
    w.run(
        (u64::from(TUN_REOPEN_AFTER - 1) * TUN_REST_MS) as usize - 10,
        1,
    );
    assert!(w.a.stats().tun_failing > 0);
    w.a.tun_mut().ended = false;
    w.run(5_000, 1);
    assert_eq!(w.a.tun().reopens, 0);
    let st = w.a.stats();
    assert_eq!((st.tun_reopens, st.tun_failing), (0, 0));
    assert!(st.tun_read_failed >= 1);
}

/// A device whose reads fail with an error (a reset, as macOS answers on a datagram
/// socket whose peer closed) goes the same way as one that reads nothing: each failure
/// is counted and rested, the lane goes on, and after `TUN_REOPEN_AFTER` in a row the
/// device is reopened once and read again.
#[test]
fn a_tun_whose_reads_fail_with_an_error_is_rested_and_reopened_too() {
    use k5net_daemon::dataplane::{TUN_REOPEN_AFTER, TUN_REST_MS};
    let mut w = World::new(
        EndingTun::default(),
        EndingTun::default(),
        1500,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    w.a.tun_mut().reopenable = true;
    w.a.tun_mut().error = Some(std::io::ErrorKind::ConnectionReset);
    w.a.tun_mut().ended = true;
    let reads0 = w.a.tun().reads;
    let rests = u64::from(TUN_REOPEN_AFTER);
    w.run((rests * TUN_REST_MS) as usize - 10, 1);
    assert_eq!(w.a.tun().reads - reads0, rests, "one read a rest, no spin");
    assert_eq!(w.a.stats().tun_failing, rests);
    assert_eq!(w.a.tun().reopens, 0);
    w.run(50, 1);
    assert_eq!(w.a.tun().reopens, 1);
    let st = w.a.stats();
    assert_eq!((st.tun_reopens, st.tun_failing), (1, 0));
}
