//! Lanes across cores, in compute: several lanes a machine, each over a TUN
//! stand-in and its own loopback sockets, stepped on one thread (`common::Lanes`). On
//! Linux a multiqueue TUN keeps each flow on one queue, so here each flow is read on the
//! lane the test gives it; the lanes' own behaviour is what is checked.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use common::*;
#[cfg(target_os = "linux")]
use k5net_daemon::dataplane::SendShare;
use k5net_daemon::dataplane::{LANE_QUIET_MS, Settings};

fn settings() -> Settings {
    Settings::new(NETWORK, k5net_io::GroConfig::ALL)
}

/// A UDP flow from A to B (`a_to_b`) or back, told apart by its source port.
fn flow(port: u16, a_to_b: bool) -> Flow {
    let mut f = Flow::new(false, false, a_to_b);
    f.sport = port;
    f
}

fn port_of(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[20], p[21]])
}

/// Passes (the clock 1 ms each) until each of B's lanes `l` has written `want[l]`
/// packets to its TUN, then three more (so that a packet too many would show): what each
/// wrote. It waits on that state, not on a count of passes: a pass waits for a datagram
/// on loopback for a moment of the wall only, which a loaded machine can overrun (the
/// macOS gate's failures of these tests). Bounded: at most 5 s of the clock and 30 s of
/// the wall, then a failure that says what was waited for.
fn until_lanes_wrote(w: &mut Lanes<FakeTun>, want: &[usize], what: &str) -> Vec<Vec<Vec<u8>>> {
    let (until, t0) = (w.now + 5_000, std::time::Instant::now());
    let mut got: Vec<Vec<Vec<u8>>> = vec![Vec::new(); w.b.len()];
    let short = |got: &[Vec<Vec<u8>>]| got.iter().zip(want).any(|(g, n)| g.len() < *n);
    while short(&got) {
        assert!(
            w.now < until && t0.elapsed() < std::time::Duration::from_secs(30),
            "{what}: B's lanes wrote {:?} of {want:?} packets by {} ms",
            got.iter().map(Vec::len).collect::<Vec<_>>(),
            w.now
        );
        w.run(1, 1);
        for (g, lane) in got.iter_mut().zip(w.b.iter_mut()) {
            g.extend(lane.tun_mut().take());
        }
    }
    w.run(3, 1);
    for (g, lane) in got.iter_mut().zip(w.b.iter_mut()) {
        g.extend(lane.tun_mut().take());
    }
    got
}

/// [`until_lanes_wrote`] for one lane of B: what it wrote.
fn until_b_wrote(w: &mut Lanes<FakeTun>, lane: usize, n: usize, what: &str) -> Vec<Vec<u8>> {
    let mut want = vec![0; w.b.len()];
    want[lane] = n;
    until_lanes_wrote(w, &want, what).swap_remove(lane)
}

/// Passes of the proxied lanes (the clock 1 ms each, B's deliveries of flow `port` added
/// to `got`) until `done` holds: waited on as a state, not a count of passes, at most 5 s
/// of the clock and 30 s of the wall.
fn settle(
    w: &mut ProxiedLanes<FakeTun>,
    port: u16,
    got: &mut Vec<u16>,
    what: &str,
    done: impl Fn(&ProxiedLanes<FakeTun>, &[u16]) -> bool,
) {
    let (until, t0) = (w.now + 5_000, std::time::Instant::now());
    while !done(w, got) {
        assert!(
            w.now < until && t0.elapsed() < std::time::Duration::from_secs(30),
            "{what}: not by {} ms; delivered {got:?}",
            w.now
        );
        w.run(1, 1);
        delivered(w, port, got);
    }
}

/// Each lane's flows are sealed on that lane (the peer has as many) and leave from that
/// lane's socket on that lane's own path, so they arrive at the far side's same lane, and
/// none is reordered.
#[test]
fn each_lane_carries_its_own_flows_in_order() {
    let n = 4;
    let mut w = Lanes::new(n, n, 1472, settings(), FakeTun::default);
    w.establish();
    assert_eq!(w.a[0].peer_lanes(&w.b_id), Some(n as u8));
    assert_eq!(w.b[0].peer_lanes(&w.a_id), Some(n as u8));
    let per = 30u16;
    let sealed0: Vec<u64> = w.a.iter().map(|l| l.lane_stats().sealed).collect();
    let sent0: Vec<u64> = w.a.iter().map(|l| l.udp_stats().0.unwrap().sent).collect();
    for round in 0..3u16 {
        for (l, lane) in w.a.iter_mut().enumerate() {
            let f = flow(5000 + l as u16, true);
            for i in 0..per / 3 {
                let id = round * (per / 3) + i;
                lane.tun_mut()
                    .input
                    .push_back(f.read(id, 0, 0, &[id as u8; 300]));
            }
        }
        w.run(2, 1);
    }
    let all = until_lanes_wrote(&mut w, &vec![usize::from(per); n], "every flow");
    for (l, (lane, got)) in w.b.iter().zip(all).enumerate() {
        assert_eq!(got.len(), usize::from(per), "lane {l}");
        assert!(
            got.iter().all(|g| port_of(g) == 5000 + l as u16),
            "lane {l} got only its own flow"
        );
        let ids: Vec<u16> = got
            .iter()
            .map(|g| u16::from_be_bytes([g[4], g[5]]))
            .collect();
        assert_eq!(ids, (0..per).collect::<Vec<_>>(), "lane {l}: in order");
        assert!(
            lane.lane_stats().written >= u64::from(per),
            "lane {l} wrote them"
        );
    }
    for (l, lane) in w.a.iter().enumerate() {
        let s = lane.lane_stats();
        assert_eq!(
            s.sealed - sealed0[l],
            u64::from(per),
            "lane {l} sealed its own"
        );
        let u = lane.udp_stats().0.unwrap();
        assert!(
            u.sent - sent0[l] >= u64::from(per),
            "lane {l} sent from its own socket: {u:?}"
        );
    }
}

/// Each lane has a path of its own, from its own socket to the far side's same lane, and
/// each was validated by probes sent from that lane's socket (paths §1, §3).
#[test]
fn each_lane_validates_its_own_paths() {
    let n = 3;
    let mut w = Lanes::new(n, n, 1472, settings(), FakeTun::default);
    w.establish();
    let views = w.a[0].paths_of(&w.b_id, w.now);
    for l in 0..n as u8 {
        let mine: Vec<_> = views
            .iter()
            .filter(|v| {
                v.lane == l
                    && v.table == k5net_path::Table::Pair
                    && matches!(v.via, k5net_path::Via::Direct { .. })
            })
            .collect();
        assert_eq!(mine.len(), 1, "lane {l}: one direct path: {views:?}");
        let k5net_path::Via::Direct { local, remote } = mine[0].via else {
            unreachable!()
        };
        assert_eq!(
            remote.port,
            w.b[usize::from(l)].local_addrs()[0].port(),
            "lane {l}'s path goes to the far side's lane {l}"
        );
        assert_eq!(local.0, 1 + 2 * u16::from(l), "from lane {l}'s own socket");
        assert_eq!(mine[0].state, k5net_path::State::Validated);
    }
    // Every lane's socket sent probes and got their answers.
    for (l, lane) in w.a.iter().enumerate() {
        let u = lane.udp_stats().0.unwrap();
        assert!(u.sent > 0 && u.received > 0, "lane {l}: {u:?}");
    }
}

/// A peer that runs one lane (it agrees 1): A's four lanes still carry their flows, all
/// on K5P lane 0 (the session agreed one lane, which `Event::Established` says, so no lane
/// is tried and refused first:), and every packet arrives. A lane with no Validated path of its own sends from lane 0's
/// socket on lane 0's path (paths §5).
#[test]
fn a_peer_with_one_lane_gets_every_flow_on_lane_0() {
    let mut w = Lanes::new(4, 1, 1472, settings(), FakeTun::default);
    w.establish();
    for (l, lane) in w.a.iter_mut().enumerate() {
        let f = flow(6000 + l as u16, true);
        for i in 0..10u16 {
            lane.tun_mut()
                .input
                .push_back(f.read(i, 0, 0, &[i as u8; 200]));
        }
    }
    let got = until_b_wrote(&mut w, 0, 40, "the four flows on lane 0");
    assert_eq!(got.len(), 40, "{:?}", w.a[0].stats());
    for l in 0..4u16 {
        let ids: Vec<u16> = got
            .iter()
            .filter(|g| port_of(g) == 6000 + l)
            .map(|g| u16::from_be_bytes([g[4], g[5]]))
            .collect();
        assert_eq!(ids, (0..10).collect::<Vec<_>>(), "flow {l}, in order");
    }
    assert_eq!(w.a[0].peer_lanes(&w.b_id), Some(1), "the lanes agreed");
    let refused: u64 = w.a.iter().map(|l| l.lane_stats().refused).sum();
    assert_eq!(refused, 0, "no lane above the agreed count was tried");
}

/// a lane that carried nothing for a minute gives back most of its buffers,
/// and takes them again at its next packet, which is delivered.
#[test]
fn a_quiet_lane_gives_back_its_pools() {
    let mut w = Lanes::new(2, 2, 1472, settings(), FakeTun::default);
    w.establish();
    let f = flow(7001, true);
    w.a[1].tun_mut().input.push_back(f.read(1, 0, 0, &[1; 100]));
    assert_eq!(until_b_wrote(&mut w, 1, 1, "the first packet").len(), 1);
    let busy = w.a[1].pool_bytes();
    assert!(busy > 1 << 20, "a lane's pools: {busy} bytes");
    // A minute and a bit of nothing but the timers.
    let quiet_at = w.now + LANE_QUIET_MS + 1_000;
    while w.now < quiet_at {
        w.run(1, 500);
    }
    let quiet = w.a[1].pool_bytes();
    assert!(
        quiet * 8 < busy,
        "given back: {quiet} bytes quiet against {busy} busy"
    );
    assert!(w.a[1].lane_stats().lanes_quiet >= 1);
    w.a[1].tun_mut().input.push_back(f.read(2, 0, 0, &[2; 100]));
    let got = until_b_wrote(&mut w, 1, 1, "the next packet");
    assert_eq!(
        got.len(),
        1,
        "the next packet goes: {:?}",
        w.a[1].lane_stats()
    );
    assert_eq!(w.a[1].pool_bytes(), busy, "and the pools are back");
}

/// Job 34 (the whole-stack soak at 100 packets a second, Linux: a lane thread panicked in
/// `TxBatch::set_dest`, index 0 of 0 slots). A quiet lane that reads (drained) a BULK
/// packet into its one slot finds the batch full, so this pass's bulk budget is 0 and the
/// packet waits in its queue under slot 0; the lane then takes its buffers back at the
/// end of the pass. That must keep the packet: it is sent at the next pass, and nothing
/// looks at a slot the batch no longer has.
#[test]
fn a_quiet_lane_keeps_the_bulk_packet_that_woke_it() {
    let mut s = settings();
    s.drain = true;
    let mut w = Lanes::new(2, 2, 1472, s, FakeTun::default);
    w.establish();
    let f = flow(7002, true);
    w.a[1]
        .tun_mut()
        .input
        .push_back(f.read(1, 0, 0, &[1; 1200]));
    assert_eq!(until_b_wrote(&mut w, 1, 1, "the first packet").len(), 1);
    let busy = w.a[1].pool_bytes();
    let quiet_at = w.now + LANE_QUIET_MS + 1_000;
    while w.now < quiet_at {
        w.run(1, 500);
    }
    assert!(w.a[1].lane_stats().lanes_quiet >= 1, "the lane went quiet");
    assert!(w.a[1].pool_bytes() * 8 < busy);
    // A bulk packet (1,200 bytes: not a latency flow's) wakes it.
    w.a[1]
        .tun_mut()
        .input
        .push_back(f.read(2, 0, 0, &[2; 1200]));
    let got = until_b_wrote(&mut w, 1, 1, "the packet that woke it");
    assert_eq!(
        got.len(),
        1,
        "the packet that woke it goes: {:?}",
        w.a[1].lane_stats()
    );
    assert_eq!(w.a[1].pool_bytes(), busy, "and the pools are back");
}

/// Linux: the lanes that send share lane 0's default send buffer (`SendShare`): with 4
/// sending (each read from its TUN in the last 200 ms; setting the session up already
/// sends on some), each lane's sockets have a quarter of it (at least the floor); when 3 go
/// quiet for `SHARE_IDLE_MS`, the one still sending has the whole of it again. (Over
/// loopback the buffers never fill: this checks the share, not what it does under a
/// bottleneck, which needs a host with a shaper: the lanes-3 package.)
#[cfg(target_os = "linux")]
#[test]
fn the_lanes_that_send_share_one_send_buffer() {
    let n = 4;
    let mut w = Lanes::new(n, n, 1472, settings(), FakeTun::default);
    w.establish();
    let base = w.a[0].send_share_base();
    assert!(base > 0, "the share is on, with lane 0's default");
    let mut id = 0u16;
    for _ in 0..4 {
        for (l, lane) in w.a.iter_mut().enumerate() {
            id += 1;
            let f = flow(6000 + l as u16, true);
            lane.tun_mut().input.push_back(f.read(id, 0, 0, &[1; 200]));
        }
        w.run(1, 60);
    }
    let quarter = SendShare::share(base, 4);
    for (l, lane) in w.a.iter().enumerate() {
        assert_eq!(lane.send_buffer(), Some(quarter), "lane {l}, base {base}");
        assert_eq!(lane.lane_stats().send_share_max, 4, "lane {l}");
    }
    for _ in 0..10 {
        id += 1;
        let f = flow(6000, true);
        w.a[0]
            .tun_mut()
            .input
            .push_back(f.read(id, 0, 0, &[2; 200]));
        w.run(1, 60);
    }
    assert_eq!(w.a[0].send_buffer(), Some(base), "lane 0 alone: the whole");
    println!("send buffer: {base} for one lane, {quarter} each for four");
}

/// The ids of flow `port`'s packets that B's lanes wrote since the last look, lane 0's
/// first (within one step the order between lanes is not the test's to judge).
fn delivered(w: &mut ProxiedLanes<FakeTun>, port: u16, got: &mut Vec<u16>) {
    for lane in &mut w.b {
        for g in lane.tun_mut().take() {
            if port_of(&g) == port {
                got.push(u16::from_be_bytes([g[4], g[5]]));
            }
        }
    }
}

/// A probe request A sent on lane `l` while its forwarder was cut, kept with when: a
/// transport packet (type 6) with the probe flag (bit 2 of byte 1).
fn take_probes(w: &mut ProxiedLanes<FakeTun>, l: usize, into: &mut Vec<(u64, Vec<u8>)>) {
    let now = w.now;
    for p in w.proxies[l].kept.drain(..) {
        if p.len() > 1 && p[1] & 4 != 0 {
            into.push((now, p));
        }
    }
}

/// What a lane held while it had no path keeps its place in its flow (the 2-hour soaks'
/// reorder: a block of 32, the hold's size, delivered up to 2 s after newer packets).
/// Lane 1's flow loses every path; its packets are held. Lane 1's own path comes back
/// first: before job 20 its next packets went out at once while what it held waited for a
/// path on lane 0, the only lane the hold went out on, and arrived after them. Now what
/// lane 1 held goes first, on lane 1's path. Deterministic: the clock is the test's, and
/// each lane's path comes back when the test hands over a probe request that lane sent
/// while it was cut (held up on the way, under 3 s old, so its answer is taken).
#[test]
fn held_packets_go_first_when_their_lanes_path_comes_back_before_lane_0s() {
    let mut w = ProxiedLanes::new(2, 1472, settings(), FakeTun::default);
    w.establish();
    let port = 7001;
    let f = flow(port, true);
    let (mut id, mut got) = (0u16, Vec::new());
    // One packet of the flow on lane 1 every 70 ms (so the hold, 32 for 2 s, is never
    // full), B's deliveries looked at every 10 ms.
    let tick = |w: &mut ProxiedLanes<FakeTun>, id: &mut u16, got: &mut Vec<u16>| {
        w.a[1]
            .tun_mut()
            .input
            .push_back(f.read(*id, 0, 0, &[*id as u8; 200]));
        *id += 1;
        for _ in 0..7 {
            w.run(1, 10);
            delivered(w, port, got);
        }
    };
    for _ in 0..20 {
        tick(&mut w, &mut id, &mut got);
    }
    settle(&mut w, port, &mut got, "the 20 before the cut", |_, g| {
        g.len() >= 20
    });
    assert_eq!(got, (0..20).collect::<Vec<_>>(), "before the cut");
    let sent_before = got.len();
    // Both lanes' paths cut, until A has none it may send on (all in Probing).
    for p in &mut w.proxies {
        p.cut = true;
        p.keep_cut = true;
    }
    let mut probes: [Vec<(u64, Vec<u8>)>; 2] = [Vec::new(), Vec::new()];
    let cut_at = w.now;
    let usable = |w: &ProxiedLanes<FakeTun>| {
        w.a[0].paths_of(&w.b_id, w.now).iter().any(|v| {
            matches!(
                v.state,
                k5net_path::State::Validated | k5net_path::State::Suspect
            )
        })
    };
    while usable(&w) {
        assert!(
            w.now < cut_at + 14_000,
            "A still has a path 14 s after the cut: {:?}",
            w.a[0].paths_of(&w.b_id, w.now)
        );
        tick(&mut w, &mut id, &mut got);
        for (l, p) in probes.iter_mut().enumerate() {
            take_probes(&mut w, l, p);
        }
    }
    let probing_at = w.now;
    // Wait (held packets come and go meanwhile) until each lane has sent a request in
    // the last 2 s, so both can be answered, one after the other.
    let fresh = |p: &Vec<(u64, Vec<u8>)>, now: u64| p.last().is_some_and(|(t, _)| now - t < 2_000);
    while !(fresh(&probes[0], w.now) && fresh(&probes[1], w.now)) {
        assert!(
            w.now < probing_at + 20_000,
            "no two fresh requests: lane 0 at {:?}, lane 1 at {:?}, from {probing_at}",
            probes[0].last().map(|p| p.0),
            probes[1].last().map(|p| p.0)
        );
        tick(&mut w, &mut id, &mut got);
        for (l, p) in probes.iter_mut().enumerate() {
            take_probes(&mut w, l, p);
        }
    }
    let held_before = w.a[0].table_sizes().held;
    assert!(
        held_before > 0,
        "packets are held: {:?}",
        w.a[1].lane_stats()
    );
    assert_eq!(got.len(), sent_before, "nothing crossed the cut");
    // Lane 1's path comes back: its request handed over, its forwarder open again.
    w.proxies[1].cut = false;
    let r1 = probes[1].last().unwrap().1.clone();
    w.proxies[1].inject_to_b(&r1);
    let id_at_back = id;
    settle(&mut w, port, &mut got, "lane 1's path back", |w, _| {
        w.a_lane_ready(1)
    });
    assert!(w.a_lane_ready(1), "lane 1's path is back");
    assert!(!w.a_lane_ready(0), "lane 0's is not");
    // Four more packets on lane 1 (200 ms), then lane 0's path comes back too.
    for _ in 0..4 {
        tick(&mut w, &mut id, &mut got);
    }
    w.proxies[0].cut = false;
    take_probes(&mut w, 0, &mut probes[0]);
    let r0 = probes[0].last().unwrap().1.clone();
    w.proxies[0].inject_to_b(&r0);
    for _ in 0..20 {
        tick(&mut w, &mut id, &mut got);
    }
    // Lane 0's path back, and the last packet sent delivered.
    let last = id - 1;
    settle(
        &mut w,
        port,
        &mut got,
        "lane 0's path and the last packet",
        |w, g| w.a_lane_ready(0) && g.last() == Some(&last),
    );
    assert!(w.a_lane_ready(0), "lane 0's path is back");
    let after: Vec<u16> = got[sent_before..].to_vec();
    println!(
        "held {held_before} when lane 1's path came back (ids up to {id_at_back}); delivered after: {after:?}"
    );
    let late: Vec<(u16, u16)> = got
        .windows(2)
        .filter(|p| p[1] < p[0])
        .map(|p| (p[0], p[1]))
        .collect();
    assert!(
        late.is_empty(),
        "reordered, (newer, then older): {late:?}; delivered after the cut: {after:?}; A {:?} / {:?}",
        w.a[0].stats(),
        w.a[1].lane_stats()
    );
    // What was held when lane 1's path came back went first (all of it but what reached
    // `HOLD_MS` in the moment it took), and nothing after it was lost.
    let first = after.first().copied().expect("something after the cut");
    assert!(
        first < id_at_back && usize::from(id_at_back - first) + 2 >= held_before,
        "the held packets first: {after:?}, {held_before} held below {id_at_back}"
    );
    assert_eq!(
        after,
        (first..id).collect::<Vec<_>>(),
        "every packet from the oldest held on, in order"
    );
}

/// The kept slots of each of A's lanes: what waits in its queues and its batch.
fn kept(w: &Lanes<FakeTun>) -> Vec<usize> {
    w.a.iter()
        .map(|l| {
            let (lat, bulk) = l.queued_packets();
            lat + bulk + l.unsent()
        })
        .collect()
}

/// The lanes that send share one lane's bound on what waits in their queues while their
/// sockets are full (`Settings::bulk_share`, `SendShare`): with 4 lanes sending and every
/// socket full (`EAGAIN` made to order), each keeps at most a quarter of its 512 slots
/// waiting, dropping bulk from the head beyond it; with the share off each keeps up to
/// all of them. Under one bottleneck each of the 4 drains at a quarter of it, so the
/// quarter is what keeps a packet's wait behind its lane's backlog one lane's (the
/// host package shows the time; loopback has no bottleneck). When the sockets take
/// packets again each flow arrives in order.
#[test]
fn the_lanes_that_send_share_the_bound_on_their_queues() {
    const EAGAIN: i32 = libc_eagain();
    let mut out = Vec::new();
    for share in [true, false] {
        let mut s = settings();
        s.drain = true;
        s.bulk_share = share;
        let n = 4;
        let mut w = Lanes::new(n, n, 1472, s, FakeTun::default);
        w.establish();
        // Every lane sends (the share counts lanes that read in the last 200 ms).
        let mut id = vec![0u16; n];
        let feed = |w: &mut Lanes<FakeTun>, id: &mut [u16], per: usize| {
            for (l, lane) in w.a.iter_mut().enumerate() {
                let f = flow(6100 + l as u16, true);
                for _ in 0..per {
                    lane.tun_mut()
                        .input
                        .push_back(f.read(id[l], 0, 0, &[l as u8; 1000]));
                    id[l] += 1;
                }
            }
        };
        for _ in 0..6 {
            feed(&mut w, &mut id, 2);
            w.run(1, 60);
        }
        // Every socket full: what each lane keeps waiting.
        for lane in &mut w.a {
            lane.inject_send_errors(EAGAIN, 1_000_000);
        }
        let mut most = vec![0usize; n];
        for _ in 0..20 {
            feed(&mut w, &mut id, 100);
            w.run(1, 5);
            for (m, k) in most.iter_mut().zip(kept(&w)) {
                *m = (*m).max(k);
            }
        }
        let dropped: u64 = w.a.iter().map(|l| l.lane_stats().share_dropped).sum();
        let shared: u64 =
            w.a.iter()
                .map(|l| l.lane_stats().bulk_share_max)
                .max()
                .unwrap();
        println!(
            "bulk share {share}: the most each lane kept {most:?}; dropped for the share {dropped}; shared among {shared}"
        );
        if share {
            assert_eq!(shared, 4, "shared among the 4 lanes sending");
            assert!(
                most.iter().all(|&k| k <= 512 / 4 + 100),
                "each lane within its quarter (plus one pass's read): {most:?}"
            );
            assert!(dropped > 0);
        } else {
            assert_eq!(dropped, 0);
            assert!(
                most.iter().all(|&k| k > 300),
                "without the share each lane keeps far more: {most:?}"
            );
        }
        // The sockets take packets again: each flow arrives in order.
        for lane in &mut w.a {
            lane.inject_send_errors(EAGAIN, 0);
        }
        w.run(20, 5);
        let again = until_lanes_wrote(&mut w, &vec![1; n], "every lane delivers again");
        for (l, written) in again.iter().enumerate() {
            let ids: Vec<u16> = written
                .iter()
                .filter(|g| port_of(g) == 6100 + l as u16)
                .map(|g| u16::from_be_bytes([g[4], g[5]]))
                .collect();
            assert!(!ids.is_empty(), "lane {l} delivers again");
            assert!(
                ids.windows(2).all(|p| p[1] > p[0]),
                "lane {l}'s flow in order: {ids:?}"
            );
        }
        out.push(most);
    }
    println!("kept with the share {:?}, without {:?}", out[0], out[1]);
}

/// `EAGAIN` on this system.
const fn libc_eagain() -> i32 {
    if cfg!(target_os = "linux") { 11 } else { 35 }
}

/// Each lane's path confirms a size of its own (`spec/k5p-paths-v1.md` §8). Lane 1's
/// forwarder carries at most 1400 bytes, so its path stays at 1232 while lane 0's climbs to
/// 1472. A packet read on lane 1 that fits lane 0's path but not lane 1's is answered
/// with an ICMP "too big" (IPv6) on lane 1's TUN, as for any path too small for it. (Before,
/// the "too big" rule read lane 0's size; the packet was held, its route refused it as too
/// big for lane 1's path, and it was dropped from the hold, with every packet of the flow
/// after it: the 2-hour macOS soak's flow 143, silent for 90 s on a live path.)
#[test]
fn a_packet_too_big_for_its_lanes_path_is_answered_not_held() {
    let mut w = ProxiedLanes::new(2, 1472, settings(), FakeTun::default);
    w.proxies[1].max_len = 1400;
    w.establish();
    let size = |w: &ProxiedLanes<FakeTun>, lane: u8| {
        w.a[0]
            .paths_of(&w.b_id, w.now)
            .iter()
            .filter(|v| {
                v.lane == lane
                    && matches!(v.via, k5net_path::Via::Direct { .. })
                    && v.state == k5net_path::State::Validated
            })
            .map(|v| v.size)
            .max()
    };
    // Traffic on both lanes while the sizes are probed (§8: up the ladder, 3 tries each).
    let small = |w: &mut ProxiedLanes<FakeTun>, n: u16| {
        for (l, lane) in w.a.iter_mut().enumerate() {
            let f = flow(6200 + l as u16, true);
            lane.tun_mut().input.push_back(f.read(n, 0, 0, &[1; 100]));
        }
    };
    let mut n = 0u16;
    let until = w.now + 30_000;
    while !(size(&w, 0) == Some(1472) && w.now > 15_000) {
        assert!(
            w.now < until,
            "lane 0's path did not climb: {:?}",
            w.a[0].paths_of(&w.b_id, w.now)
        );
        small(&mut w, n);
        n = n.wrapping_add(1);
        w.run(5, 10);
    }
    let (s0, s1) = (size(&w, 0), size(&w, 1));
    println!("path sizes: lane 0 {s0:?}, lane 1 {s1:?}");
    assert!(
        s1.is_some_and(|s| s < 1408),
        "lane 1's path stays small: {s1:?}"
    );
    for l in w.a.iter_mut().chain(w.b.iter_mut()) {
        l.tun_mut().take();
    }
    let icmp0 = w.a[1].lane_stats().icmp_sent;
    let held0 = w.a[0].stats().held + w.a[1].lane_stats().held;
    // 1,350 bytes of IPv6: over lane 1's 1,280, under lane 0's 1,440.
    let mut f = Flow::new(true, false, true);
    f.sport = 6300;
    for k in 0..5u16 {
        let p = f.read(k, 0, 0, &[7; 1350 - 48]);
        assert_eq!(p.len() - k5net_io::VNET_HDR_LEN, 1350);
        w.a[1].tun_mut().input.push_back(p);
        w.run(5, 10);
    }
    let raw = w.a[1].tun_mut().take_raw();
    let icmp: Vec<&Vec<u8>> = raw
        .iter()
        .filter(|p| p.len() > 41 && p[0] >> 4 == 6 && p[6] == 58 && p[40] == 2)
        .collect();
    let s = w.a[1].lane_stats();
    assert!(
        !icmp.is_empty() && s.icmp_sent > icmp0,
        "an ICMPv6 'too big' on lane 1's TUN: {} written, stats {s:?}",
        raw.len()
    );
    let mtu = u32::from_be_bytes(icmp[0][44..48].try_into().unwrap());
    assert!(mtu < 1350, "the size it gives fits lane 1's path: {mtu}");
    assert_eq!(
        w.a[0].stats().held + w.a[1].lane_stats().held,
        held0,
        "nothing was held for it"
    );
    assert_eq!(w.a[0].stats().held_too_big, 0);
}
