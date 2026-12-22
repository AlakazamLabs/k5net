//! What the data loop allocates in steady state, counted by a global allocator.
//!
//! The loop's own buffers are made when it is: the TUN read, the slots, the receive
//! batch, the hold queues. k5-p seals each packet in the loop's slot
//! (`Endpoint::seal_ip_in_place`), opens each one in the datagram's buffer
//! (`Endpoint::datagram_in_place`, with one reused `Output`), and answers its deadline
//! query without a vector. So this test counts every allocation over 100 rounds of
//! traffic both ways and requires the total to be zero.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, IoSlice};
use std::time::{Duration, Instant};

use common::*;
use k5net_daemon::dataplane::{Settings, Stats};
use k5net_io::{PacketSink, PacketSource};

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call is passed to `System` unchanged; the counter is a thread-local
// `Cell` that is only read and incremented (and `try_with` never panics during thread
// teardown).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocations() -> u64 {
    COUNT.with(Cell::get)
}

/// Hands out the same reads, `per_round` a round, and counts what is written, without
/// allocating.
struct CycleTun {
    reads: Vec<Vec<u8>>,
    next: usize,
    per_round: usize,
    given: usize,
    writes: u64,
    bytes: u64,
}

impl CycleTun {
    fn new(reads: Vec<Vec<u8>>) -> CycleTun {
        CycleTun {
            per_round: 0,
            reads,
            next: 0,
            given: 0,
            writes: 0,
            bytes: 0,
        }
    }
}

impl PacketSource for CycleTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.given == self.per_round {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let p = &self.reads[self.next];
        self.next = (self.next + 1) % self.reads.len();
        self.given += 1;
        buf[..p.len()].copy_from_slice(p);
        Ok(p.len())
    }
}

impl PacketSink for CycleTun {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let n: usize = parts.iter().map(|p| p.len()).sum();
        self.writes += 1;
        self.bytes += n as u64;
        Ok(n)
    }
}

/// One round: each side reads its three super-packets, and two passes carry them over.
/// Rounds until the start-up is over (`steady_state` says why): `quiet` rounds in a row,
/// each with a pause for late datagrams, in which no loop sent or received a probe or
/// held a packet or a control frame. Fails loudly after 300 rounds.
fn until_quiet<W>(w: &mut W, round: impl Fn(&mut W), stats: impl Fn(&W) -> Vec<Stats>) {
    let key = |s: &Stats| (s.probes_in, s.probes_out, s.held, s.control_waited);
    let mut calm = 0;
    for _ in 0..300 {
        let before: Vec<_> = stats(w).iter().map(key).collect();
        round(w);
        std::thread::sleep(Duration::from_millis(2));
        let after: Vec<_> = stats(w).iter().map(key).collect();
        calm = if before == after { calm + 1 } else { 0 };
        if calm == 3 {
            return;
        }
    }
    panic!("the loops never settled in 300 rounds");
}

/// Lets what is still on its way arrive, with nothing more read from the TUNs: steps until
/// what each side sealed since `base` the other opened, at most a second (macOS loopback
/// hands a datagram over a moment after it is sent), then gives back `per_round` reads a
/// round.
fn settle(w: &mut World<CycleTun>, base: (Stats, Stats), per_round: usize) {
    for side in [&mut w.a, &mut w.b] {
        side.tun_mut().per_round = 0;
        side.tun_mut().given = 0;
    }
    let behind = |w: &World<CycleTun>| {
        let (a, b) = (w.a.stats(), w.b.stats());
        a.sealed - base.0.sealed > b.opened - base.1.opened
            || b.sealed - base.1.sealed > a.opened - base.0.opened
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    while behind(w) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
        w.step();
    }
    for side in [&mut w.a, &mut w.b] {
        side.tun_mut().per_round = per_round;
    }
}

fn round(w: &mut World<CycleTun>) {
    for side in [&mut w.a, &mut w.b] {
        side.tun_mut().per_round = 3;
        side.tun_mut().given = 0;
    }
    w.step();
    w.step();
}

#[test]
fn the_steady_state_allocates_nothing() {
    steady_state(Settings::new(NETWORK, k5net_io::GroConfig::ALL), false);
}

/// The same with the access rules given (`spec/k5net-policy-v1.md` §3): every packet goes
/// through the sender's check and the receiver's, against the flow table, and nothing
/// allocates (the flows' entries are made in the warm-up).
#[test]
fn the_steady_state_allocates_nothing_with_the_access_rules() {
    steady_state(Settings::new(NETWORK, k5net_io::GroConfig::ALL), true);
}

/// The same with the TUN kept drained into the lane's own queue (`Settings::drain`):
/// the batch's slots are kept and moved, the queues' handles renamed, and nothing
/// allocates.
#[test]
fn the_steady_state_allocates_nothing_with_the_tun_drained() {
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.drain = true;
    steady_state(s, false);
}

/// The control plane's rules, as a node gives them (`Plane::policy`): any member to any
/// member on every port, the two machines with their inner addresses.
fn give_rules(w: &World<CycleTun>) {
    use k5net_daemon::node::run::Plane;
    use k5net_daemon::node::{Party, PolicyMember, Rule};
    let octets = |a: std::net::IpAddr| match a {
        std::net::IpAddr::V4(x) => x.octets().to_vec(),
        std::net::IpAddr::V6(x) => x.octets().to_vec(),
    };
    let member = |peer: [u8; 16], at_a: bool| PolicyMember {
        peer,
        name: [0; 32],
        role: 2,
        v4: octets(inner_of(at_a, false)).try_into().unwrap(),
        v6: octets(inner_of(at_a, true)).try_into().unwrap(),
        suspended: false,
    };
    let rules = [Rule {
        from: Party::Any,
        to: Party::Any,
        proto: 0,
        port_lo: 0,
        port_hi: 65535,
    }];
    let members = [member(w.a_id, true), member(w.b_id, false)];
    for side in [&w.a, &w.b] {
        side.observer().policy(&rules, &members, w.now);
    }
}

fn steady_state(settings: Settings, rules: bool) {
    let reads = |a_to_b: bool| {
        let udp = Flow::new(false, false, a_to_b);
        let tcp6 = Flow::new(true, true, a_to_b);
        vec![
            udp.read(1, 0, 0, &[1; 200]),
            tcp6.super_packet(1, 1, ACK, &[2; 10 * 1300], 1300),
            udp.read(2, 0, 0, &[3; 1000]),
        ]
    };
    let mut w = World::new(
        CycleTun::new(reads(true)),
        CycleTun::new(reads(false)),
        1472,
        settings,
    );
    if rules {
        give_rules(&w);
    }
    w.establish();
    // Two passes a round, counted: no extra passes to wait for loopback (see below).
    w.sync = false;
    let (s0a, s0b) = (w.a.stats(), w.b.stats());
    // Warm up: let the sockets' and the coalescer's first rounds settle.
    for _ in 0..5 {
        round(&mut w);
    }
    // Then wait for the start-up to be over: three rounds in a row with no probe or
    // path-manager frame either way, nothing held, and every packet sealed opened (late
    // ones let arrive). The window must not start while a just-made session's path
    // validation and candidate exchange are still crossing: on macOS, after a first
    // contact from both sides at once (one side waits 1.5 s), they were, and
    // their probes (k5-p hands each over in a vector of its own) and frames (the path
    // manager's timers) allocated in the window: 575 to 9876 allocations, about one run
    // in a hundred. Probes and frames allocate by design (module documentation of
    // `dataplane`); the steady state is what this test measures.
    let mut calm = 0;
    let mut rounds = 0;
    while calm < 3 && rounds < 300 {
        rounds += 1;
        let (pa, pb) = (w.a.stats(), w.b.stats());
        round(&mut w);
        settle(&mut w, (pa, pb), 3);
        let (qa, qb) = (w.a.stats(), w.b.stats());
        let quiet = [(pa, qa), (pb, qb)].iter().all(|(p, q)| {
            q.probes_in == p.probes_in
                && q.probes_out == p.probes_out
                && q.held == p.held
                && q.control_waited == p.control_waited
        }) && qa.sealed - pa.sealed == qb.opened - pb.opened
            && qb.sealed - pb.sealed == qa.opened - pa.opened;
        calm = if quiet { calm + 1 } else { 0 };
    }
    assert!(
        calm >= 3,
        "the loops never settled in {rounds} rounds: {:?} {:?}",
        w.a.stats(),
        w.b.stats()
    );
    let (sa, sb) = (w.a.stats(), w.b.stats());
    // The path manager's deadline, asked afresh: what the loop does in a pass after a
    // packet that may move a deadline (a path out of Suspect, traffic starting). On
    // macOS loopback hands datagrams over late, so a round's packets can arrive in the
    // next one and make a pass ask it; it built the candidate lists into new vectors
    // each time (seen: 5 and 9034 allocations in a window). It allocates nothing now.
    let now = w.now;
    let before = allocations();
    for _ in 0..100 {
        let _ = w.a.path_manager().next_deadline(now);
        let _ = w.b.path_manager().next_deadline(now);
    }
    assert_eq!(
        allocations() - before,
        0,
        "the path manager's next_deadline allocates nothing"
    );
    let before = allocations();
    for _ in 0..100 {
        round(&mut w);
    }
    let spent = allocations() - before;
    let (ea, eb) = (w.a.stats(), w.b.stats());
    let sealed = (ea.sealed - sa.sealed) + (eb.sealed - sb.sealed);
    let opened = (ea.opened - sa.opened) + (eb.opened - sb.opened);
    assert_eq!(sealed, 2 * 100 * 12, "12 packets a round each way");
    println!("allocations in 100 rounds: {spent}; sealed {sealed}, opened {opened}");
    assert_eq!(
        spent, 0,
        "the steady state allocates nothing: not the loop, and not k5-p"
    );
    assert!(w.b.tun_mut().writes > 0 && w.a.tun_mut().bytes > 0);
    // Nothing sealed is lost. On macOS loopback hands a datagram over a moment after it is
    // sent (on Linux, at once), so the last round's packets may still be on their way when
    // the window closes: they are let arrive here, outside it, with nothing more read.
    for side in [&mut w.a, &mut w.b] {
        side.tun_mut().per_round = 0;
        side.tun_mut().given = 0;
    }
    let total = |w: &World<CycleTun>| {
        let (a, b) = (w.a.stats(), w.b.stats());
        (
            a.sealed + b.sealed - s0a.sealed - s0b.sealed,
            a.opened + b.opened - s0a.opened - s0b.opened,
        )
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while total(&w).1 < total(&w).0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
        w.step();
    }
    let (sealed, opened) = total(&w);
    assert_eq!(opened, sealed, "everything sealed was opened");
    if rules {
        // Checked both ways, and nothing refused.
        for side in [&w.a, &w.b] {
            let v = side.observer().policy_view();
            let st = side.stats();
            assert!(v.on && v.given, "the rules are in force");
            assert!(v.flows >= 4, "the flows' entries: {}", v.flows);
            assert_eq!((st.policy_out_dropped, st.policy_in_dropped), (0, 0));
            assert!(v.refusals.is_empty(), "{:?}", v.refusals);
        }
    }
}

/// The same with three lanes a machine, every lane carrying its own flows both ways: no
/// lane allocates in steady state, and nothing in the part they share does.
#[test]
fn the_steady_state_allocates_nothing_on_any_lane() {
    let n = 3;
    let reads = |a_to_b: bool, lane: u16| {
        let mut udp = Flow::new(false, false, a_to_b);
        udp.sport = 41000 + lane;
        let mut tcp6 = Flow::new(true, true, a_to_b);
        tcp6.sport = 42000 + lane;
        vec![
            udp.read(1, 0, 0, &[1; 200]),
            tcp6.super_packet(1, 1, ACK, &[2; 10 * 1300], 1300),
            udp.read(2, 0, 0, &[3; 1000]),
        ]
    };
    // Lanes::new asks for A's lane 0, B's lane 0, then A's other lanes, then B's.
    let mut made = 0u16;
    let mut w = Lanes::new(
        n,
        n,
        1472,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
        || {
            let (a, lane) = match made {
                0 => (true, 0),
                1 => (false, 0),
                k if usize::from(k) < n + 1 => (true, k - 1),
                k => (false, k - n as u16),
            };
            made += 1;
            CycleTun::new(reads(a, lane))
        },
    );
    w.establish_with(|t, _, _| {
        t.per_round = 1;
        t.given = 0;
    });
    let round = |w: &mut Lanes<CycleTun>| {
        for l in w.a.iter_mut().chain(w.b.iter_mut()) {
            l.tun_mut().per_round = 3;
            l.tun_mut().given = 0;
        }
        w.step();
        w.step();
    };
    for _ in 0..5 {
        round(&mut w);
    }
    until_quiet(&mut w, round, |w: &Lanes<CycleTun>| {
        w.a.iter().chain(w.b.iter()).map(|l| l.stats()).collect()
    });
    let sealed0: u64 =
        w.a.iter()
            .chain(w.b.iter())
            .map(|l| l.lane_stats().sealed)
            .sum();
    let before = allocations();
    for _ in 0..100 {
        round(&mut w);
    }
    let spent = allocations() - before;
    let sealed: u64 =
        w.a.iter()
            .chain(w.b.iter())
            .map(|l| l.lane_stats().sealed)
            .sum();
    let per_lane: Vec<u64> =
        w.a.iter()
            .chain(w.b.iter())
            .map(|l| l.lane_stats().sealed)
            .collect();
    println!(
        "allocations in 100 rounds on {n} lanes a machine: {spent}; sealed {} (per lane, \
         from before: {per_lane:?})",
        sealed - sealed0
    );
    assert_eq!(
        sealed - sealed0,
        2 * n as u64 * 100 * 12,
        "12 packets a round, each lane, each way"
    );
    assert_eq!(spent, 0, "no lane allocates in steady state");
}

/// The same as the daemon runs the loop with metrics on: each TUN behind the `ping`
/// echo (idle, as it is between pings), and a metrics endpoint on localhost rendering
/// both loops' snapshots (through their observers, under the shared lock) while a
/// client scrapes it as fast as it answers, all through the counted rounds. The loops'
/// thread still allocates nothing (the endpoint's thread allocates for its own text,
/// and is not this thread).
#[test]
fn the_steady_state_allocates_nothing_with_metrics_on() {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use k5net_daemon::http::MetricsServer;
    use k5net_daemon::metrics::{LaneSnap, Snapshot, render};
    use k5net_daemon::tap::{Echo, Tap};

    let reads = |a_to_b: bool| {
        let udp = Flow::new(false, false, a_to_b);
        let tcp6 = Flow::new(true, true, a_to_b);
        vec![
            udp.read(1, 0, 0, &[1; 200]),
            tcp6.super_packet(1, 1, ACK, &[2; 10 * 1300], 1300),
            udp.read(2, 0, 0, &[3; 1000]),
        ]
    };
    let (ea, eb) = (Echo::new(), Echo::new());
    let mut w = World::new(
        Tap::new(CycleTun::new(reads(true)), ea),
        Tap::new(CycleTun::new(reads(false)), eb),
        1472,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
    );
    w.establish();
    w.sync = false;
    let (oa, ob) = (w.a.observer(), w.b.observer());
    let t0 = Instant::now();
    let server = MetricsServer::bind("127.0.0.1:0".parse().unwrap(), move || {
        let now = t0.elapsed().as_millis() as u64;
        let mut t = render(&Snapshot::read(&oa, &[LaneSnap::default()], now));
        t.push_str(&render(&Snapshot::read(&ob, &[LaneSnap::default()], now)));
        t
    })
    .unwrap();
    let addr = server.addr();
    let stop = Arc::new(AtomicBool::new(false));
    let scrapes = Arc::new(AtomicU64::new(0));
    let (s2, n2) = (stop.clone(), scrapes.clone());
    let scraper = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            let mut c = std::net::TcpStream::connect(addr).unwrap();
            c.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
            let mut s = String::new();
            c.read_to_string(&mut s).unwrap();
            assert!(
                s.starts_with("HTTP/1.1 200") && s.contains("k5net_sealed_total"),
                "{s}"
            );
            n2.fetch_add(1, Ordering::Relaxed);
        }
    });
    let round = |w: &mut World<Tap<CycleTun>>| {
        for side in [&mut w.a, &mut w.b] {
            side.tun_mut().inner_mut().per_round = 3;
            side.tun_mut().inner_mut().given = 0;
        }
        w.step();
        w.step();
    };
    for _ in 0..5 {
        round(&mut w);
    }
    until_quiet(&mut w, round, |w: &World<Tap<CycleTun>>| {
        vec![w.a.stats(), w.b.stats()]
    });
    // Let the scraper get going before the window opens.
    while scrapes.load(Ordering::Relaxed) < 3 {
        std::thread::sleep(Duration::from_millis(1));
    }
    let (sa, sb) = (w.a.stats(), w.b.stats());
    let scraped0 = scrapes.load(Ordering::Relaxed);
    let before = allocations();
    for _ in 0..100 {
        round(&mut w);
    }
    let spent = allocations() - before;
    let scraped = scrapes.load(Ordering::Relaxed) - scraped0;
    stop.store(true, Ordering::Relaxed);
    scraper.join().unwrap();
    let (fa, fb) = (w.a.stats(), w.b.stats());
    let sealed = (fa.sealed - sa.sealed) + (fb.sealed - sb.sealed);
    println!(
        "with metrics on: allocations in 100 rounds: {spent}; sealed {sealed}; scrapes during \
         them {scraped}"
    );
    assert_eq!(sealed, 2 * 100 * 12, "12 packets a round each way");
    assert!(scraped > 0, "the endpoint was scraped during the rounds");
    assert_eq!(spent, 0, "the loop allocates nothing with metrics on");
}

/// The same with helper threads (`Settings::helpers`, elephant splitting) splitting every
/// batch: one TCP flow fills each batch (2 reads of 46 segments into 92 slots a pass; 1100
/// bytes a segment, so they fit the path before its size is probed up), so
/// after 8 full batches the lane splits each one over its 3 helpers, sealing from blocks
/// of counters. The loop's thread allocates nothing in steady state (the helpers' own
/// threads are counted by `k5net_io`'s `tests/lend.rs` and `tests/elephant.rs`, which
/// count every thread: nothing either).
#[test]
fn the_steady_state_allocates_nothing_with_helpers_splitting() {
    let tcp = Flow::new(false, true, true);
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.tx_slots = 92;
    s.helpers = 3;
    let mut w = World::new(
        CycleTun::new(vec![tcp.super_packet(1, 1, ACK, &[2; 46 * 1100], 1100)]),
        CycleTun::new(vec![
            Flow::new(false, false, false).read(1, 0, 0, &[1; 100]),
        ]),
        1472,
        s,
    );
    w.establish();
    w.sync = false;
    let round = |w: &mut World<CycleTun>| {
        w.a.tun_mut().per_round = 2;
        w.a.tun_mut().given = 0;
        w.b.tun_mut().per_round = 0;
        w.b.tun_mut().given = 0;
        w.step();
    };
    for _ in 0..20 {
        round(&mut w);
    }
    until_quiet(&mut w, round, |w: &World<CycleTun>| {
        vec![w.a.stats(), w.b.stats()]
    });
    let s0 = w.a.stats();
    assert!(s0.split_batches > 0, "the lane split its batches: {s0:?}");
    let before = allocations();
    for _ in 0..100 {
        round(&mut w);
    }
    let spent = allocations() - before;
    let s1 = w.a.stats();
    println!(
        "with helpers: allocations in 100 rounds: {spent}; sealed {}, by helpers {}, split \
         batches {}, blocks {} (at most {} out), burned {}",
        s1.sealed - s0.sealed,
        s1.helper_sealed - s0.helper_sealed,
        s1.split_batches - s0.split_batches,
        s1.blocks - s0.blocks,
        s1.blocks_max_out,
        s1.burned
    );
    assert_eq!(s1.sealed - s0.sealed, 100 * 92, "92 packets a round");
    assert_eq!(
        s1.split_batches - s0.split_batches,
        100,
        "every batch split"
    );
    assert_eq!(
        s1.helper_sealed - s0.helper_sealed,
        100 * 69,
        "3 helpers of 4 sealers, 23 packets each"
    );
    assert!(s1.blocks_max_out <= 4, "at most 4 blocks of a lane out");
    assert_eq!(s1.burned, 0);
    assert_eq!(spent, 0, "the loop's thread allocates nothing with helpers");
}

/// The lane records' marks (`spec/k5p-paths-v1.md` §7.3, draft 14) allocate nothing once
/// a lane has its clock: the replay window taking packets (and freezing the marks it
/// moves past), a mark every 50 ms, and a report's `settled` read from the marks, as
/// the data loop does them (`lanerec::Clocks`, K5P's `ReplayWindow::mark` and `marks`).
/// The loop's steady-state window above runs at one instant, so it never reaches a
/// mark; this does, at 100,000 packets a second for 2 seconds.
#[test]
fn marking_a_lane_allocates_nothing() {
    use k5net_daemon::lanerec::Clocks;
    use k5p::lane::ReplayWindow;
    let mut w = ReplayWindow::new();
    let mut clocks = Clocks::new();
    // The clock's entry for the lane is made at its first mark (off the packet path).
    assert!(w.accept(0));
    clocks.marked_all(0);
    clocks.marked(1, 0, w.mark(), w.accepted(None).total, 0);
    let before = allocations();
    let mut c = 1u64;
    let mut records = 0;
    for t in 1..=2_000u64 {
        for _ in 0..100 {
            assert!(w.accept(c));
            c += 1;
        }
        if clocks.due(t) {
            clocks.marked_all(t);
            let total = w.accepted(None).total;
            clocks.marked(1, 0, w.mark(), total, t);
        }
        if t % 500 == 250 && clocks.settled(1, 0, &w.marks(), t).is_some() {
            records += 1;
        }
    }
    let spent = allocations() - before;
    println!("marks: {spent} allocations over 200,000 packets; {records} records");
    assert_eq!(records, 4);
    assert_eq!(spent, 0, "marking allocates nothing");
}
