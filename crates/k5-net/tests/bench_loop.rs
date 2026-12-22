//! The data loop's benchmark harness: two loops in one process, each on a thread of its
//! own running [`Dataplane::run`] (the daemon's own loop, poll(2) waits included), each
//! over an in-memory TUN that makes and absorbs TCP traffic as fast as the loop takes
//! it, with real UDP on loopback between them. A program of its own (no test harness),
//! built with `dev-static-peers` (peers come from the static stand-ins) by
//! `scripts/bench-loop.sh`, and without it for `--relay` (below). Not run by the gate,
//! which only lints it.
//!
//! **The TUN stand-in.** Each flow is a TCP connection's packets as a TUN with TSO hands
//! them over: one super-packet of `--segs` segments of the path's full size per read
//! (`--plain`: one packet per read, a TUN without offloads). A flow may have at most
//! `--window` bytes in flight (sent and not yet written to the far TUN), so the sender
//! waits, in poll(2), on a wake socket the far loop's thread signals as it delivers,
//! as a real TUN waits for TCP. The far TUN answers each write with one pure ACK (a
//! coalesced write of many segments too, as Linux's GRO-fed TCP does), which its own
//! loop carries back. A gap in a flow's sequence numbers is loss: counted, and its bytes
//! leave the window, as a retransmission would make them do. A stall of 200 ms with the
//! window closed starts it over (counted).
//!
//! **What it reports, per loop and over the measured interval only** (each loop's thread
//! takes its own snapshots at the start and end, so a rate is over that thread's own
//! interval): inner Gb/s and packets a second delivered to its TUN, and sent; the loop
//! thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`) as a share of one core; packets per
//! system call (UDP sends and receives, TUN reads and writes); allocations on the loop
//! thread; and, with `--timing`, nanoseconds per packet in each stage
//! (`dataplane::Stages`). On Linux, the kernel's UDP counters (`/proc/net/snmp`) over the
//! run: buffer overflows on receive and send.
//!
//! **Build and run (a compute job, never on a Mac):**
//!
//! ```text
//! cargo test --locked -p k5-net --features dev-static-peers --profile bench-loop \
//!     --test bench_loop -- --seconds 10 --flows 1
//! ```
//!
//! The `bench-loop` profile (workspace `Cargo.toml`) is the release profile (fat LTO, one
//! codegen unit, opt-level 3) with debug assertions off in every crate but `k5-net`
//! itself, which `dev-static-peers` requires to have them (its `debug_assert!`s are two
//! checks a pass). `--profile host-test` measures with them on everywhere, as the first
//! light did.
//!
//! Options: `--seconds N` (10), `--warmup N` (2), `--flows N` (1; flows from a to b),
//! `--both` (as many flows back from b to a), `--segs N` (46 segments a read), `--plain`,
//! `--window BYTES` (4 MiB a flow), `--path N` (1472: the path size each loop climbs to,
//! and the inner packets fill it), `--timing`, `--label TEXT`, `--slots N` (512),
//! `--max-segments N` (128), `--sndbuf BYTES` (the sockets' send buffer; the system's
//! default if not given), `--rcvbuf BYTES` (4 MiB, `dataplane::RECV_BUFFER`; 0: the
//! system's default), `--chacha` (suite 2 rather than the CPU's preferred suite),
//! `--drain` (the TUN kept drained into the loop's own queue, `Settings::drain`),
//! `--echo` (the latency echo, below), `--lanes N` (1), `--helpers N` (0: helper threads
//! a lane, `Settings::helpers`; their own allocations are not on a loop thread, and not
//! counted), `--rx-helpers N` (the receiving loop b's, if not the same: so the sender
//! alone has them), `--provider NAME`, `--relay` (below), `--policy` (the direct case's
//! loops are given the control plane's rules, every port allowed, so every packet goes
//! through the access rules' checks both ways; a `dev-static-peers` build checks nothing
//! without them, and the relayed case always has them).
//!
//! **Relayed** (`--relay`, job 30). The same two loops, as members, and a third, a hub
//! (`Settings::hub`), each given its peers by the control plane's effects as
//! `tests/relay.rs` does (`Admit`, `Policy`, `Ready`). The direct path between the members
//! is blocked: each sends what it would send to the other's address to a socket nobody
//! reads. So every packet between them goes through the hub in an envelope (relay §1),
//! and the hub's loop forwards it (relay §4). The members' paths climb to `--path` (their
//! ceiling); the hub's to 8944, so its figure (relay §5) is not what limits the relayed
//! path. The members wait until the relayed path is Validated at the full size, as the
//! direct case waits for its direct path. The hub's own loop is reported too (`loop=h`).
//! **The hub's bucket** (relay §6: per path set and direction, 100 Mbit/s and 2 MB deep
//! by default) bounds what one pair gets through a hub, so by default a relayed case
//! measures that limit; `--hub-rate MBIT` sets it, to measure the data path beyond it.
//! `--hub-copy`: the hub forwards by a copy through its outbox, one send a datagram, as
//! before job 31 (`Settings::hub_forward_copy`), for a before figure from the same build;
//! by default it forwards from its receive batch in GSO runs. `--grant-early`: a starts
//! its handshake toward b as soon as its path to the hub is ready, so the grant carries
//! 1232 and the relayed path climbs by its own probes after `RELAY_SIZE`.
//! One lane only (a relayed path has one by default). `--hub`: the same three
//! loops with the direct path open, so the members talk on it: the direct figure from the
//! same set-up and build. **Built without
//! `dev-static-peers`:** the feature gives every peer a stand-in relayed path in place of a
//! hub's, and a member's sessions with a real hub stay limited (`tests/relay.rs` fails the
//! same way with it), so `--relay` refuses to run in such a build. For a like-for-like
//! direct figure, run the direct case from the same build.
//!
//! ```text
//! cargo build --locked -p k5-net --profile bench-loop --test bench_loop
//! ```
//!
//! **The receiving side's stages** (`--timing`, job 21): `rx_lane_wait` (waiting for a
//! receiving handle's lane lock), `rx_aead` (inside `RxGuard::open_in_place`: the AEAD
//! and the replay window, under that lock), `rx_lane_hold` (the lane lock held), all
//! three part of `open`; and `rx_core_hold` (the shared lock held while receiving).
//! With `recv` (the socket read) and `write` (the TUN write) they say where b's thread
//! spends its time.
//!
//! **The latency echo** (`--echo`). a's lane 0 TUN hands over a 64-byte UDP datagram to
//! b every 10 ms from when the bulk starts, each with its own number; b's TUN answers
//! each one it is written with a reply of the same number, ahead of its ACKs. Every
//! number is marked where it got to (sent by a, written to b, written back to a), so a
//! lost echo is placed: on the way there or on the way back. The `ECHO` line gives the
//! counts, the numbers lost each way, and the round trip's p50 and p99 (in the loops,
//! with no kernel queue in front of the TUN: this harness's TUN has none).

mod common;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod bench {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::io::{self, IoSlice};
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::common::{ACK, Flow, NETWORK, inner_of, path_addr};
    use k5net_daemon::Peer;
    use k5net_daemon::dataplane::{Dataplane, Settings, Stages, Stats};
    use k5net_daemon::keyfile::NodeKey;
    use k5net_daemon::random::OsEntropy;
    use k5net_io::batch::TxStats;
    use k5net_io::{PacketSink, PacketSource, VNET_HDR_LEN};
    use k5p::session::{Kind, Slot};
    use k5p_crypto::RustCrypto;

    #[cfg(target_os = "linux")]
    use k5net_io::linux::{UdpStats, thread_cpu_time};
    #[cfg(target_os = "macos")]
    use k5net_io::macos::{UdpStats, thread_cpu_time};

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    struct Counting;

    // SAFETY: every call is passed to `System` unchanged; the counter is a thread-local
    // `Cell` that is only read and incremented (and `try_with` never panics during
    // thread teardown).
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

    /// The options.
    #[derive(Clone, Debug)]
    pub struct Opts {
        pub seconds: u64,
        pub warmup: u64,
        pub flows: usize,
        pub both: bool,
        pub segs: usize,
        pub plain: bool,
        pub window: u64,
        pub path: usize,
        pub timing: bool,
        pub label: String,
        pub slots: usize,
        pub max_segments: usize,
        pub sndbuf: Option<usize>,
        pub rcvbuf: Option<usize>,
        pub chacha: bool,
        pub drain: bool,
        pub echo: bool,
        pub lanes: usize,
        /// Helper threads per lane (elephant splitting, `Settings::helpers`).
        pub helpers: u8,
        /// The receiving loop b's helper threads, if not `helpers` (`--rx-helpers`): so the
        /// sender alone may have them.
        pub rx_helpers: Option<u8>,
        /// The cipher provider by name; none, the one the machine chooses.
        pub provider: Option<String>,
        /// The members talk through a hub, the direct path blocked (`--relay`).
        pub relay: bool,
        /// The members and a hub as with `--relay`, the direct path open, so the members
        /// talk on it (`--hub`): the direct figure from the same set-up and build.
        pub hub: bool,
        /// The members' path ceiling with `--relay` (`--relay-ceiling`; `--path` if not
        /// given).
        pub relay_ceiling: Option<usize>,
        /// The hub's bucket per path set and direction, in Mbit/s (`--hub-rate`; relay
        /// §6's default, 100, if not given). Depth stays 2 MB.
        pub hub_rate: Option<u64>,
        /// a starts its handshake toward b as soon as its path to the hub is ready, not
        /// 3 s later (`--grant-early`): the grant then carries the hub's figure before its
        /// size probes have climbed, 1232, and the relayed path climbs by its own probes
        /// after `RELAY_SIZE` (relay §5).
        pub grant_early: bool,
        /// The hub forwards by a copy through its outbox, one send a datagram, as before
        /// job 31 (`--hub-copy`, `Settings::hub_forward_copy`): the before figure from the
        /// same build.
        pub hub_copy: bool,
        /// The direct case's loops are given the control plane's rules (`--policy`): every
        /// member to every member, TCP and UDP on every port and ICMP echo, so each packet
        /// goes through the access rules' checks both ways (`spec/k5net-policy-v1.md` §3)
        /// and passes. Without it a `dev-static-peers` build checks nothing (static peers
        /// have no rules); the relayed case always has the rules.
        pub policy: bool,
    }

    impl Opts {
        pub fn parse() -> Opts {
            let mut o = Opts {
                seconds: 10,
                warmup: 2,
                flows: 1,
                both: false,
                segs: 46,
                plain: false,
                window: 4 << 20,
                path: 1472,
                timing: false,
                label: String::from("run"),
                slots: 512,
                max_segments: 128,
                sndbuf: None,
                rcvbuf: Some(k5net_daemon::dataplane::RECV_BUFFER),
                chacha: false,
                drain: false,
                echo: false,
                lanes: 1,
                helpers: 0,
                rx_helpers: None,
                provider: None,
                relay: false,
                hub: false,
                relay_ceiling: None,
                hub_rate: None,
                grant_early: false,
                hub_copy: false,
                policy: false,
            };
            let mut args = std::env::args().skip(1);
            while let Some(a) = args.next() {
                let mut val = || {
                    args.next()
                        .unwrap_or_else(|| panic!("{a} needs a value"))
                        .parse::<u64>()
                        .unwrap_or_else(|e| panic!("{a}: {e}"))
                };
                match a.as_str() {
                    "--seconds" => o.seconds = val(),
                    "--warmup" => o.warmup = val(),
                    "--flows" => o.flows = val() as usize,
                    "--segs" => o.segs = val() as usize,
                    "--window" => o.window = val(),
                    "--path" => o.path = val() as usize,
                    "--slots" => o.slots = val() as usize,
                    "--max-segments" => o.max_segments = val() as usize,
                    "--sndbuf" => o.sndbuf = Some(val() as usize),
                    "--rcvbuf" => o.rcvbuf = Some(val() as usize).filter(|n| *n > 0),
                    "--chacha" => o.chacha = true,
                    "--drain" => o.drain = true,
                    "--echo" => o.echo = true,
                    "--lanes" => o.lanes = val() as usize,
                    "--helpers" => o.helpers = val() as u8,
                    "--rx-helpers" => o.rx_helpers = Some(val() as u8),
                    "--both" => o.both = true,
                    "--plain" => o.plain = true,
                    "--relay" => o.relay = true,
                    "--hub" => o.hub = true,
                    "--relay-ceiling" => o.relay_ceiling = Some(val() as usize),
                    "--hub-rate" => o.hub_rate = Some(val()),
                    "--grant-early" => o.grant_early = true,
                    "--hub-copy" => o.hub_copy = true,
                    "--policy" => o.policy = true,
                    "--timing" => o.timing = true,
                    "--label" => o.label = args.next().expect("--label needs a value"),
                    "--provider" => {
                        o.provider = Some(args.next().expect("--provider needs a value"));
                    }
                    // What the test runner passes to every test binary.
                    "--nocapture" | "--quiet" | "-q" => {}
                    _ => panic!("unknown option {a}"),
                }
            }
            assert!(
                (1..=64).contains(&o.flows),
                "--flows is 1 to 64 (ports 40000 up)"
            );
            assert!((1..=46).contains(&o.segs), "--segs is 1 to 46 (64 KB)");
            assert!((1..=8).contains(&o.lanes), "--lanes is 1 to 8");
            o.hub |= o.relay;
            assert!(!o.hub || o.lanes == 1, "--relay and --hub are one lane");
            assert!(
                !(o.hub && cfg!(feature = "dev-static-peers")),
                "--relay needs a build without dev-static-peers (its stand-in relayed paths \
                 take the place of the hub's)"
            );
            o
        }
    }

    /// One direction's flow control, shared by the sending TUN and the receiving one.
    struct Dir {
        /// TCP payload bytes made, per flow.
        sent: Vec<AtomicU64>,
        /// TCP payload bytes written to the far TUN (or lost), per flow.
        done: Vec<AtomicU64>,
        /// The sending lane is waiting for the window to open, by lane.
        waiting: Vec<AtomicBool>,
        /// Making traffic is on.
        on: AtomicBool,
        /// Each sending lane's wake socket.
        wake_to: Vec<SocketAddr>,
    }

    impl Dir {
        fn new(flows: usize, wake_to: Vec<SocketAddr>) -> Arc<Dir> {
            Arc::new(Dir {
                sent: (0..flows).map(|_| AtomicU64::new(0)).collect(),
                done: (0..flows).map(|_| AtomicU64::new(0)).collect(),
                waiting: wake_to.iter().map(|_| AtomicBool::new(false)).collect(),
                on: AtomicBool::new(false),
                wake_to,
            })
        }
    }

    /// The most echoes one run sends (10 minutes at one each 10 ms).
    const ECHO_MAX: usize = 1 << 16;
    const ECHO_MS: u64 = 10;
    const ECHO_PORT: u16 = 7;
    const ECHO_FROM: u16 = 7000;

    /// The latency echo's marks (`--echo`), by number, shared by both sides' TUNs.
    struct Echo {
        on: AtomicBool,
        t0: Instant,
        /// The next number a sends.
        next: AtomicU64,
        /// When a's TUN handed each over, in nanoseconds since `t0` plus one (0: not sent).
        sent_at: Vec<AtomicU64>,
        /// Written to b's TUN.
        there: Vec<AtomicBool>,
        /// The round trip, in nanoseconds plus one, when the reply was written to a's TUN.
        back: Vec<AtomicU64>,
        /// Echo writes that carried more than one datagram (each one is still marked).
        coalesced: AtomicU64,
    }

    impl Echo {
        fn new() -> Arc<Echo> {
            Arc::new(Echo {
                on: AtomicBool::new(false),
                t0: Instant::now(),
                next: AtomicU64::new(0),
                sent_at: (0..ECHO_MAX).map(|_| AtomicU64::new(0)).collect(),
                there: (0..ECHO_MAX).map(|_| AtomicBool::new(false)).collect(),
                back: (0..ECHO_MAX).map(|_| AtomicU64::new(0)).collect(),
                coalesced: AtomicU64::new(0),
            })
        }

        fn ns(&self) -> u64 {
            self.t0.elapsed().as_nanos() as u64
        }
    }

    /// The bytes at `off..off + 8` of what `parts` hold together, if there.
    fn u64_at(parts: &[IoSlice<'_>], off: usize) -> Option<u64> {
        let mut b = [0u8; 8];
        let mut at = 0;
        let mut got = 0;
        for p in parts {
            let (start, end) = (at, at + p.len());
            for (k, slot) in b.iter_mut().enumerate() {
                let want = off + k;
                if want >= start && want < end {
                    *slot = p[want - start];
                    got += 1;
                }
            }
            at = end;
        }
        (got == 8).then(|| u64::from_be_bytes(b))
    }

    /// What one TUN stand-in counted. Every field only grows.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct TunCount {
        /// Inner bytes written to it (IP packets, segments counted whole).
        pub in_bytes: u64,
        /// Inner packets written to it (segments of a coalesced write each counted).
        pub in_packets: u64,
        /// TCP payload bytes of data written to it.
        pub in_payload: u64,
        /// Writes.
        pub writes: u64,
        /// Data writes whose sequence number was above the flow's next: bytes lost.
        pub gaps: u64,
        pub lost_bytes: u64,
        /// Data writes whose sequence number was below the flow's next: reordered or
        /// duplicated.
        pub reordered: u64,
        /// Inner bytes and packets read from it.
        pub out_bytes: u64,
        pub out_packets: u64,
        /// Times its window stalled 200 ms and was started over.
        pub stalls: u64,
        /// ACKs it made.
        pub acks: u64,
    }

    struct FlowGen {
        /// The flow's number, among all of its direction's.
        idx: usize,
        template: Vec<u8>,
        seq: u32,
        id: u16,
    }

    /// The TUN stand-in of one loop: it makes this side's flows and absorbs the other's.
    pub struct BenchTun {
        /// The lane it is the TUN queue of, and how many lanes there are: it makes the
        /// flows whose number modulo the lanes is its lane (as a multiqueue TUN keeps a
        /// flow on one queue).
        lane: usize,
        lanes: usize,
        out: Option<Arc<Dir>>,
        inc: Option<Arc<Dir>>,
        gens: Vec<FlowGen>,
        next: usize,
        payload: usize,
        window: u64,
        plain: bool,
        seg: usize,
        /// The ACK this side sends for each flow it receives.
        acks: Vec<Vec<u8>>,
        acks_owed: Vec<u32>,
        ack_next: usize,
        owed: u64,
        expect: Vec<u32>,
        started: Vec<bool>,
        wake: UdpSocket,
        waker: UdpSocket,
        last_progress: Instant,
        last_done: u64,
        /// While set, a small UDP packet to the peer at most every 20 ms, so that the
        /// session has traffic and the path manager probes the path's size upward.
        trickle: Arc<AtomicBool>,
        trickle_pkt: Vec<u8>,
        trickle_at: Instant,
        /// The latency echo: a's lane 0 sends requests, b's TUNs answer them.
        echo: Option<Arc<Echo>>,
        echo_sender: bool,
        echo_pkt: Vec<u8>,
        echo_at: Instant,
        /// Replies owed, by number: a fixed ring.
        echo_owed: [u64; 256],
        echo_owed_head: usize,
        echo_owed_len: usize,
        pub count: TunCount,
    }

    const HDR: usize = 40;
    const PORT_BASE: u16 = 40000;

    impl BenchTun {
        fn new(
            a: bool,
            flows: usize,
            mss: usize,
            opts: &Opts,
            trickle: Arc<AtomicBool>,
            lane: usize,
        ) -> BenchTun {
            let wake = UdpSocket::bind("127.0.0.1:0").unwrap();
            wake.set_nonblocking(true).unwrap();
            let waker = UdpSocket::bind("127.0.0.1:0").unwrap();
            waker.set_nonblocking(true).unwrap();
            let segs = if opts.plain { 1 } else { opts.segs };
            let payload = vec![0x5au8; mss * segs];
            let gens = (0..flows)
                .filter(|i| i % opts.lanes == lane)
                .map(|i| {
                    let mut f = Flow::new(false, true, a);
                    f.sport = PORT_BASE + i as u16;
                    f.dport = 443;
                    let template = if segs == 1 {
                        f.read(1, 0, ACK, &payload)
                    } else {
                        f.super_packet(1, 0, ACK, &payload, mss as u16)
                    };
                    FlowGen {
                        idx: i,
                        template,
                        seq: 0,
                        id: 1,
                    }
                })
                .collect();
            BenchTun {
                lane,
                lanes: opts.lanes,
                out: None,
                inc: None,
                gens,
                next: 0,
                payload: payload.len(),
                window: opts.window,
                plain: opts.plain,
                seg: mss,
                acks: Vec::new(),
                acks_owed: Vec::new(),
                ack_next: 0,
                owed: 0,
                expect: Vec::new(),
                started: Vec::new(),
                wake,
                waker,
                last_progress: Instant::now(),
                last_done: 0,
                trickle,
                trickle_pkt: {
                    let mut f = Flow::new(false, false, a);
                    f.dport = 9;
                    f.read(1, 0, 0, &[0; 100])
                },
                trickle_at: Instant::now(),
                echo: None,
                echo_sender: false,
                echo_pkt: Vec::new(),
                echo_at: Instant::now(),
                echo_owed: [0; 256],
                echo_owed_head: 0,
                echo_owed_len: 0,
                count: TunCount::default(),
            }
        }

        /// Takes part in the latency echo: as its sender (a's lane 0) or as an answerer.
        fn echoes(&mut self, a: bool, echo: Arc<Echo>) {
            let mut f = Flow::new(false, false, a);
            if a {
                (f.sport, f.dport) = (ECHO_FROM, ECHO_PORT);
            } else {
                (f.sport, f.dport) = (ECHO_PORT, ECHO_FROM);
            }
            // 20 + 8 + 36: a 64-byte datagram, its number in the first 8 payload bytes.
            self.echo_pkt = f.read(1, 0, 0, &[0; 36]);
            self.echo_sender = a && self.lane == 0;
            self.echo = Some(echo);
        }

        /// The echo request due now (a's lane 0), or a reply owed (b), into `buf`.
        fn take_echo(&mut self, buf: &mut [u8]) -> Option<usize> {
            let e = self.echo.as_ref()?;
            let seq = if self.echo_sender {
                if !e.on.load(Ordering::SeqCst)
                    || self.echo_at.elapsed() < Duration::from_millis(ECHO_MS)
                {
                    return None;
                }
                self.echo_at = Instant::now();
                let seq = e.next.fetch_add(1, Ordering::SeqCst);
                if seq as usize >= ECHO_MAX {
                    return None;
                }
                e.sent_at[seq as usize].store(e.ns() + 1, Ordering::SeqCst);
                seq
            } else {
                if self.echo_owed_len == 0 {
                    return None;
                }
                let seq = self.echo_owed[self.echo_owed_head];
                self.echo_owed_head = (self.echo_owed_head + 1) % self.echo_owed.len();
                self.echo_owed_len -= 1;
                seq
            };
            let t = &self.echo_pkt;
            buf[..t.len()].copy_from_slice(t);
            // The number in the payload, and the UDP checksum updated for it (RFC 1624).
            let at = VNET_HDR_LEN + 28;
            buf[at..at + 8].copy_from_slice(&seq.to_be_bytes());
            adjust(buf, VNET_HDR_LEN + 26, &[0; 8], &seq.to_be_bytes());
            self.count.out_bytes += (t.len() - VNET_HDR_LEN) as u64;
            self.count.out_packets += 1;
            Some(t.len())
        }

        /// An echo request (or several coalesced) written to b's TUN: marked, and a reply
        /// owed for each.
        fn on_echo(&mut self, parts: &[IoSlice<'_>], hdr: usize, seg: usize, segs: usize) {
            let Some(e) = self.echo.clone() else { return };
            if segs > 1 {
                e.coalesced.fetch_add(1, Ordering::SeqCst);
            }
            for k in 0..segs {
                let Some(seq) = u64_at(parts, VNET_HDR_LEN + hdr + k * seg) else {
                    continue;
                };
                let Some(i) = usize::try_from(seq).ok().filter(|i| *i < ECHO_MAX) else {
                    continue;
                };
                e.there[i].store(true, Ordering::SeqCst);
                if self.echo_owed_len < self.echo_owed.len() {
                    let tail = (self.echo_owed_head + self.echo_owed_len) % self.echo_owed.len();
                    self.echo_owed[tail] = seq;
                    self.echo_owed_len += 1;
                }
            }
        }

        /// A reply written to a's TUN.
        fn on_reply(&mut self, parts: &[IoSlice<'_>], hdr: usize, seg: usize, segs: usize) {
            let Some(e) = self.echo.clone() else { return };
            if segs > 1 {
                e.coalesced.fetch_add(1, Ordering::SeqCst);
            }
            let now = e.ns();
            for k in 0..segs {
                let Some(seq) = u64_at(parts, VNET_HDR_LEN + hdr + k * seg) else {
                    continue;
                };
                let Some(i) = usize::try_from(seq).ok().filter(|i| *i < ECHO_MAX) else {
                    continue;
                };
                let sent = e.sent_at[i].load(Ordering::SeqCst);
                if sent > 0 {
                    e.back[i].store(now.saturating_sub(sent - 1) + 1, Ordering::SeqCst);
                }
            }
        }

        /// This side receives `flows` flows from the other.
        fn receives(&mut self, a: bool, flows: usize) {
            self.acks = (0..flows)
                .map(|i| {
                    let mut f = Flow::new(false, true, a);
                    f.sport = 443;
                    f.dport = PORT_BASE + i as u16;
                    f.read(1, 1, ACK, &[])
                })
                .collect();
            self.acks_owed = vec![0; flows];
            self.expect = vec![0; flows];
            self.started = vec![false; flows];
        }

        fn wake_addr(&self) -> SocketAddr {
            self.wake.local_addr().unwrap()
        }

        fn take_ack(&mut self, buf: &mut [u8]) -> Option<usize> {
            if self.owed == 0 {
                return None;
            }
            let n = self.acks.len();
            for k in 0..n {
                let f = (self.ack_next + k) % n;
                if self.acks_owed[f] > 0 {
                    self.acks_owed[f] -= 1;
                    self.owed -= 1;
                    self.ack_next = (f + 1) % n;
                    let a = &self.acks[f];
                    buf[..a.len()].copy_from_slice(a);
                    self.count.acks += 1;
                    self.count.out_bytes += (a.len() - VNET_HDR_LEN) as u64;
                    self.count.out_packets += 1;
                    return Some(a.len());
                }
            }
            None
        }

        /// The next flow whose window is open, if any.
        fn open_flow(&self, dir: &Dir) -> Option<usize> {
            let n = self.gens.len();
            (0..n).map(|k| (self.next + k) % n).find(|&g| {
                let f = self.gens[g].idx;
                let s = dir.sent[f].load(Ordering::SeqCst);
                let d = dir.done[f].load(Ordering::SeqCst);
                s.saturating_sub(d) < self.window
            })
        }

        fn drain_wake(&self) {
            let mut b = [0u8; 16];
            while self.wake.recv(&mut b).is_ok() {}
        }

        fn make(&mut self, f: usize, dir: &Dir, buf: &mut [u8]) -> usize {
            self.next = (f + 1) % self.gens.len();
            let g = &mut self.gens[f];
            let t = &g.template;
            buf[..t.len()].copy_from_slice(t);
            let ip = VNET_HDR_LEN;
            buf[ip + 4..ip + 6].copy_from_slice(&g.id.to_be_bytes());
            buf[ip + 24..ip + 28].copy_from_slice(&g.seq.to_be_bytes());
            if self.plain {
                // A whole packet: its checksums cover the sequence number and the id,
                // updated from the template's (RFC 1624), without allocating.
                let (seq0, id0) = ([0u8; 4], 1u16.to_be_bytes());
                adjust(buf, ip + 10, &id0, &g.id.to_be_bytes());
                adjust(buf, ip + 20 + 16, &seq0, &g.seq.to_be_bytes());
            }
            g.seq = g.seq.wrapping_add(self.payload as u32);
            g.id = g.id.wrapping_add(if self.plain {
                1
            } else {
                (self.payload / self.seg) as u16
            });
            dir.sent[g.idx].fetch_add(self.payload as u64, Ordering::SeqCst);
            let segs = (self.payload / self.seg) as u64;
            self.count.out_packets += segs;
            self.count.out_bytes += self.payload as u64 + segs * HDR as u64;
            t.len()
        }
    }

    /// Updates the checksum at `buf[at..at + 2]` for 16-bit words `old` that became `new`
    /// (RFC 1624, eqn. 3).
    fn adjust(buf: &mut [u8], at: usize, old: &[u8], new: &[u8]) {
        let word = |b: &[u8]| u32::from(u16::from_be_bytes([b[0], b[1]]));
        let mut s = !word(&buf[at..at + 2]) & 0xffff;
        for (o, n) in old.chunks(2).zip(new.chunks(2)) {
            s += !word(o) & 0xffff;
            s += word(n);
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        buf[at..at + 2].copy_from_slice(&(!(s as u16)).to_be_bytes());
    }

    impl PacketSource for BenchTun {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(n) = self.take_echo(buf) {
                return Ok(n);
            }
            if let Some(n) = self.take_ack(buf) {
                return Ok(n);
            }
            if self.trickle.load(Ordering::SeqCst)
                && self.trickle_at.elapsed() >= Duration::from_millis(20)
            {
                self.trickle_at = Instant::now();
                let t = &self.trickle_pkt;
                buf[..t.len()].copy_from_slice(t);
                return Ok(t.len());
            }
            let Some(dir) = self.out.clone() else {
                return Err(io::ErrorKind::WouldBlock.into());
            };
            if !dir.on.load(Ordering::SeqCst) || self.gens.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            if let Some(f) = self.open_flow(&dir) {
                return Ok(self.make(f, &dir, buf));
            }
            // The window is closed: wait for the far side's wake, unless it opened
            // meanwhile.
            self.drain_wake();
            dir.waiting[self.lane].store(true, Ordering::SeqCst);
            if let Some(f) = self.open_flow(&dir) {
                dir.waiting[self.lane].store(false, Ordering::SeqCst);
                return Ok(self.make(f, &dir, buf));
            }
            let done: u64 = self
                .gens
                .iter()
                .map(|g| dir.done[g.idx].load(Ordering::SeqCst))
                .sum();
            if done != self.last_done {
                self.last_done = done;
                self.last_progress = Instant::now();
            } else if self.last_progress.elapsed() > Duration::from_millis(200) {
                // Tail loss with the window closed: start the window over.
                self.count.stalls += 1;
                for g in &self.gens {
                    let s = dir.sent[g.idx].load(Ordering::SeqCst);
                    dir.done[g.idx].store(s, Ordering::SeqCst);
                }
                self.last_progress = Instant::now();
            }
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl PacketSink for BenchTun {
        fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            let mut head = [0u8; 128];
            let mut have = 0;
            let mut total = 0;
            for p in parts {
                let take = (head.len() - have).min(p.len());
                head[have..have + take].copy_from_slice(&p[..take]);
                have += take;
                total += p.len();
            }
            self.count.writes += 1;
            let ip_len = total - VNET_HDR_LEN;
            let h = k5net_io::VnetHdr::parse(&head[..have]).expect("a virtio header");
            let ip = &head[VNET_HDR_LEN..have];
            let l4 = usize::from(ip[0] & 15) * 4;
            let thl = usize::from(ip[l4 + 12] >> 4) * 4;
            let hdr = l4 + thl;
            let segs = if h.gso_size > 0 && ip_len > hdr {
                (ip_len - hdr).div_ceil(usize::from(h.gso_size))
            } else {
                1
            };
            self.count.in_packets += segs as u64;
            self.count.in_bytes += (ip_len + (segs - 1) * hdr) as u64;
            if ip[9] == 17 && self.echo.is_some() {
                let sport = u16::from_be_bytes([ip[l4], ip[l4 + 1]]);
                let dport = u16::from_be_bytes([ip[l4 + 2], ip[l4 + 3]]);
                let usegs = if h.gso_size > 0 && ip_len > l4 + 8 {
                    (ip_len - l4 - 8).div_ceil(usize::from(h.gso_size))
                } else {
                    1
                };
                let useg = if h.gso_size > 0 {
                    usize::from(h.gso_size)
                } else {
                    ip_len
                };
                if dport == ECHO_PORT {
                    self.on_echo(parts, l4 + 8, useg, usegs);
                } else if sport == ECHO_PORT {
                    self.on_reply(parts, l4 + 8, useg, usegs);
                }
                return Ok(total);
            }
            if ip[9] != 6 {
                return Ok(total);
            }
            let sport = u16::from_be_bytes([ip[l4], ip[l4 + 1]]);
            let dport = u16::from_be_bytes([ip[l4 + 2], ip[l4 + 3]]);
            let payload = ip_len - hdr;
            if dport != 443 || payload == 0 || self.expect.is_empty() {
                return Ok(total);
            }
            let f = usize::from(sport - PORT_BASE);
            let seq = u32::from_be_bytes(ip[l4 + 4..l4 + 8].try_into().unwrap());
            let dir = self.inc.clone().expect("a receiving side");
            let exp = self.expect[f];
            let mut credit = payload as u64;
            if !self.started[f] || seq == exp {
                self.started[f] = true;
                self.expect[f] = seq.wrapping_add(payload as u32);
            } else if seq.wrapping_sub(exp) < (1 << 31) {
                let lost = seq.wrapping_sub(exp);
                self.count.gaps += 1;
                self.count.lost_bytes += u64::from(lost);
                credit += u64::from(lost);
                self.expect[f] = seq.wrapping_add(payload as u32);
            } else {
                self.count.reordered += 1;
                credit = 0;
            }
            self.count.in_payload += payload as u64;
            dir.done[f].fetch_add(credit, Ordering::SeqCst);
            let l = f % self.lanes;
            if dir.waiting[l].swap(false, Ordering::SeqCst) {
                let _ = self.waker.send_to(&[1], dir.wake_to[l]);
            }
            self.acks_owed[f] += 1;
            self.owed += 1;
            Ok(total)
        }
    }

    impl AsFd for BenchTun {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.wake.as_fd()
        }
    }

    type Loop = Dataplane<BenchTun, OsEntropy>;

    /// What a loop's thread saw at one instant.
    #[derive(Clone, Copy, Debug)]
    struct Snap {
        at: Instant,
        cpu: Duration,
        allocs: u64,
        stats: Stats,
        udp: UdpStats,
        stages: Stages,
        tx: TxStats,
        tun: TunCount,
    }

    fn snap(dp: &mut Loop) -> Snap {
        Snap {
            at: Instant::now(),
            cpu: thread_cpu_time().expect("the thread's CPU time"),
            allocs: allocations(),
            stats: dp.stats(),
            udp: dp.udp_stats().0.expect("an IPv4 socket"),
            stages: dp.stages(),
            tx: dp.tx_stats(),
            tun: dp.tun_mut().count,
        }
    }

    const SETUP: u8 = 0;
    const MEASURE: u8 = 1;
    const END: u8 = 2;

    struct Ctl {
        phase: AtomicU8,
        ready: Vec<AtomicBool>,
        /// Why not ready: session, paths, inner size, per loop.
        why: Vec<AtomicU64>,
        /// The hub's figure each loop held when it first held a path set (0: none yet):
        /// what the grant carried (relay §5).
        granted: Vec<AtomicU64>,
        epoch: Instant,
        lanes: usize,
        /// The members wait for a relayed path rather than a direct one (`--relay`; with
        /// `--hub` alone, a direct one).
        relayed: bool,
        /// The hub (`--relay`, `--hub`): a's first loop starts the handshake toward b 3 s
        /// after its session with the hub has a Validated path, and again every 10 s until
        /// the members' session is up.
        hub: Option<[u8; 16]>,
        /// How long after a's path to the hub is ready a starts that handshake: 3 s, or 0
        /// with `--grant-early`.
        grant_wait_ms: u64,
        /// The TUNs' trickle: with a hub, turned on when a starts that handshake.
        trickle: Arc<AtomicBool>,
    }

    fn peer(key: &NodeKey, at: SocketAddr, a: bool, path_size: usize) -> Peer {
        let p = RustCrypto;
        Peer {
            id: key.peer_id,
            static_key: key.static_public(&p),
            kem_key: Box::new(key.kem(&p).ek),
            endpoint: at,
            also: Vec::new(),
            inner: vec![inner_of(a, false), inner_of(a, true)],
            path_size,
        }
    }

    /// Runs one loop on this thread. `peer` is the member it sends to (none: the hub,
    /// which is ready when the members are).
    fn run_loop(
        mut dp: Loop,
        me: usize,
        peer: Option<[u8; 16]>,
        want_inner: usize,
        ctl: Arc<Ctl>,
    ) -> (Snap, Snap) {
        let stop = AtomicBool::new(false);
        let (mut s0, mut s1) = (None, None);
        let mut connected_at: Option<u64> = None;
        let mut hub_ready_at: Option<u64> = None;
        let mut told = 0;
        let clock = || ctl.epoch.elapsed().as_millis() as u64;
        dp.run(&stop, clock, |dp| {
            let now = ctl.epoch.elapsed().as_millis() as u64;
            let phase = ctl.phase.load(Ordering::SeqCst);
            if phase != SETUP {
                // Nothing here allocates once measuring: the snapshots only copy counters.
                match phase {
                    MEASURE if s0.is_none() => s0 = Some(snap(dp)),
                    END if s1.is_none() => {
                        s1 = Some(snap(dp));
                        stop.store(true, Ordering::SeqCst);
                    }
                    _ => {}
                }
                return;
            }
            // While setting up with a hub, every 10 s: what each loop's relay counted, and a
            // member's paths to the other (for a set-up that does not come ready).
            let tell = ctl.hub.is_some() && now >= told + 10_000;
            if tell {
                told = now;
                println!(
                    "setup {me} at {now} ms: relay {:?}",
                    dp.observer().relay_counts()
                );
            }
            let Some(peer) = peer else {
                ctl.ready[me].store(true, Ordering::SeqCst);
                return;
            };
            if tell {
                let st = dp.stats();
                println!(
                    "setup {me}: paths {:?}; path counters {:?}; tun_packets {} sealed {} \
                     relayed_out {} probes_in {} probes_out {} held {} opened {}",
                    dp.paths_of(&peer, now),
                    dp.path_stats().0,
                    st.tun_packets,
                    st.sealed,
                    st.relayed_out,
                    st.probes_in,
                    st.probes_out,
                    st.held,
                    st.opened
                );
            }
            let normal = matches!(
                dp.endpoint().session(&peer, Slot::Current),
                Some((_, Kind::Normal))
            );
            if let Some(hub) = ctl.hub.filter(|_| me == 0 && !normal) {
                // 3 s after a's own path to the hub is ready: the hub's size probes toward
                // both members have climbed by then (loopback answers each at once), so
                // the grant carries the full figure (relay §5), as in `tests/relay.rs`.
                if dp.path_ready(&hub, now) {
                    hub_ready_at.get_or_insert(now);
                }
                let due = connected_at.is_none_or(|t| now >= t + 10_000);
                if due && hub_ready_at.is_some_and(|t| now >= t + ctl.grant_wait_ms) {
                    connected_at = Some(now);
                    let _ = dp.connect(&peer, now);
                    ctl.trickle.store(true, Ordering::SeqCst);
                }
            }
            // Every lane has a Validated direct path of its own at the full size (only
            // lane 0's loop looks; the others are ready when it is); relayed, the one lane
            // has a Validated relayed path at the full size.
            let lanes = ctl.lanes;
            let views = dp.paths_of(&peer, now);
            let full = (0..lanes as u8).all(|l| {
                views.iter().any(|v| {
                    let kind = if ctl.relayed {
                        matches!(v.via, k5net_path::Via::Relayed(_))
                    } else {
                        matches!(v.via, k5net_path::Via::Direct { .. })
                    };
                    v.lane == l
                        && v.table == k5net_path::Table::Pair
                        && kind
                        && v.state == k5net_path::State::Validated
                        && v.size >= want_inner + 32
                })
            });
            let path = dp.lane() != 0 || full;
            let inner = dp.inner_max(&peer).unwrap_or(0);
            let ready = dp.lane() != 0 || (normal && path && inner >= want_inner);
            ctl.ready[me].store(ready, Ordering::SeqCst);
            let hub_path = ctl.hub.is_some_and(|h| dp.path_ready(&h, now));
            // Relayed: the largest Validated relayed path, and the hub's figure (relay §5).
            let relayed_size = views
                .iter()
                .filter(|v| {
                    matches!(v.via, k5net_path::Via::Relayed(_))
                        && v.state == k5net_path::State::Validated
                })
                .map(|v| v.size)
                .max()
                .unwrap_or(0);
            let figure = ctl
                .hub
                .and_then(|h| dp.observer().relay_held(&h, &peer))
                .map_or(0, |h| h.size);
            if figure != 0 && ctl.granted[me].load(Ordering::SeqCst) == 0 {
                ctl.granted[me].store(u64::from(figure), Ordering::SeqCst);
            }
            ctl.why[me].store(
                u64::from(normal)
                    | u64::from(path) << 1
                    | u64::from(hub_path) << 2
                    | (inner as u64 & 0xFFFF) << 8
                    | (relayed_size as u64 & 0xFFFF) << 24
                    | u64::from(figure) << 40,
                Ordering::SeqCst,
            );
        })
        .expect("the loop runs");
        (
            s0.expect("a snapshot at the start"),
            s1.expect("a snapshot at the end"),
        )
    }

    /// The kernel's UDP counters on Linux: (RcvbufErrors, SndbufErrors, InErrors).
    fn udp_kernel() -> Option<(u64, u64, u64)> {
        let s = std::fs::read_to_string("/proc/net/snmp").ok()?;
        let mut lines = s.lines().filter(|l| l.starts_with("Udp:"));
        let names: Vec<&str> = lines.next()?.split_whitespace().collect();
        let vals: Vec<&str> = lines.next()?.split_whitespace().collect();
        let get = |n: &str| -> Option<u64> {
            let k = names.iter().position(|x| *x == n)?;
            vals.get(k)?.parse().ok()
        };
        Some((get("RcvbufErrors")?, get("SndbufErrors")?, get("InErrors")?))
    }

    /// Sends of many packets in one call: GSO on Linux, `sendmsg_x` on macOS (reported as
    /// `gso_sends`).
    #[cfg(target_os = "linux")]
    fn batched_sends(u: &UdpStats) -> u64 {
        u.gso_sends
    }
    #[cfg(target_os = "macos")]
    fn batched_sends(u: &UdpStats) -> u64 {
        u.x_sends
    }
    /// The fallback's sends: `sendmmsg` on Linux, plain `sendmsg` runs on macOS
    /// (reported as `mmsg_sends`).
    #[cfg(target_os = "linux")]
    fn other_sends(u: &UdpStats) -> u64 {
        u.mmsg_sends
    }
    #[cfg(target_os = "macos")]
    fn other_sends(u: &UdpStats) -> u64 {
        u.plain_sends
    }
    /// Receive calls that took something.
    #[cfg(target_os = "linux")]
    fn recv_calls(u: &UdpStats) -> u64 {
        u.recv_calls
    }
    #[cfg(target_os = "macos")]
    fn recv_calls(u: &UdpStats) -> u64 {
        u.x_recvs + u.plain_recvs
    }

    fn per(n: u64, d: u64) -> f64 {
        if d == 0 { 0.0 } else { n as f64 / d as f64 }
    }

    fn report(name: &str, opts: &Opts, s0: &Snap, s1: &Snap) {
        let secs = (s1.at - s0.at).as_secs_f64();
        let cpu = (s1.cpu - s0.cpu).as_secs_f64();
        let t = |f: fn(&TunCount) -> u64| f(&s1.tun) - f(&s0.tun);
        let st = |f: fn(&Stats) -> u64| f(&s1.stats) - f(&s0.stats);
        let u = |f: fn(&UdpStats) -> u64| f(&s1.udp) - f(&s0.udp);
        let tx = |f: fn(&TxStats) -> u64| f(&s1.tx) - f(&s0.tx);
        let g = |f: fn(&Stages) -> u64| f(&s1.stages) - f(&s0.stages);
        let in_gbps = t(|c| c.in_bytes) as f64 * 8.0 / secs / 1e9;
        let out_gbps = t(|c| c.out_bytes) as f64 * 8.0 / secs / 1e9;
        let sends = u(batched_sends) + u(other_sends) + u(|x| x.single_sends);
        let sealed = st(|x| x.sealed);
        let opened = st(|x| x.opened);
        println!(
            "RESULT label={} loop={name} flows={} both={} plain={} timing={} secs={secs:.2} \
             in_gbps={in_gbps:.3} in_pps={:.0} out_gbps={out_gbps:.3} out_pps={:.0} \
             cpu_s={cpu:.3} cpu_share={:.3} gbps_per_core={:.3} allocs={} passes={} \
             sealed={sealed} opened={opened} sends={sends} gso_sends={} mmsg_sends={} \
             single_sends={} pkts_per_send={:.2} recv_calls={} pkts_per_recv={:.2} \
             tun_reads={} pkts_per_tun_read={:.2} tun_writes={} pkts_per_tun_write={:.2} \
             gaps={} lost_bytes={} reordered={} stalls={} send_failed={} traffic_dropped={} \
             truncated={} send_errors={} too_big={} ecn_dropped={} latency_dropped={} \
             stale_dropped={} head_dropped={} write_failed={} waits={} blocked_waits={} \
             passes_per_s={:.0} handle_sealed={} handle_opened={} helper_sealed={} \
             split_batches={} burned={} refused={} ticks={} policy_out_dropped={} \
             policy_in_dropped={} debug_assertions={}",
            opts.label,
            opts.flows,
            opts.both,
            opts.plain,
            opts.timing,
            t(|c| c.in_packets) as f64 / secs,
            t(|c| c.out_packets) as f64 / secs,
            cpu / secs,
            if cpu > 0.0 {
                (t(|c| c.in_bytes) + t(|c| c.out_bytes)) as f64 * 8.0 / cpu / 1e9
            } else {
                0.0
            },
            s1.allocs - s0.allocs,
            st(|x| x.passes),
            u(batched_sends),
            u(other_sends),
            u(|x| x.single_sends),
            per(u(|x| x.sent), sends),
            u(recv_calls),
            per(u(|x| x.received), u(recv_calls)),
            tx(|x| x.reads),
            per(st(|x| x.tun_packets), tx(|x| x.reads)),
            st(|x| x.tun_writes),
            per(st(|x| x.written), st(|x| x.tun_writes)),
            t(|c| c.gaps),
            t(|c| c.lost_bytes),
            t(|c| c.reordered),
            t(|c| c.stalls),
            st(|x| x.send_failed),
            st(|x| x.traffic_dropped),
            u(|x| x.truncated),
            u(|x| x.send_errors),
            u(|x| x.too_big),
            st(|x| x.ecn_dropped),
            st(|x| x.latency_dropped),
            st(|x| x.stale_dropped),
            st(|x| x.head_dropped),
            st(|x| x.write_failed),
            st(|x| x.waits),
            st(|x| x.blocked_waits),
            st(|x| x.passes) as f64 / secs,
            st(|x| x.handle_sealed),
            st(|x| x.handle_opened),
            st(|x| x.helper_sealed),
            st(|x| x.split_batches),
            st(|x| x.burned),
            st(|x| x.refused),
            st(|x| x.ticks),
            st(|x| x.policy_out_dropped),
            st(|x| x.policy_in_dropped),
            cfg!(debug_assertions),
        );
        if opts.timing {
            let ns = |v: u64, n: u64| per(v, n.max(1));
            let all = [
                ("timers", g(|x| x.timers_ns)),
                ("tun_read", g(|x| x.tun_read_ns)),
                ("split", g(|x| x.split_ns)),
                ("classify", g(|x| x.classify_ns)),
                ("route", g(|x| x.route_ns)),
                ("seal", g(|x| x.seal_ns)),
                ("train", g(|x| x.train_ns)),
                ("send", g(|x| x.send_ns)),
                ("recv", g(|x| x.recv_ns)),
                ("open", g(|x| x.open_ns)),
                ("deliver", g(|x| x.deliver_ns)),
                ("output", g(|x| x.output_ns)),
                ("write", g(|x| x.write_ns)),
                ("policy", g(|x| x.policy_ns)),
                ("policy_in", g(|x| x.policy_in_ns)),
                ("lock", g(|x| x.lock_ns)),
                ("rx_lane_wait", g(|x| x.rx_lane_wait_ns)),
                ("rx_aead", g(|x| x.rx_aead_ns)),
                ("rx_lane_hold", g(|x| x.rx_lane_hold_ns)),
                ("rx_core_hold", g(|x| x.rx_core_hold_ns)),
            ];
            // The receiving side's four are parts of `open` and of the shared lock's time
            // (Stages), the access rules' checks parts of `classify` and `deliver`: not
            // added again.
            let staged: u64 = all
                .iter()
                .filter(|(k, _)| !k.starts_with("rx_") && !k.starts_with("policy"))
                .map(|(_, v)| v)
                .sum();
            let cpu_ns = (s1.cpu - s0.cpu).as_nanos() as u64;
            let mut line = format!("STAGES label={} loop={name}", opts.label);
            for (k, v) in all {
                let per_pkt = match k {
                    "timers" => ns(v, sealed + opened),
                    "tun_read" | "split" | "classify" | "policy" | "route" | "seal" | "train"
                    | "send" => ns(v, st(|x| x.tun_packets)),
                    "lock" => ns(v, st(|x| x.tun_packets) + u(|x| x.received)),
                    _ => ns(v, u(|x| x.received)),
                };
                line += &format!(
                    " {k}_ms={:.1} {k}_ns_pkt={per_pkt:.0} {k}_cpu={:.3}",
                    v as f64 / 1e6,
                    per(v, cpu_ns)
                );
            }
            line += &format!(
                " staged_cpu={:.3} unstaged_ms={:.1}",
                per(staged, cpu_ns),
                cpu_ns.saturating_sub(staged) as f64 / 1e6
            );
            println!("{line}");
        }
    }

    pub fn main() {
        let opts = Opts::parse();
        let model = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("model name"))
                    .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            })
            .unwrap_or_else(|| String::from("unknown"));
        println!(
            "box: cpu {model} x{}; debug assertions in this binary: {}",
            std::thread::available_parallelism().map_or(0, |n| n.get()),
            cfg!(debug_assertions)
        );
        println!("opts: {opts:?}");
        let inner = opts.path - 32;
        let mss = inner - HDR;
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let lanes = opts.lanes;
        // With a hub, the trickle starts with a's handshake toward b (`Ctl::hub`): a
        // packet for b before then would ask the hub for a path set at once, and the grant
        // could carry the figure of 1232 the hub has before its own probes climb (§5).
        let trickle = Arc::new(AtomicBool::new(!opts.hub));
        let back = if opts.both { opts.flows } else { 0 };
        let mut tuns_a: Vec<BenchTun> = (0..lanes)
            .map(|l| BenchTun::new(true, opts.flows, mss, &opts, trickle.clone(), l))
            .collect();
        let mut tuns_b: Vec<BenchTun> = (0..lanes)
            .map(|l| BenchTun::new(false, back.max(1), mss, &opts, trickle.clone(), l))
            .collect();
        let ab = Dir::new(opts.flows, tuns_a.iter().map(BenchTun::wake_addr).collect());
        let ba = Dir::new(
            back.max(1),
            tuns_b.iter().map(BenchTun::wake_addr).collect(),
        );
        let echo = Echo::new();
        if opts.echo {
            for t in &mut tuns_a {
                t.echoes(true, echo.clone());
            }
            for t in &mut tuns_b {
                t.echoes(false, echo.clone());
            }
        }
        for t in &mut tuns_b {
            t.receives(false, opts.flows);
            t.inc = Some(ab.clone());
            if opts.both {
                t.out = Some(ba.clone());
            }
        }
        for t in &mut tuns_a {
            t.out = Some(ab.clone());
            if opts.both {
                t.receives(true, back);
                t.inc = Some(ba.clone());
            }
        }
        let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        settings.tx_slots = opts.slots;
        settings.max_segments = opts.max_segments;
        settings.send_buffer = opts.sndbuf;
        settings.recv_buffer = opts.rcvbuf;
        settings.lanes = lanes as u8;
        settings.helpers = opts.helpers;
        settings.drain = opts.drain;
        if opts.chacha {
            // Both ends list suite 2 alone (static peers list what this machine lists):
            // K5P §4.1 makes it their suite.
            settings.suites = k5p::wire::Suites::TWO;
        }
        if let Some(name) = &opts.provider {
            settings.provider = k5p_crypto::Choice {
                provider: k5p_crypto::Selected::from_name(name)
                    .unwrap_or_else(|| panic!("--provider {name}: not built into this binary")),
                reason: "named by --provider",
            };
        }
        println!(
            "suites listed: {}; lanes: {lanes}; provider: {} ({})",
            settings.suites.byte(),
            settings.provider.provider,
            settings.provider.reason
        );
        let mut hub_id = None;
        let (a, b, more_a, more_b, hub) = if opts.hub {
            let (mut a, mut b, mut h, ih) =
                relayed(&opts, &settings, &ka, &kb, tuns_a, tuns_b, mss);
            hub_id = Some(ih);
            for dp in [&mut a, &mut b, &mut h] {
                dp.set_timing(opts.timing);
            }
            println!(
                "socket buffers: a {:?}, b {:?}, hub {:?}",
                a.socket_buffers(),
                b.socket_buffers(),
                h.socket_buffers()
            );
            (a, b, Vec::new(), Vec::new(), Some(h))
        } else {
            // Each side's lane sockets on consecutive ports (lane `l` at the first plus `l`,
            // the static peers' convention), found free before the loops bind them.
            let ra = free_ports(lanes);
            let rb = free_ports(lanes);
            let lane_addr =
                |base: SocketAddr, l: usize| SocketAddr::new(base.ip(), base.port() + l as u16);
            let mut tuns_a = tuns_a.into_iter();
            let mut tuns_b = tuns_b.into_iter();
            let mut a = Dataplane::new(
                &ka,
                settings.clone(),
                tuns_a.next().unwrap(),
                &[ra],
                vec![peer(&kb, path_addr(false, rb.port()), false, opts.path)],
                OsEntropy,
                0,
            )
            .expect("loop a");
            // b's helpers: `--rx-helpers`, else the same as a's.
            let mut settings_b = settings.clone();
            settings_b.helpers = opts.rx_helpers.unwrap_or(opts.helpers);
            let mut b = Dataplane::new(
                &kb,
                settings_b,
                tuns_b.next().unwrap(),
                &[rb],
                vec![peer(&ka, path_addr(true, ra.port()), true, opts.path)],
                OsEntropy,
                0,
            )
            .expect("loop b");
            let mut more_a = Vec::new();
            let mut more_b = Vec::new();
            for l in 1..lanes {
                more_a.push(
                    a.add_lane(tuns_a.next().unwrap(), &[lane_addr(ra, l)], 0)
                        .expect("a lane of a"),
                );
                more_b.push(
                    b.add_lane(tuns_b.next().unwrap(), &[lane_addr(rb, l)], 0)
                        .expect("a lane of b"),
                );
            }
            // On loopback every socket shares one IP, and the path rules compare IPs: each
            // loop sees itself and the other at an address of its own.
            let mut map = Vec::new();
            for l in 0..lanes {
                let (x, y) = (lane_addr(ra, l), lane_addr(rb, l));
                map.push((x, path_addr(true, x.port())));
                map.push((y, path_addr(false, y.port())));
            }
            a.set_address_map(map.clone(), 0);
            b.set_address_map(map, 0);
            for dp in std::iter::once(&mut a)
                .chain(more_a.iter_mut())
                .chain(std::iter::once(&mut b))
                .chain(more_b.iter_mut())
            {
                dp.set_timing(opts.timing);
            }
            println!(
                "socket buffers: a {:?}, b {:?}",
                a.socket_buffers(),
                b.socket_buffers()
            );
            if opts.policy {
                give_rules(&a, &ka, &kb);
                give_rules(&b, &ka, &kb);
            }
            a.connect(&kb.peer_id, 0).expect("a handshake starts");
            (a, b, more_a, more_b, None)
        };
        let loops = 2 * lanes + usize::from(hub.is_some());
        let ctl = Arc::new(Ctl {
            phase: AtomicU8::new(SETUP),
            ready: (0..loops).map(|_| AtomicBool::new(false)).collect(),
            why: (0..loops).map(|_| AtomicU64::new(0)).collect(),
            granted: (0..loops).map(|_| AtomicU64::new(0)).collect(),
            epoch: Instant::now(),
            lanes,
            relayed: opts.relay,
            hub: hub_id,
            grant_wait_ms: if opts.grant_early { 0 } else { 3_000 },
            trickle: trickle.clone(),
        });
        // Loops 0 .. lanes are a's lanes, lanes .. 2 lanes b's, then the hub's.
        let mut threads = Vec::new();
        for (me, dp) in std::iter::once(a).chain(more_a).enumerate() {
            let (k, c) = (kb.peer_id, ctl.clone());
            threads.push(std::thread::spawn(move || {
                run_loop(dp, me, Some(k), inner, c)
            }));
        }
        for (l, dp) in std::iter::once(b).chain(more_b).enumerate() {
            let (k, c) = (ka.peer_id, ctl.clone());
            threads.push(std::thread::spawn(move || {
                run_loop(dp, lanes + l, Some(k), inner, c)
            }));
        }
        if let Some(h) = hub {
            let c = ctl.clone();
            threads.push(std::thread::spawn(move || {
                run_loop(h, 2 * lanes, None, inner, c)
            }));
        }
        let t0 = Instant::now();
        let why = |k: usize| {
            let w = ctl.why[k].load(Ordering::SeqCst);
            format!(
                "normal session {}, {} paths of every lane at full size {}, a hub's path {}, \
                 inner max {}, relayed path {}, hub's figure {}",
                w & 1 == 1,
                if opts.relay { "relayed" } else { "direct" },
                w & 2 == 2,
                w & 4 == 4,
                (w >> 8) & 0xFFFF,
                (w >> 24) & 0xFFFF,
                w >> 40
            )
        };
        let mut said = 0;
        while !ctl.ready.iter().all(|r| r.load(Ordering::SeqCst)) {
            let e = t0.elapsed().as_secs();
            assert!(
                e < 60,
                "not ready after 60 s for inner packets of {inner} bytes: a: {}; b: {}",
                why(0),
                why(lanes)
            );
            if e >= said + 5 {
                said = e;
                println!("waiting {e} s: a: {}; b: {}", why(0), why(lanes));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        println!(
            "ready after {:.2} s; with a hub, the figure each member held at its first grant: \
             a {}, b {}; now: a: {}; b: {}",
            t0.elapsed().as_secs_f64(),
            ctl.granted[0].load(Ordering::SeqCst),
            ctl.granted[lanes].load(Ordering::SeqCst),
            why(0),
            why(lanes)
        );
        trickle.store(false, Ordering::SeqCst);
        ab.on.store(true, Ordering::SeqCst);
        echo.on.store(opts.echo, Ordering::SeqCst);
        ba.on.store(opts.both, Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(opts.warmup));
        let k0 = udp_kernel();
        ctl.phase.store(MEASURE, Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(opts.seconds));
        // The echo stops first; what is in flight has 300 ms to come back.
        echo.on.store(false, Ordering::SeqCst);
        if opts.echo {
            std::thread::sleep(Duration::from_millis(300));
        }
        ctl.phase.store(END, Ordering::SeqCst);
        let k1 = udp_kernel();
        let snaps: Vec<(Snap, Snap)> = threads
            .into_iter()
            .map(|t| t.join().expect("a loop's thread"))
            .collect();
        for (i, (s0, s1)) in snaps.iter().enumerate() {
            if i == 2 * lanes {
                report("h", &opts, s0, s1);
                continue;
            }
            let side = if i < lanes { "a" } else { "b" };
            let name = if lanes == 1 {
                side.to_string()
            } else {
                format!("{side}{}", i % lanes)
            };
            report(&name, &opts, s0, s1);
        }
        if lanes > 1 {
            for (side, range) in [("a", 0..lanes), ("b", lanes..2 * lanes)] {
                let secs = snaps[range.clone()]
                    .iter()
                    .map(|(s0, s1)| (s1.at - s0.at).as_secs_f64())
                    .fold(0.0, f64::max);
                let sum = |f: fn(&TunCount) -> u64| -> u64 {
                    snaps[range.clone()]
                        .iter()
                        .map(|(s0, s1)| f(&s1.tun) - f(&s0.tun))
                        .sum()
                };
                let cpu: f64 = snaps[range.clone()]
                    .iter()
                    .map(|(s0, s1)| (s1.cpu - s0.cpu).as_secs_f64())
                    .sum();
                println!(
                    "TOTAL label={} side={side} lanes={lanes} in_gbps={:.3} in_pps={:.0} \
                     out_gbps={:.3} cpu_cores={:.3} gaps={} reordered={}",
                    opts.label,
                    sum(|c| c.in_bytes) as f64 * 8.0 / secs / 1e9,
                    sum(|c| c.in_packets) as f64 / secs,
                    sum(|c| c.out_bytes) as f64 * 8.0 / secs / 1e9,
                    cpu / secs,
                    sum(|c| c.gaps),
                    sum(|c| c.reordered),
                );
            }
        }
        if opts.echo {
            echo_report(&opts, &echo);
        }
        if let (Some(k0), Some(k1)) = (k0, k1) {
            println!(
                "KERNEL label={} udp_rcvbuf_errors={} udp_sndbuf_errors={} udp_in_errors={}",
                opts.label,
                k1.0 - k0.0,
                k1.1 - k0.1,
                k1.2 - k0.2
            );
        }
        let delivered: u64 = snaps[lanes..2 * lanes]
            .iter()
            .map(|(s0, s1)| s1.tun.in_payload - s0.tun.in_payload)
            .sum();
        assert!(delivered > 0, "nothing crossed from a to b");
        let reordered: u64 = snaps
            .iter()
            .map(|(s0, s1)| s1.tun.reordered - s0.tun.reordered)
            .sum();
        assert_eq!(reordered, 0, "no flow was reordered");
    }

    /// The `ECHO` line: each echo sent, where it got to, and the round trips.
    fn echo_report(opts: &Opts, e: &Echo) {
        let sent = (e.next.load(Ordering::SeqCst) as usize).min(ECHO_MAX);
        let (mut there, mut back) = (0usize, 0usize);
        let (mut lost_fwd, mut lost_rev) = (Vec::new(), Vec::new());
        let mut rtt = Vec::new();
        for i in 0..sent {
            if e.sent_at[i].load(Ordering::SeqCst) == 0 {
                continue;
            }
            let t = e.there[i].load(Ordering::SeqCst);
            let b = e.back[i].load(Ordering::SeqCst);
            there += usize::from(t);
            if b > 0 {
                back += 1;
                rtt.push(b - 1);
            }
            if !t {
                lost_fwd.push(i);
            } else if b == 0 {
                lost_rev.push(i);
            }
        }
        rtt.sort_unstable();
        let pct = |p: f64| {
            rtt.get(((rtt.len() as f64 * p) as usize).min(rtt.len().saturating_sub(1)))
                .map_or(f64::NAN, |v| *v as f64 / 1e6)
        };
        let first = |v: &[usize]| {
            v.iter()
                .take(10)
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "ECHO label={} sent={sent} there={there} back={back} lost_there={} lost_back={} \
             coalesced={} p50_ms={:.3} p99_ms={:.3} max_ms={:.3} lost_there_first=[{}] \
             lost_back_first=[{}]",
            opts.label,
            lost_fwd.len(),
            lost_rev.len(),
            e.coalesced.load(Ordering::SeqCst),
            pct(0.50),
            pct(0.99),
            rtt.last().map_or(f64::NAN, |v| *v as f64 / 1e6),
            first(&lost_fwd),
            first(&lost_rev),
        );
    }

    /// The members' and the hub's loops for `--relay` and `--hub`, as `tests/relay.rs`
    /// makes them: each given its peers by the control plane's effects, each seeing the
    /// others at an address of its own (loopback has one IP), and, with `--relay`, each
    /// member's packets for the other's address sent to a socket nobody reads (the direct
    /// path blocked; the sinks live as long as the process). Their sessions with the hub
    /// start at once; a's first loop starts the handshake toward b once its own has a path
    /// (`Ctl::hub`). Returns the hub's id too.
    fn relayed(
        opts: &Opts,
        settings: &Settings,
        ka: &NodeKey,
        kb: &NodeKey,
        tuns_a: Vec<BenchTun>,
        tuns_b: Vec<BenchTun>,
        mss: usize,
    ) -> (Loop, Loop, Loop, [u8; 16]) {
        use k5net_daemon::node::run::Plane;
        use k5net_daemon::node::{HubAddr, Lease, Party, PeerRecord, PolicyMember, Rule};
        let kh = NodeKey::generate().unwrap();
        let any = ["127.0.0.1:0".parse().unwrap()];
        // The members climb to `--path`, the hub to 8944 (Paths §8's list), so the hub's
        // figure is the members' size, not below it (relay §5).
        let mut sm = settings.clone();
        sm.path_ceiling = Some(opts.relay_ceiling.unwrap_or(opts.path));
        let mut sb = sm.clone();
        sb.helpers = opts.rx_helpers.unwrap_or(opts.helpers);
        let mut sh = settings.clone();
        sh.hub = true;
        sh.helpers = 0;
        sh.path_ceiling = Some(8944);
        sh.hub_forward_copy = opts.hub_copy;
        if let Some(mbit) = opts.hub_rate {
            sh.relay.rate = mbit * 1_000_000 / 8;
        }
        println!(
            "hub: bucket {} Mbit/s and {} bytes deep per path set and direction; forwards {}",
            sh.relay.rate * 8 / 1_000_000,
            sh.relay.depth,
            if sh.hub_forward_copy {
                "by copy through the outbox, one send a datagram"
            } else {
                "from the receive batch in GSO runs"
            }
        );
        let tun = |v: Vec<BenchTun>| v.into_iter().next().expect("one lane's TUN");
        let mut a =
            Dataplane::new(ka, sm, tun(tuns_a), &any, Vec::new(), OsEntropy, 0).expect("loop a");
        let mut b =
            Dataplane::new(kb, sb, tun(tuns_b), &any, Vec::new(), OsEntropy, 0).expect("loop b");
        // The hub's TUN makes nothing and carries nothing (a hub forwards, relay §0).
        let off = Arc::new(AtomicBool::new(false));
        let tun_h = BenchTun::new(false, 0, mss, opts, off, 0);
        let mut h =
            Dataplane::new(&kh, sh, tun_h, &any, Vec::new(), OsEntropy, 0).expect("the hub's loop");
        let (ra, rb, rh) = (a.local_addrs()[0], b.local_addrs()[0], h.local_addrs()[0]);
        let virt = |last: u8, real: SocketAddr| SocketAddr::from(([198, 19, 0, last], real.port()));
        let (va, vb, vh) = (virt(1, ra), virt(2, rb), virt(10, rh));
        let sink = || {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            let at = s.local_addr().unwrap();
            std::mem::forget(s);
            at
        };
        // `--hub`: the direct path open, each member's packets for the other to its socket.
        let (sa, sb) = if opts.relay {
            (sink(), sink())
        } else {
            (rb, ra)
        };
        h.set_address_map(vec![(rh, vh), (ra, va), (rb, vb)], 0);
        a.set_address_map(vec![(ra, va), (rh, vh), (sa, vb)], 0);
        b.set_address_map(vec![(rb, vb), (rh, vh), (sb, va)], 0);
        let v4 = |a: bool| match inner_of(a, false) {
            std::net::IpAddr::V4(x) => x.octets(),
            std::net::IpAddr::V6(_) => unreachable!(),
        };
        let p = RustCrypto;
        let record = |key: &NodeKey, hub: Option<SocketAddr>, v4: [u8; 4]| PeerRecord {
            hub: hub.is_some(),
            role: if hub.is_some() { 0 } else { 2 },
            static_key: key.static_public(&p),
            kem_key: key.kem(&p).ek.to_vec().into_boxed_slice(),
            suites: 1,
            v4,
            v6: [0; 16],
            hub_addr: hub.map(|at| HubAddr {
                addr4: match at.ip() {
                    std::net::IpAddr::V4(x) => x.octets(),
                    std::net::IpAddr::V6(_) => unreachable!(),
                },
                port4: at.port(),
                addr6: [0; 16],
                port6: 0,
            }),
        };
        let both = Lease {
            direct: true,
            relayed: true,
        };
        let rules = vec![Rule {
            from: Party::Any,
            to: Party::Any,
            proto: 0,
            port_lo: 0,
            port_hi: 65535,
        }];
        let members = vec![
            PolicyMember {
                peer: ka.peer_id,
                name: [0; 32],
                role: 2,
                v4: v4(true),
                v6: [0; 16],
                suspended: false,
            },
            PolicyMember {
                peer: kb.peer_id,
                name: [0; 32],
                role: 2,
                v4: v4(false),
                v6: [0; 16],
                suspended: false,
            },
        ];
        let (rec_h, rec_a, rec_b) = (
            record(&kh, Some(vh), [0; 4]),
            record(ka, None, v4(true)),
            record(kb, None, v4(false)),
        );
        let (ia, ib, ih) = (ka.peer_id, kb.peer_id, kh.peer_id);
        let mut oh = h.observer();
        oh.admit(&ia, &rec_a, false, both, 0);
        oh.admit(&ib, &rec_b, false, both, 0);
        oh.policy(&rules, &members, 0);
        oh.ready(&NETWORK, &[ia, ib], 0);
        let mut oa = a.observer();
        oa.admit(&ih, &rec_h, false, both, 0);
        oa.admit(&ib, &rec_b, false, both, 0);
        oa.policy(&rules, &members, 0);
        oa.ready(&NETWORK, &[ih, ib], 0);
        let mut ob = b.observer();
        ob.admit(&ih, &rec_h, false, both, 0);
        ob.admit(&ia, &rec_a, false, both, 0);
        ob.policy(&rules, &members, 0);
        ob.ready(&NETWORK, &[ih, ia], 0);
        (a, b, h, ih)
    }

    /// `--policy`: the control plane's rules given to a loop of the direct case, as a
    /// node gives them (`Plane::policy`): any member to any member on every port, the two
    /// machines with their inner addresses (`common::inner_of`).
    fn give_rules(dp: &Loop, ka: &NodeKey, kb: &NodeKey) {
        use k5net_daemon::node::run::Plane;
        use k5net_daemon::node::{Party, PolicyMember, Rule};
        let octets = |a: std::net::IpAddr| match a {
            std::net::IpAddr::V4(x) => x.octets().to_vec(),
            std::net::IpAddr::V6(x) => x.octets().to_vec(),
        };
        let member = |k: &NodeKey, at_a: bool| PolicyMember {
            peer: k.peer_id,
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
        dp.observer()
            .policy(&rules, &[member(ka, true), member(kb, false)], 0);
    }

    /// A loopback address whose port and the `n - 1` after it are free now.
    /// `n` consecutive free ports on loopback, below every system's ephemeral range (as
    /// `tests/common`'s): a port the kernel hands out for a socket bound to port 0 (each
    /// lane's wake socket) can then never take one of them between this probe and the
    /// lanes' own binds (seen: `AddrInUse` on a lane of b with 8 lanes).
    fn free_ports(n: usize) -> SocketAddr {
        super::common::free_ports(n)
    }
}

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    bench::main();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    println!("bench_loop: Linux and macOS only");
}
