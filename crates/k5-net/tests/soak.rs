//! The data path's soak and chaos test: two or three machines in one process, each with
//! its lanes (and helper threads), over in-memory TUNs, with real UDP on loopback between
//! them through fault-injecting forwarders, driven by a seeded schedule of events for a
//! set time, with invariants checked all the time. A program of its own (no test
//! harness), built only with `dev-static-peers` (peers from the static stand-ins).
//!
//! **The machines.** Machine `i` has inner addresses 198.18.0.(i+1) and
//! 2001:2:0:5::(i+1), and path address 198.19.0.(i+1) (the loopback sockets are given
//! addresses of their own by each loop's address map, as `tests/common` does). Between
//! each pair there are two paths, each a forwarder: one loopback socket per lane, each
//! carrying lane `l` of one machine to lane `l` of the other. A peer's first address is
//! path 0 (its stand-in relayed path goes there too) and its second path 1.
//!
//! **The clock** is virtual: one millisecond a step, stepped on this thread (every lane
//! of every machine polled, then the forwarders, repeated at the same instant until
//! nothing moves). The helpers are real threads. So the schedule replays exactly from
//! its seed; what the protocol draws from the operating system (keys, tokens) and the
//! order loopback hands datagrams over in do not.
//!
//! **The events** (a schedule made from the seed, a minute of the clock at a time, or
//! read from a file): bulk, latency and elephant flows (TCP super-packets split at the
//! sender, UDP, IPv4 and IPv6) starting and stopping; key updates (every lane's sender
//! moves to its next phase each minute, K5P §7, and the clock runs about ten times faster
//! than the wall); rehandshakes (`connect`), and the sessions' own `REKEY_AFTER` and,
//! across long cuts, `REJECT_AFTER`; a machine restarted (its loops dropped and made
//! again from the same key file: process loss, keys kept); a path cut and restored; a
//! path's MTU changed; a local address gone and back, and a default route change
//! (`Locals`); bursts of loss, duplication, reordering and delay at the forwarders; and
//! send errors (`ENOBUFS`, `EAGAIN`) made to order on a lane's sockets, each burst
//! ending after its count of failed sends or [`SOCKERR_MAX_MS`] of the clock, whichever
//! comes first (a real `ENOBUFS` clears in milliseconds; counted per send alone, a burst
//! on an idle socket lasted 38 s, job 21's Event B).
//!
//! **The invariants, checked as it runs** (a failure names its invariant, its clock and
//! the seed):
//!
//! - **no silent corruption**: every inner packet written to a TUN is byte-identical to
//!   the one its flow made for that number (each is made again from its flow, number and
//!   length, and its payload carries a check value), arrives at its flow's machine, from
//!   its flow's addresses and ports, and never twice;
//! - **progress**: a flow whose pair has a usable path delivers within
//!   [`PROGRESS_MS`] of its start and of the last event that disturbed its pair (after a
//!   restart of either machine, `REJECT_AFTER` more, while a
//!   pair key lost at a restart is not resent: a machine that kept its pair key holds its stale session that long;
//!   each such recovery is counted);
//! - **no reordering** within a flow but within [`DISTURBED_MS`] of an event that
//!   disturbed its pair (loss, duplication, reordering or delay injected, a path cut or
//!   restored, an MTU change, a restart, a network change, send errors);
//! - **no allocation per packet**: at times with no fault in force, traffic is carried at
//!   a frozen clock (so no timer fires) and the allocations made inside the loops' passes
//!   are counted, on every thread; any is a failure unless the loops counted something
//!   off the steady path meanwhile (a probe, a held packet, a handshake…);
//! - **bounded memory**: every table of every loop ([`Tables`], the path manager's
//!   `Sizes`, the endpoint's peers and indexes) against a cap, every ten seconds of the
//!   clock; the heap's live bytes (counted by this program's allocator) may not grow more
//!   than 4 MiB from the second quarter of the run to the last, and the physical
//!   footprint (the process's dirty memory: macOS `ri_phys_footprint`, Linux `RssAnon`)
//!   not more than 16 MiB. The live heap and the footprint are the judges. The resident
//!   memory is REPORT-ONLY: printed and recorded in the report, never a failure. It also
//!   holds what the system allocator keeps clean for reuse (job 22: on macOS, the default
//!   zone's resident pages were mostly clean), and on job 23's 2 h macOS soak it climbed
//!   about 25 MiB an hour of clean pages (vmmap at the end: 50.4 MiB resident, 7.6 MiB
//!   dirty) while the footprint stayed flat: any cap on it (job 23's was the first
//!   reading plus 64 MiB) would fail a healthy daemon on a soak much longer than 2 h.
//!   Every slope is reported;
//! - **no thread spins**: at times, every lane of every machine runs the daemon's own
//!   loop (`Dataplane::run`, poll(2) waits included) for three seconds with nothing to
//!   do, and every thread of the process is measured (Linux: each thread's CPU time; macOS:
//!   the process's);
//! - **key erasure**: a receiving lane's previous key is gone 3 seconds after it came:
//!   judged lane by lane, each lane that holds one holding it no later than its own erase
//!   instant plus a tick and a sample (`Endpoint::previous_lane_erase_at`, `over_held`).
//!   Two cross-checks are printed as notes, never failed: the count over all lanes used
//!   before job 20, and no more keys than lanes whose phase moved in the last 3.2 s as
//!   the forwarders hand phases over (`PhaseSeen`, `LaneKeys`); and no session outlives
//!   `REJECT_AFTER` (`Endpoint::session` of every slot);
//! - **the paths monitor**: with `--trace FILE`, machine 0's path manager trace is
//!   written for `paths_check.py --monitor` (`k5net_daemon::pathtrace`), which the job
//!   runs on it.
//!
//! **A failure** prints its seed and the schedule up to it; with `--minimize-secs N`, the
//! schedule is then shrunk to the shortest that still fails the same invariant (events
//! dropped in halves, then quarters…, each candidate run from a fresh start), and
//! printed. `--schedule FILE` replays a printed schedule.
//!
//! **Build and run (a compute job, never on a Mac):**
//!
//! ```text
//! cargo test --locked -p k5-net --features dev-static-peers --profile host-test \
//!     --test soak -- --seconds 120 --seed 1
//! ```
//!
//! Options: `--seconds N` (120: wall-clock seconds), `--seed N` (from the clock if not
//! given; printed), `--machines N` (3; 2 or 3), `--lanes N` (2), `--helpers N` (1),
//! `--trace FILE` and `--trace-ms N` (the first N ms of the clock; 600000),
//! `--schedule FILE`, `--until-ms N` (stop at this clock), `--minimize-secs N` (0),
//! `--self-test` (the minimizer on a planted failure, then exit), `--quiet`,
//! `--sample-log`, `--watch-from N` (from clock N on, each machine's holds, its lanes'
//! hold counters and its paths to each peer, every millisecond one of them changed),
//! `--progress-every N` (a line every N ms of the clock: how far, and what failed),
//! `--print-schedule N` (the seed's schedule up to clock N, and exit),
//! `--handshake-log N` (from clock N, each handshake datagram the forwarders carry),
//! `--recovery-log N` (each first delivery after a pair healed at clock N or later, and how
//! long it took),
//! `--provider NAME` (every machine on this provider: `rustcrypto`, `ring`, `aws-lc`;
//! else the one chosen at start-up), on macOS `vmmap -summary` at the start and the end,
//! `--keys-kept` (each machine keeps its pair keys in a key file of its own, written at
//! every change as the daemon writes it, and a restart makes it again from that file:
//! the restart event's "keys kept" variant; the progress bound is then not
//! widened after a restart).

mod common;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod soak {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, VecDeque};
    use std::fmt::Write as _;
    use std::io::{self, IoSlice, Write as _};
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::common::{ACK, Flow, NETWORK, free_ports};
    use k5net_daemon::Peer;
    use k5net_daemon::dataplane::{Dataplane, Settings, Stats, Tables};
    use k5net_daemon::keyfile::{self, KeyFile, NodeKey};
    use k5net_daemon::random::OsEntropy;
    use k5net_io::route::{Change, Changes};
    use k5net_io::{PacketSink, PacketSource, Split, VNET_HDR_LEN, VnetHdr};
    use k5p::session::{REJECT_AFTER_MS, Slot};
    use k5p_crypto::RustCrypto;

    // ---------------------------------------------------------------------------------
    // Allocations, counted on every thread, except while the test's own checker runs.

    static ALLOCS: AtomicU64 = AtomicU64::new(0);
    /// The heap's live bytes, on every thread: what was allocated and not yet freed.
    static LIVE: AtomicU64 = AtomicU64::new(0);

    thread_local! {
        static UNCOUNTED: Cell<bool> = const { Cell::new(false) };
    }

    fn count() {
        if !UNCOUNTED.try_with(Cell::get).unwrap_or(true) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct Counting;

    // SAFETY: every method forwards its arguments unchanged to `System`, whose contract
    // is the one the caller already upholds. The counter is a static atomic and the flag
    // a thread-local `Cell` read with `try_with` (which never panics during a thread's
    // teardown): neither allocates nor re-enters this allocator.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count();
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count();
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            count();
            LIVE.fetch_add(new_size as u64, Ordering::Relaxed);
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// Runs `f` with this thread's allocations not counted (the test's own checker).
    fn uncounted<R>(f: impl FnOnce() -> R) -> R {
        let was = UNCOUNTED.with(|c| c.replace(true));
        let r = f();
        UNCOUNTED.with(|c| c.set(was));
        r
    }

    // ---------------------------------------------------------------------------------
    // Numbers.

    /// A flow must deliver within this long of its start and of the last event that
    /// disturbed its pair, while its pair has a usable path: a handshake's back-off
    /// reaches 60 s (`BACKOFF_MAX_MS`), then the handshake, the probes and the pair-key
    /// exchange.
    pub const PROGRESS_MS: u64 = 90_000;
    /// How long after an event that disturbed a pair reordering within its flows is
    /// explained by it.
    pub const DISTURBED_MS: u64 = 3_000;
    /// The longest a burst of injected send errors lasts, by the clock: it ends after its
    /// count or this, whichever comes first.
    pub const SOCKERR_MAX_MS: u64 = 2_000;
    /// A receiving lane's previous key is erased this long after it came (K5P §7), plus
    /// a tick and a sample.
    pub const PREVIOUS_KEY_LIMIT_MS: u64 = 3_000 + 100 + 100;
    /// A lane's previous key may outlive its own erase instant by this much: a tick
    /// (`k5p::handle`, contract 1) and a sample.
    pub const ERASE_SLACK_MS: u64 = 100 + 100;
    /// The path size every machine climbs to.
    const PATH_SIZE: usize = 1472;
    /// The largest inner packet a flow makes before an ICMP message says less.
    const INNER_START: usize = 1400;
    /// A TCP flow's segments: never above the floor's 1280 bytes of inner packet, so the
    /// sender never cuts them again (its split would, at a smaller path: `Split::new`).
    const TCP_SEG_V4: usize = 1280 - 40;
    const TCP_SEG_V6: usize = 1280 - 60;
    /// The bytes of a flow's payload header: number, flow, TCP sequence, check value.
    const HEAD: usize = 24;
    /// The flows a run may have at once (their state is kept in slots, by id).
    const SLOTS: usize = 64;
    /// The numbers a flow remembers having seen, behind its highest.
    const WINDOW: u64 = 1 << 15;
    /// How often the tables are sampled (clock) and the resident memory (wall).
    const SAMPLE_MS: u64 = 10_000;
    const RSS_EVERY: Duration = Duration::from_secs(5);

    // ---------------------------------------------------------------------------------
    // A small deterministic generator.

    #[derive(Clone)]
    pub struct Rng(u64);

    impl Rng {
        pub fn new(seed: u64) -> Rng {
            Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
        }
        pub fn next(&mut self) -> u64 {
            // splitmix64
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        pub fn below(&mut self, n: u64) -> u64 {
            if n == 0 { 0 } else { self.next() % n }
        }
        pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.below(hi.saturating_sub(lo) + 1)
        }
        /// True with probability `pm` per mille.
        pub fn per_mille(&mut self, pm: u64) -> bool {
            self.below(1000) < pm
        }
    }

    fn mix(a: u64, b: u64) -> u64 {
        let mut r = Rng(a.rotate_left(17) ^ b.wrapping_mul(0x2545_f491_4f6c_dd1d));
        r.next()
    }

    // ---------------------------------------------------------------------------------
    // The schedule.

    /// What a flow carries.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        /// A packet every millisecond or two, of the flow's size.
        Bulk,
        /// A small packet every 10 ms.
        Latency,
        /// As much as fills a lane's batches, pass after pass (elephant splitting).
        Elephant,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Ev {
        Flow {
            id: u32,
            src: usize,
            dst: usize,
            kind: Kind,
            tcp: bool,
            v6: bool,
        },
        Stop {
            id: u32,
        },
        Cut {
            pair: usize,
            path: usize,
            on: bool,
        },
        Burst {
            pair: usize,
            path: usize,
            ms: u64,
            loss: u64,
            dup: u64,
            reorder: u64,
            delay: u64,
        },
        Mtu {
            pair: usize,
            path: usize,
            max: usize,
        },
        Addr {
            m: usize,
            ms: u64,
        },
        Route {
            m: usize,
        },
        Restart {
            m: usize,
        },
        Connect {
            m: usize,
            peer: usize,
        },
        SockErr {
            m: usize,
            lane: usize,
            enobufs: bool,
            count: u32,
        },
        Idle,
        Alloc,
    }

    impl Ev {
        fn to_line(&self, at: u64) -> String {
            match self {
                Ev::Flow {
                    id,
                    src,
                    dst,
                    kind,
                    tcp,
                    v6,
                } => {
                    let k = match kind {
                        Kind::Bulk => "bulk",
                        Kind::Latency => "lat",
                        Kind::Elephant => "ele",
                    };
                    format!(
                        "{at} flow {id} {src} {dst} {k} {} {}",
                        u8::from(*tcp),
                        u8::from(*v6)
                    )
                }
                Ev::Stop { id } => format!("{at} stop {id}"),
                Ev::Cut { pair, path, on } => format!("{at} cut {pair} {path} {}", u8::from(*on)),
                Ev::Burst {
                    pair,
                    path,
                    ms,
                    loss,
                    dup,
                    reorder,
                    delay,
                } => format!("{at} burst {pair} {path} {ms} {loss} {dup} {reorder} {delay}"),
                Ev::Mtu { pair, path, max } => format!("{at} mtu {pair} {path} {max}"),
                Ev::Addr { m, ms } => format!("{at} addr {m} {ms}"),
                Ev::Route { m } => format!("{at} route {m}"),
                Ev::Restart { m } => format!("{at} restart {m}"),
                Ev::Connect { m, peer } => format!("{at} connect {m} {peer}"),
                Ev::SockErr {
                    m,
                    lane,
                    enobufs,
                    count,
                } => format!(
                    "{at} sockerr {m} {lane} {} {count}",
                    if *enobufs { "enobufs" } else { "eagain" }
                ),
                Ev::Idle => format!("{at} idle"),
                Ev::Alloc => format!("{at} alloc"),
            }
        }

        fn parse(line: &str) -> Option<(u64, Ev)> {
            let w: Vec<&str> = line.split_whitespace().collect();
            let n = |i: usize| -> Option<u64> { w.get(i)?.parse().ok() };
            let at = n(0)?;
            let ev = match *w.get(1)? {
                "flow" => Ev::Flow {
                    id: n(2)? as u32,
                    src: n(3)? as usize,
                    dst: n(4)? as usize,
                    kind: match *w.get(5)? {
                        "bulk" => Kind::Bulk,
                        "lat" => Kind::Latency,
                        "ele" => Kind::Elephant,
                        _ => return None,
                    },
                    tcp: n(6)? == 1,
                    v6: n(7)? == 1,
                },
                "stop" => Ev::Stop { id: n(2)? as u32 },
                "cut" => Ev::Cut {
                    pair: n(2)? as usize,
                    path: n(3)? as usize,
                    on: n(4)? == 1,
                },
                "burst" => Ev::Burst {
                    pair: n(2)? as usize,
                    path: n(3)? as usize,
                    ms: n(4)?,
                    loss: n(5)?,
                    dup: n(6)?,
                    reorder: n(7)?,
                    delay: n(8)?,
                },
                "mtu" => Ev::Mtu {
                    pair: n(2)? as usize,
                    path: n(3)? as usize,
                    max: n(4)? as usize,
                },
                "addr" => Ev::Addr {
                    m: n(2)? as usize,
                    ms: n(3)?,
                },
                "route" => Ev::Route { m: n(2)? as usize },
                "restart" => Ev::Restart { m: n(2)? as usize },
                "connect" => Ev::Connect {
                    m: n(2)? as usize,
                    peer: n(3)? as usize,
                },
                "sockerr" => Ev::SockErr {
                    m: n(2)? as usize,
                    lane: n(3)? as usize,
                    enobufs: *w.get(4)? == "enobufs",
                    count: n(5)? as u32,
                },
                "idle" => Ev::Idle,
                "alloc" => Ev::Alloc,
                _ => return None,
            };
            Some((at, ev))
        }
    }

    /// The pairs of `machines` machines, in order: (0,1), (0,2), (1,2).
    fn pairs(machines: usize) -> Vec<(usize, usize)> {
        let mut v = Vec::new();
        for a in 0..machines {
            for b in a + 1..machines {
                v.push((a, b));
            }
        }
        v
    }

    fn pair_of(machines: usize, a: usize, b: usize) -> usize {
        let (a, b) = (a.min(b), a.max(b));
        pairs(machines)
            .iter()
            .position(|p| *p == (a, b))
            .expect("a pair")
    }

    /// Makes the schedule a minute of the clock at a time, from the seed.
    pub struct Generator {
        rng: Rng,
        machines: usize,
        lanes: usize,
        minute: u64,
        next_id: u32,
        live: Vec<u32>,
    }

    impl Generator {
        pub fn new(seed: u64, machines: usize, lanes: usize) -> Generator {
            Generator {
                rng: Rng::new(seed),
                machines,
                lanes,
                minute: 0,
                next_id: 1,
                live: Vec::new(),
            }
        }

        fn flow(&mut self, at: u64, kind: Kind, out: &mut Vec<(u64, Ev)>) -> u32 {
            let src = self.rng.below(self.machines as u64) as usize;
            let mut dst = self.rng.below(self.machines as u64 - 1) as usize;
            if dst >= src {
                dst += 1;
            }
            let id = self.next_id;
            self.next_id += 1;
            let tcp = kind == Kind::Elephant || self.rng.per_mille(500);
            out.push((
                at,
                Ev::Flow {
                    id,
                    src,
                    dst,
                    kind,
                    tcp,
                    v6: self.rng.per_mille(400),
                },
            ));
            id
        }

        /// The events of the next minute, in time order.
        pub fn next_minute(&mut self) -> Vec<(u64, Ev)> {
            let t0 = self.minute * 60_000;
            self.minute += 1;
            let mut out = Vec::new();
            let m = self.machines as u64;
            let npairs = pairs(self.machines).len() as u64;
            let at = |r: &mut Rng| t0 + r.below(60_000);
            if self.minute == 1 {
                // A start: every pair has traffic both ways.
                for (a, b) in pairs(self.machines) {
                    for (s, d) in [(a, b), (b, a)] {
                        let id = self.next_id;
                        self.next_id += 1;
                        out.push((
                            1_000,
                            Ev::Flow {
                                id,
                                src: s,
                                dst: d,
                                kind: Kind::Latency,
                                tcp: false,
                                v6: id.is_multiple_of(2),
                            },
                        ));
                        self.live.push(id);
                    }
                }
                let id = self.next_id;
                self.next_id += 1;
                out.push((
                    1_000,
                    Ev::Flow {
                        id,
                        src: 0,
                        dst: 1,
                        kind: Kind::Bulk,
                        tcp: true,
                        v6: false,
                    },
                ));
                self.live.push(id);
                // A quiet first minute: an elephant burst, then the allocation probe and
                // the idle check, before any fault.
                let id = self.flow(20_000, Kind::Elephant, &mut out);
                out.push((20_300, Ev::Stop { id }));
                out.push((40_000, Ev::Alloc));
                out.push((50_000, Ev::Idle));
                out.sort_by_key(|e| e.0);
                return out;
            }
            // Flows: some stop, some start (at most 10 live).
            let stops = self.rng.below(3);
            for _ in 0..stops {
                if self.live.len() > 2 {
                    let k = self.rng.below(self.live.len() as u64) as usize;
                    let id = self.live.remove(k);
                    out.push((at(&mut self.rng), Ev::Stop { id }));
                }
            }
            let starts = self.rng.below(4);
            for _ in 0..starts {
                if self.live.len() < 10 {
                    let kind = if self.rng.per_mille(500) {
                        Kind::Bulk
                    } else {
                        Kind::Latency
                    };
                    let t = at(&mut self.rng);
                    let id = self.flow(t, kind, &mut out);
                    self.live.push(id);
                }
            }
            let r = &mut self.rng;
            // An elephant: a burst of 50 to 400 ms.
            if r.per_mille(400) {
                let t = at(r);
                let ms = r.range(50, 400);
                let id = self.flow(t, Kind::Elephant, &mut out);
                out.push((t + ms, Ev::Stop { id }));
            }
            let r = &mut self.rng;
            // Bursts of loss, duplication, reordering and delay.
            for _ in 0..r.below(3) {
                let t = at(r);
                out.push((
                    t,
                    Ev::Burst {
                        pair: r.below(npairs) as usize,
                        path: r.below(2) as usize,
                        ms: r.range(200, 5_000),
                        loss: if r.per_mille(500) {
                            r.range(10, 300)
                        } else {
                            0
                        },
                        dup: if r.per_mille(300) {
                            r.range(10, 100)
                        } else {
                            0
                        },
                        reorder: if r.per_mille(400) {
                            r.range(10, 200)
                        } else {
                            0
                        },
                        delay: if r.per_mille(400) { r.range(1, 30) } else { 0 },
                    },
                ));
            }
            // A path cut, and restored. Now and then both paths of a pair for 200 s:
            // past REJECT_AFTER.
            if r.per_mille(300) {
                let t = at(r);
                let pair = r.below(npairs) as usize;
                if r.per_mille(80) {
                    for path in 0..2 {
                        out.push((
                            t,
                            Ev::Cut {
                                pair,
                                path,
                                on: true,
                            },
                        ));
                        out.push((
                            t + 200_000,
                            Ev::Cut {
                                pair,
                                path,
                                on: false,
                            },
                        ));
                    }
                } else {
                    let path = r.below(2) as usize;
                    let ms = r.range(500, 40_000);
                    out.push((
                        t,
                        Ev::Cut {
                            pair,
                            path,
                            on: true,
                        },
                    ));
                    out.push((
                        t + ms,
                        Ev::Cut {
                            pair,
                            path,
                            on: false,
                        },
                    ));
                }
            }
            // An MTU change, and back.
            if r.per_mille(200) {
                let t = at(r);
                let (pair, path) = (r.below(npairs) as usize, r.below(2) as usize);
                let max = [1312, 1408, 1440][r.below(3) as usize];
                out.push((t, Ev::Mtu { pair, path, max }));
                out.push((t + r.range(20_000, 120_000), Ev::Mtu { pair, path, max: 0 }));
            }
            // Network changes.
            if r.per_mille(150) {
                out.push((
                    at(r),
                    Ev::Addr {
                        m: r.below(m) as usize,
                        ms: r.range(500, 10_000),
                    },
                ));
            }
            if r.per_mille(100) {
                out.push((
                    at(r),
                    Ev::Route {
                        m: r.below(m) as usize,
                    },
                ));
            }
            // A restart.
            if r.per_mille(80) {
                out.push((
                    at(r),
                    Ev::Restart {
                        m: r.below(m) as usize,
                    },
                ));
            }
            // A rehandshake.
            if r.per_mille(150) {
                let a = r.below(m) as usize;
                let mut b = r.below(m - 1) as usize;
                if b >= a {
                    b += 1;
                }
                out.push((at(r), Ev::Connect { m: a, peer: b }));
            }
            // Send errors.
            if r.per_mille(300) {
                out.push((
                    at(r),
                    Ev::SockErr {
                        m: r.below(m) as usize,
                        lane: r.below(self.lanes as u64) as usize,
                        enobufs: r.per_mille(500),
                        count: r.range(1, 50) as u32,
                    },
                ));
            }
            // The quiet checks.
            if self.minute % 7 == 3 {
                out.push((t0 + r.below(60_000), Ev::Idle));
            }
            if self.minute % 3 == 2 {
                out.push((t0 + r.below(60_000), Ev::Alloc));
            }
            out.sort_by_key(|e| e.0);
            out
        }
    }

    /// Where a run's events come from.
    pub enum Source {
        Seed(Generator),
        List(VecDeque<(u64, Ev)>),
    }

    impl Source {
        /// The events due by `now`, in order (the generator makes minutes as needed;
        /// events it made for later wait in `later`).
        fn due(&mut self, now: u64, later: &mut Vec<(u64, Ev)>, out: &mut Vec<(u64, Ev)>) {
            if let Source::Seed(g) = self {
                while g.minute * 60_000 <= now {
                    later.extend(g.next_minute());
                    later.sort_by_key(|e| e.0);
                }
            }
            if let Source::List(l) = self {
                while l.front().is_some_and(|e| e.0 <= now) {
                    later.push(l.pop_front().expect("an event"));
                }
            }
            let k = later.partition_point(|e| e.0 <= now);
            out.extend(later.drain(..k));
        }
    }

    // ---------------------------------------------------------------------------------
    // Flows and the checker.

    fn inner_ip(m: usize, v6: bool) -> IpAddr {
        if v6 {
            format!("2001:2:0:5::{}", m + 1)
                .parse()
                .expect("an address")
        } else {
            format!("198.18.0.{}", m + 1).parse().expect("an address")
        }
    }

    fn octets(a: IpAddr) -> Vec<u8> {
        match a {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
    }

    fn template(id: u32, src: usize, dst: usize, tcp: bool, v6: bool) -> Flow {
        Flow {
            v6,
            tcp,
            src: octets(inner_ip(src, v6)),
            dst: octets(inner_ip(dst, v6)),
            sport: 10_000 + (id % 20_000) as u16,
            dport: 40_000,
            df: true,
        }
    }

    /// A flow's payload for its number `seq`: the header, then bytes made from it.
    fn payload(id: u32, seq: u64, tcp_seq: u32, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len.max(HEAD)];
        p[0..8].copy_from_slice(&seq.to_be_bytes());
        p[8..12].copy_from_slice(&id.to_be_bytes());
        p[12..16].copy_from_slice(&tcp_seq.to_be_bytes());
        let check = mix(u64::from(id) << 32 | len as u64, seq ^ u64::from(tcp_seq));
        p[16..24].copy_from_slice(&check.to_be_bytes());
        let fill = mix(u64::from(id), seq);
        for (i, b) in p[HEAD..].iter_mut().enumerate() {
            *b = (fill >> ((i % 8) * 8)) as u8 ^ i as u8;
        }
        p
    }

    /// One flow's state, sender and receiver.
    pub struct FlowState {
        pub id: u32,
        pub src: usize,
        pub dst: usize,
        pub kind: Kind,
        pub tcp: bool,
        pub v6: bool,
        pub lane: usize,
        pub live: bool,
        pub started: u64,
        /// The next number to send, and the TCP sequence number of the next byte.
        pub next: u64,
        pub tcp_next: u32,
        /// The largest inner packet it makes now (lowered by ICMP).
        pub inner: usize,
        /// What arrived: the highest number, when the last one came, how many, and the
        /// numbers seen in the window behind the highest.
        pub high: Option<u64>,
        pub last_rx: Option<u64>,
        pub got: u64,
        pub reordered: u64,
        pub seen: Box<[u64]>,
        pub icmp: u64,
        /// The pair's `healthy_since` its last recovery was measured from.
        pub recovered_for: u64,
        /// When its last stall was reported (a stall is reported once).
        pub stall_reported: u64,
    }

    impl FlowState {
        #[allow(clippy::too_many_arguments)]
        fn new(
            id: u32,
            src: usize,
            dst: usize,
            kind: Kind,
            tcp: bool,
            v6: bool,
            lane: usize,
            now: u64,
        ) -> Self {
            FlowState {
                id,
                src,
                dst,
                kind,
                tcp,
                v6,
                lane,
                live: true,
                started: now,
                next: 0,
                tcp_next: 1_000,
                inner: INNER_START,
                high: None,
                last_rx: None,
                got: 0,
                reordered: 0,
                seen: vec![0u64; (WINDOW / 64) as usize].into_boxed_slice(),
                icmp: 0,
                recovered_for: u64::MAX,
                stall_reported: 0,
            }
        }

        fn bit(&self, seq: u64) -> (usize, u64) {
            let k = (seq % WINDOW) as usize;
            (k / 64, 1u64 << (k % 64))
        }

        /// Records `seq` as seen; false if it was seen before (or is too old to tell,
        /// which counts as a repeat: nothing should be that late).
        fn see(&mut self, seq: u64) -> bool {
            match self.high {
                Some(h) if seq + WINDOW <= h => return false,
                Some(h) if seq > h => {
                    // Clear the bits the window leaves behind.
                    let clear = (seq - h).min(WINDOW);
                    for s in h + 1..=h + clear {
                        let (w, b) = self.bit(s);
                        self.seen[w] &= !b;
                    }
                    self.high = Some(seq);
                }
                None => self.high = Some(seq),
                _ => {}
            }
            let (w, b) = self.bit(seq);
            if self.seen[w] & b != 0 {
                return false;
            }
            self.seen[w] |= b;
            true
        }
    }

    /// One failure of an invariant.
    #[derive(Clone, Debug)]
    pub struct Failure {
        pub kind: &'static str,
        pub at: u64,
        pub detail: String,
    }

    /// What every TUN shares: the flows, the clock, the pairs' disturbances, and what
    /// failed.
    pub struct Checker {
        pub now: u64,
        pub machines: usize,
        pub flows: Vec<Option<FlowState>>,
        /// For each pair: until when a reordering is explained.
        pub disturbed: Vec<u64>,
        pub failures: Vec<Failure>,
        /// Every failure, counted by kind.
        pub failed: std::collections::BTreeMap<&'static str, u64>,
        pub delivered: u64,
        pub reorder_explained: u64,
        pub icmp_seen: u64,
        /// Looks at which the count's key rule (before job 20) flagged a key: noted, not
        /// failed (`LaneKeys` decides).
        pub count_rule_notes: u64,
        seg: Box<[u8]>,
    }

    impl Checker {
        fn new(machines: usize) -> Checker {
            Checker {
                now: 0,
                machines,
                flows: (0..SLOTS).map(|_| None).collect(),
                disturbed: vec![0; pairs(machines).len()],
                failures: Vec::new(),
                failed: Default::default(),
                delivered: 0,
                reorder_explained: 0,
                icmp_seen: 0,
                count_rule_notes: 0,
                seg: vec![0u8; 65_536].into_boxed_slice(),
            }
        }

        /// A disturbance of pair `pair` explains reordering until `until`: never less than
        /// one already in force. (The address-back event once set it outright, which cut
        /// short a burst's window: seed 1001's reorders at 22,823,569 ms, inside the 3 s
        /// after a burst of loss, duplication and reordering, came 1 ms after an address
        /// came back and set the window to end there.)
        pub fn disturb(&mut self, pair: usize, until: u64) {
            self.disturbed[pair] = self.disturbed[pair].max(until);
        }

        /// Records a failure: every one is counted, and the first 20 of each kind kept.
        pub fn fail(&mut self, kind: &'static str, detail: String) {
            let n = self.failed.entry(kind).or_insert(0);
            *n += 1;
            if *n <= 20 {
                self.failures.push(Failure {
                    kind,
                    at: self.now,
                    detail,
                });
            }
        }

        fn flow_mut(&mut self, id: u32) -> Option<&mut FlowState> {
            self.flows[id as usize % SLOTS]
                .as_mut()
                .filter(|f| f.id == id)
        }

        /// One write to machine `m`'s TUN: a packet, or a super-packet cut back into its
        /// segments.
        fn written(&mut self, m: usize, bytes: &[u8]) {
            uncounted(|| {
                let Ok(h) = VnetHdr::parse(bytes) else {
                    self.fail(
                        "corruption",
                        format!("machine {m}: a write with no virtio header"),
                    );
                    return;
                };
                let pkt = &bytes[VNET_HDR_LEN..];
                let s = match Split::new(&h, pkt, 65_535) {
                    Ok(s) => s,
                    Err(e) => {
                        self.fail(
                            "corruption",
                            format!("machine {m}: a write that doesn't split: {e:?}"),
                        );
                        return;
                    }
                };
                let mut seg = std::mem::take(&mut self.seg);
                for i in 0..s.count() {
                    let n = s.write(pkt, i, &mut seg);
                    self.packet(m, &seg[..n]);
                }
                self.seg = seg;
            });
        }

        fn packet(&mut self, m: usize, p: &[u8]) {
            let v6 = p.first().map(|b| b >> 4) == Some(6);
            let (hl, proto) = if v6 {
                (40, p.get(6).copied().unwrap_or(0))
            } else {
                (
                    usize::from(p.first().copied().unwrap_or(0) & 15) * 4,
                    p.get(9).copied().unwrap_or(0),
                )
            };
            if proto == 1 || proto == 58 {
                self.icmp(m, p, v6, hl);
                return;
            }
            if (proto != 6 && proto != 17) || p.len() < hl + 8 {
                self.fail(
                    "corruption",
                    format!(
                        "machine {m}: a packet of protocol {proto}, {} bytes",
                        p.len()
                    ),
                );
                return;
            }
            let l4 = if proto == 6 {
                usize::from(p.get(hl + 12).copied().unwrap_or(0) >> 4) * 4
            } else {
                8
            };
            let Some(pl) = p.get(hl + l4..) else {
                self.fail("corruption", format!("machine {m}: a packet cut short"));
                return;
            };
            if pl.len() < HEAD {
                self.fail(
                    "corruption",
                    format!("machine {m}: a payload of {} bytes", pl.len()),
                );
                return;
            }
            let seq = u64::from_be_bytes(pl[0..8].try_into().expect("8 bytes"));
            let id = u32::from_be_bytes(pl[8..12].try_into().expect("4 bytes"));
            let tcp_seq = u32::from_be_bytes(pl[12..16].try_into().expect("4 bytes"));
            let now = self.now;
            let Some(f) = self.flow_mut(id) else {
                self.fail(
                    "corruption",
                    format!("machine {m}: a packet of no flow ({id}), number {seq}"),
                );
                return;
            };
            let t = template(f.id, f.src, f.dst, f.tcp, f.v6);
            // Made again from its flow, number, TCP number and length: nothing else of it
            // is free.
            let want = t.packet(
                seq as u16,
                tcp_seq,
                ACK,
                &payload(id, seq, tcp_seq, pl.len()),
                false,
            );
            let (src, dst, kind) = (f.src, f.dst, f.kind);
            if want != p {
                let at = want
                    .iter()
                    .zip(p)
                    .position(|(a, b)| a != b)
                    .unwrap_or(want.len().min(p.len()));
                self.fail(
                    "corruption",
                    format!("flow {id} ({src}->{dst} {kind:?}) number {seq} at machine {m}: not the packet sent ({} bytes, {} sent; first difference at byte {at})", p.len(), want.len()),
                );
                return;
            }
            if dst != m {
                self.fail(
                    "corruption",
                    format!("flow {id} ({src}->{dst}) number {seq} delivered to machine {m}"),
                );
                return;
            }
            let f = self.flow_mut(id).expect("the flow");
            let high = f.high;
            if !f.see(seq) {
                self.fail("duplicate", format!("flow {id} ({src}->{dst} {kind:?}) number {seq} delivered twice (or {} behind)", WINDOW));
                return;
            }
            f.got += 1;
            f.last_rx = Some(now);
            let reordered = high.is_some_and(|h| seq < h);
            if reordered {
                f.reordered += 1;
            }
            self.delivered += 1;
            if reordered {
                let pair = pair_of(self.machines, src, dst);
                if self.disturbed[pair] >= now {
                    self.reorder_explained += 1;
                } else {
                    self.fail(
                        "reorder",
                        format!("flow {id} ({src}->{dst} {kind:?}) number {seq} after {} with nothing injected on pair {pair}", high.unwrap_or(0)),
                    );
                }
            }
        }

        /// An ICMP "too big" written back to a sender: its flow makes smaller packets.
        fn icmp(&mut self, m: usize, p: &[u8], v6: bool, hl: usize) {
            let (ok, mtu, inner_at) = if v6 {
                (
                    p.get(hl) == Some(&2),
                    p.get(hl + 4..hl + 8)
                        .map(|b| u32::from_be_bytes(b.try_into().expect("4"))),
                    hl + 8,
                )
            } else {
                (
                    p.get(hl) == Some(&3) && p.get(hl + 1) == Some(&4),
                    p.get(hl + 6..hl + 8)
                        .map(|b| u32::from(u16::from_be_bytes(b.try_into().expect("2")))),
                    hl + 8,
                )
            };
            let Some(mtu) = mtu.filter(|_| ok) else {
                self.fail(
                    "corruption",
                    format!("machine {m}: an ICMP message that is not \"too big\""),
                );
                return;
            };
            // The original packet's source port names the flow.
            let orig = &p[inner_at.min(p.len())..];
            let ohl = if v6 {
                40
            } else {
                usize::from(orig.first().copied().unwrap_or(0) & 15) * 4
            };
            let Some(sp) = orig.get(ohl..ohl + 2) else {
                self.fail(
                    "corruption",
                    format!("machine {m}: an ICMP message cut short"),
                );
                return;
            };
            let sport = u16::from_be_bytes([sp[0], sp[1]]);
            self.icmp_seen += 1;
            let id_low = u32::from(sport.wrapping_sub(10_000));
            let found = self
                .flows
                .iter_mut()
                .flatten()
                .find(|f| f.src == m && f.id % 20_000 == id_low);
            match found {
                Some(f) => {
                    f.icmp += 1;
                    f.inner = (mtu as usize).clamp(1280, INNER_START);
                }
                None => self.fail(
                    "corruption",
                    format!("machine {m}: an ICMP message for no flow of its own (port {sport})"),
                ),
            }
        }
    }

    /// A lane's TUN: packets queued to be read, and every write checked at once.
    pub struct SoakTun {
        m: usize,
        input: VecDeque<Vec<u8>>,
        checker: Arc<Mutex<Checker>>,
        join: Box<[u8]>,
        /// Never readable: what `Dataplane::run`'s poll(2) waits on for the TUN.
        fd: UdpSocket,
    }

    impl SoakTun {
        fn new(m: usize, checker: Arc<Mutex<Checker>>) -> SoakTun {
            SoakTun {
                m,
                input: VecDeque::new(),
                checker,
                join: vec![0u8; 70_000].into_boxed_slice(),
                fd: UdpSocket::bind("127.0.0.1:0").expect("a socket"),
            }
        }
    }

    impl PacketSource for SoakTun {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let p = self.input.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }

    impl PacketSink for SoakTun {
        fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            let mut n = 0;
            for part in parts {
                self.join[n..n + part.len()].copy_from_slice(part);
                n += part.len();
            }
            let mut c = self.checker.lock().expect("the checker");
            c.written(self.m, &self.join[..n]);
            Ok(n)
        }
    }

    impl AsFd for SoakTun {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    // ---------------------------------------------------------------------------------
    // The forwarders.

    /// The faults in force on one path of one pair.
    #[derive(Clone, Copy, Debug, Default)]
    struct Faults {
        cut: bool,
        /// Per mille, and until when (a burst).
        loss: u64,
        dup: u64,
        reorder: u64,
        delay: u64,
        burst_until: u64,
        /// The longest datagram it carries (0: any).
        max: usize,
    }

    impl Faults {
        fn usable(&self, now: u64) -> bool {
            !self.cut && !(self.burst_until > now && self.loss >= 1000)
        }
    }

    /// One forwarder socket: lane `lane` of path `path` of pair `pair`.
    struct Relay {
        sock: UdpSocket,
        pair: usize,
        path: usize,
        x: SocketAddr,
        y: SocketAddr,
        /// The machines at `x` and at `y`.
        mx: usize,
        my: usize,
    }

    /// The highest key phase the forwarders have handed machine `m` on K5P lane `lane` of
    /// its session `index` (the receiver's index in the clear header, K5P §6). K5P moves
    /// a receiving lane to a later phase, making the phase before its previous key, at
    /// the first packet of that phase that authenticates, whatever it carries (IP, a
    /// probe, a keepalive, a control frame: `RecvLane::open`'s `move_to`); so every
    /// transport datagram is looked at here, not only the IP packets the loop counts.
    #[derive(Clone, Copy, Debug)]
    struct PhaseSeen {
        m: usize,
        index: u32,
        lane: u8,
        top: u8,
        last: u64,
    }

    /// Every forwarder, the datagrams they delay, and the counts that tell when loopback
    /// has handed everything over.
    struct Wires {
        relays: Vec<Relay>,
        faults: Vec<[Faults; 2]>,
        held: BinaryHeap<Reverse<(u64, u64, usize, SocketAddr)>>,
        held_bytes: Vec<(u64, Vec<u8>)>,
        held_seq: u64,
        rng: Rng,
        buf: Box<[u8]>,
        /// Datagrams received from the machines, and sent to them.
        pub received: u64,
        pub sent: u64,
        pub dropped: u64,
        pub duplicated: u64,
        pub delayed: u64,
        pub too_long: u64,
        /// Every machine's receiving lanes' phases, as handed over ([`PhaseSeen`]).
        phases: Vec<PhaseSeen>,
        /// From this clock on, print every handshake datagram the forwarders receive
        /// (`--handshake-log`).
        hs_log_from: Option<u64>,
    }

    impl Wires {
        /// A datagram handed to `to` by forwarder `k`: if it is a transport packet, its
        /// lane's phase for the machine there.
        fn note(&mut self, k: usize, to: SocketAddr, bytes: &[u8], now: u64) {
            if bytes.len() < 16 || bytes[0] != 6 {
                return;
            }
            let r = &self.relays[k];
            let m = if to == r.x { r.mx } else { r.my };
            let (lane, phase) = (bytes[2], bytes[3]);
            let index = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
            match self
                .phases
                .iter_mut()
                .find(|p| p.m == m && p.index == index && p.lane == lane)
            {
                Some(p) => {
                    if phase == p.top.wrapping_add(1) {
                        p.top = phase;
                    }
                    p.last = now;
                }
                None => {
                    // Sessions come and go: what nothing was handed for in 10 minutes
                    // (past `REJECT_AFTER`) is forgotten.
                    if self.phases.len() >= 4_096 {
                        self.phases.retain(|p| now.saturating_sub(p.last) < 600_000);
                    }
                    self.phases.push(PhaseSeen {
                        m,
                        index,
                        lane,
                        top: phase,
                        last: now,
                    });
                }
            }
        }

        /// Machine `m`'s session `index`: each K5P lane's highest phase handed over (bit
        /// `l` of the first: lane `l` had one).
        fn phases_of(&self, m: usize, index: u32) -> (u8, [u8; 8]) {
            let (mut seen, mut phase) = (0u8, [0u8; 8]);
            for p in self
                .phases
                .iter()
                .filter(|p| p.m == m && p.index == index && p.lane < 8)
            {
                seen |= 1 << p.lane;
                phase[usize::from(p.lane)] = p.top;
            }
            (seen, phase)
        }

        fn pump(&mut self, now: u64) {
            for k in 0..self.relays.len() {
                loop {
                    let (n, from) = match self.relays[k].sock.recv_from(&mut self.buf) {
                        Ok(r) => r,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("a forwarder's receive: {e}"),
                    };
                    let r = &self.relays[k];
                    let to = if from == r.x {
                        r.y
                    } else if from == r.y {
                        r.x
                    } else {
                        continue;
                    };
                    self.received += 1;
                    let f = self.faults[r.pair][r.path];
                    if self.hs_log_from.is_some_and(|t| now >= t)
                        && matches!(self.buf.first(), Some(1..=5 | 7))
                    {
                        let (a, b) = if to == r.y {
                            (r.mx, r.my)
                        } else {
                            (r.my, r.mx)
                        };
                        let kind = match self.buf[0] {
                            1 => "INIT",
                            2 => "RESP",
                            3 => "COOKIE-REPLY",
                            4 => "CONF",
                            5 => "FRAGMENT",
                            _ => "COOKIE-REQUEST",
                        };
                        println!(
                            "HS {now} pair {} path {} m{a}->m{b} {kind} {n} bytes{}",
                            r.pair,
                            r.path,
                            if f.cut { " (cut: dropped)" } else { "" }
                        );
                    }
                    if f.cut || (f.max > 0 && n > f.max) {
                        if !f.cut {
                            self.too_long += 1;
                        }
                        self.dropped += 1;
                        continue;
                    }
                    let burst = f.burst_until > now;
                    if burst && self.rng.per_mille(f.loss) {
                        self.dropped += 1;
                        continue;
                    }
                    let copies = if burst && self.rng.per_mille(f.dup) {
                        self.duplicated += 1;
                        2
                    } else {
                        1
                    };
                    for _ in 0..copies {
                        let mut wait = if burst { f.delay } else { 0 };
                        if burst && self.rng.per_mille(f.reorder) {
                            wait += self.rng.range(1, 20);
                        }
                        if wait == 0 {
                            self.send(k, to, n, now);
                        } else {
                            self.delayed += 1;
                            self.held_seq += 1;
                            self.held.push(Reverse((now + wait, self.held_seq, k, to)));
                            self.held_bytes
                                .push((self.held_seq, self.buf[..n].to_vec()));
                        }
                    }
                }
            }
            while self.held.peek().is_some_and(|Reverse(h)| h.0 <= now) {
                let Reverse((_, seq, k, to)) = self.held.pop().expect("a held datagram");
                let i = self
                    .held_bytes
                    .iter()
                    .position(|h| h.0 == seq)
                    .expect("its bytes");
                let (_, bytes) = self.held_bytes.swap_remove(i);
                // A path cut meanwhile drops it.
                let r = &self.relays[k];
                if self.faults[r.pair][r.path].cut {
                    self.dropped += 1;
                    continue;
                }
                let _ = self.relays[k].sock.send_to(&bytes, to);
                self.note(k, to, &bytes, now);
                self.sent += 1;
            }
        }

        fn send(&mut self, k: usize, to: SocketAddr, n: usize, now: u64) {
            // A full socket buffer at the far end is loss, as on a real link.
            let _ = self.relays[k].sock.send_to(&self.buf[..n], to);
            let bytes = std::mem::take(&mut self.buf);
            self.note(k, to, &bytes[..n], now);
            self.buf = bytes;
            self.sent += 1;
        }
    }

    // ---------------------------------------------------------------------------------
    // The machines.

    type Loop = Dataplane<SoakTun, OsEntropy>;

    pub struct Opts {
        pub seconds: u64,
        pub seed: u64,
        pub machines: usize,
        pub lanes: usize,
        pub helpers: u8,
        pub trace: Option<String>,
        pub trace_ms: u64,
        pub schedule: Option<String>,
        pub until_ms: Option<u64>,
        pub minimize_secs: u64,
        pub self_test: bool,
        pub quiet: bool,
        /// Print each machine's main tables at every sample.
        pub sample_log: bool,
        /// From this clock on, print each machine's holds, its lanes' hold counters and
        /// its paths to every peer, every millisecond that one of them changed.
        pub watch_from: Option<u64>,
        /// Every this many ms of the clock (0: never), a line of how far the run is and
        /// what has failed so far, by kind.
        pub progress_every: u64,
        /// Print the seed's schedule up to this clock, one event a line, and exit.
        pub print_schedule: Option<u64>,
        /// From this clock on, print every handshake datagram the forwarders carry.
        pub handshake_log: Option<u64>,
        /// Each machine keeps its pair keys in a key file of its own, written
        /// at every change as the daemon writes it, and a restart makes the machine again
        /// from that file: so a restart costs one normal handshake, and the progress
        /// bound is not widened after it ('s widening gone).
        pub keys_kept: bool,
        /// From this clock on, print each first delivery after a pair healed: the pair,
        /// when it healed, the flow, and how long it took.
        pub recovery_log: Option<u64>,
        /// The provider every machine uses (`rustcrypto`, `ring`, `aws-lc`); else the
        /// one chosen at start-up.
        pub provider: Option<String>,
    }

    impl Opts {
        fn parse() -> Opts {
            let mut o = Opts {
                seconds: 120,
                seed: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_nanos() as u64),
                machines: 3,
                lanes: 2,
                helpers: 1,
                trace: None,
                trace_ms: 600_000,
                schedule: None,
                until_ms: None,
                minimize_secs: 0,
                self_test: false,
                quiet: false,
                sample_log: false,
                watch_from: None,
                progress_every: 0,
                print_schedule: None,
                handshake_log: None,
                keys_kept: false,
                recovery_log: None,
                provider: None,
            };
            let args: Vec<String> = std::env::args().skip(1).collect();
            let mut i = 0;
            let val = |i: usize| -> String {
                args.get(i + 1)
                    .unwrap_or_else(|| panic!("{} needs a value", args[i]))
                    .clone()
            };
            let num = |i: usize| -> u64 {
                val(i)
                    .parse()
                    .unwrap_or_else(|_| panic!("{} needs a number", args[i]))
            };
            while i < args.len() {
                match args[i].as_str() {
                    "--seconds" => o.seconds = num(i),
                    "--seed" => o.seed = num(i),
                    "--machines" => o.machines = num(i) as usize,
                    "--lanes" => o.lanes = num(i) as usize,
                    "--helpers" => o.helpers = num(i) as u8,
                    "--trace" => o.trace = Some(val(i)),
                    "--trace-ms" => o.trace_ms = num(i),
                    "--schedule" => o.schedule = Some(val(i)),
                    "--until-ms" => o.until_ms = Some(num(i)),
                    "--minimize-secs" => o.minimize_secs = num(i),
                    "--watch-from" => o.watch_from = Some(num(i)),
                    "--progress-every" => o.progress_every = num(i),
                    "--print-schedule" => o.print_schedule = Some(num(i)),
                    "--handshake-log" => o.handshake_log = Some(num(i)),
                    "--recovery-log" => o.recovery_log = Some(num(i)),
                    "--provider" => {
                        let name = val(i);
                        let p = *k5p_crypto::Selected::ALL
                            .iter()
                            .find(|p| p.name() == name)
                            .unwrap_or_else(|| panic!("no provider {name} in this build"));
                        let _ = PROVIDER.set(p);
                        o.provider = Some(name);
                    }
                    "--self-test" => {
                        o.self_test = true;
                        i += 1;
                        continue;
                    }
                    "--quiet" => {
                        o.quiet = true;
                        i += 1;
                        continue;
                    }
                    "--sample-log" => {
                        o.sample_log = true;
                        i += 1;
                        continue;
                    }
                    "--keys-kept" => {
                        o.keys_kept = true;
                        i += 1;
                        continue;
                    }
                    // What the test harness passes to every test binary.
                    "--nocapture" | "--test-threads" | "-q" | "--quiet-harness" => {
                        i += 1;
                        continue;
                    }
                    other => panic!("unknown option {other}"),
                }
                i += 2;
            }
            assert!(
                (2..=3).contains(&o.machines),
                "--machines is 2 or 3, not {}",
                o.machines
            );
            assert!((1..=4).contains(&o.lanes), "--lanes is 1 to 4");
            o
        }
    }

    fn path_addr(m: usize, port: u16) -> SocketAddr {
        SocketAddr::from(([198, 19, 0, m as u8 + 1], port))
    }

    struct Machine {
        key: NodeKey,
        /// Lane `l`'s socket is at this port plus `l`.
        base: SocketAddr,
        lanes: Vec<Loop>,
        restarts: u64,
        /// Counters of the loops before the last restart, so sums keep growing.
        before: Totals,
        /// When the previous key of each (peer, slot) last changed count, and to what.
        prev_keys: Vec<(usize, usize, u64)>,
        /// Each peer's receiving lanes, judged one by one ([`LaneKeys`]).
        lane_keys: Vec<(usize, LaneKeys)>,
        /// Sessions seen: (peer, index, first seen).
        sessions: Vec<(usize, u32, u64)>,
        /// With `--keys-kept`: the machine's key file (its directory, and the key as last
        /// written), which a restart reads again.
        keyfile: Option<(PathBuf, KeyFile)>,
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            if let Some((dir, _)) = &self.keyfile {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct Totals {
        sent: u64,
        received: u64,
    }

    /// The whole world of one run.
    pub struct World {
        o_machines: usize,
        o_lanes: usize,
        o_helpers: u8,
        machines: Vec<Machine>,
        wires: Wires,
        /// The forwarders' ports: by pair and path, the first of `lanes` in a row.
        ports: Vec<[u16; 2]>,
        checker: Arc<Mutex<Checker>>,
        now: u64,
        tracing: bool,
        /// Datagrams sent and never received (dropped by a socket's buffer): to the
        /// forwarders, and from them.
        lost: (u64, u64),
    }

    /// The provider every machine uses, if `--provider` named one.
    static PROVIDER: std::sync::OnceLock<k5p_crypto::Selected> = std::sync::OnceLock::new();

    fn settings(lanes: usize, helpers: u8) -> Settings {
        let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        if let Some(p) = PROVIDER.get() {
            s.provider = k5p_crypto::Choice {
                provider: *p,
                reason: "--provider",
            };
        }
        s.lanes = lanes as u8;
        s.helpers = helpers;
        // Batches an elephant fills: two of its super-packets of 32 segments a read.
        s.tx_slots = 64;
        s
    }

    impl World {
        fn new(o: &Opts, wires_seed: u64) -> World {
            let n = o.machines;
            let checker = Arc::new(Mutex::new(Checker::new(n)));
            let keys: Vec<NodeKey> = (0..n)
                .map(|_| NodeKey::generate().expect("a key"))
                .collect();
            let bases: Vec<SocketAddr> = (0..n).map(|_| free_ports(o.lanes)).collect();
            let np = pairs(n).len();
            let mut relays = Vec::new();
            let mut ports = Vec::new();
            for (k, (a, b)) in pairs(n).into_iter().enumerate() {
                let mut pp = [0u16; 2];
                for (path, slot) in pp.iter_mut().enumerate() {
                    let first = free_ports(o.lanes);
                    *slot = first.port();
                    for l in 0..o.lanes {
                        let sock = UdpSocket::bind(("127.0.0.1", first.port() + l as u16))
                            .expect("a forwarder's port");
                        sock.set_nonblocking(true).expect("non-blocking");
                        relays.push(Relay {
                            sock,
                            pair: k,
                            path,
                            x: SocketAddr::new(bases[a].ip(), bases[a].port() + l as u16),
                            y: SocketAddr::new(bases[b].ip(), bases[b].port() + l as u16),
                            mx: a,
                            my: b,
                        });
                    }
                }
                ports.push(pp);
            }
            let wires = Wires {
                relays,
                faults: vec![[Faults::default(); 2]; np],
                held: BinaryHeap::new(),
                held_bytes: Vec::new(),
                held_seq: 0,
                rng: Rng::new(wires_seed),
                buf: vec![0u8; 65_536].into_boxed_slice(),
                received: 0,
                sent: 0,
                dropped: 0,
                duplicated: 0,
                delayed: 0,
                too_long: 0,
                // Made at its most: `note` forgets before it would grow, so a pump
                // allocates nothing (the allocation probes count every thread).
                phases: Vec::with_capacity(4_096),
                hs_log_from: o.handshake_log,
            };
            let mut w = World {
                o_machines: n,
                o_lanes: o.lanes,
                o_helpers: o.helpers,
                machines: Vec::new(),
                wires,
                ports,
                checker,
                now: 0,
                tracing: false,
                lost: (0, 0),
            };
            for (m, key) in keys.into_iter().enumerate() {
                let keyfile = o.keys_kept.then(|| {
                    let mut r = [0u8; 8];
                    k5net_daemon::random::os_random(&mut r).expect("randomness");
                    let dir = std::env::temp_dir().join(format!(
                        "k5net-soak-keys-{m}-{}",
                        r.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                    std::fs::create_dir_all(&dir).expect("the key file's directory");
                    keyfile::save(&dir, &key).expect("the soak's key file");
                    let k = keyfile::load(&keyfile::path(&dir)).expect("the key file read back");
                    (dir.clone(), KeyFile::new(&dir, k))
                });
                w.machines.push(Machine {
                    key,
                    base: bases[m],
                    lanes: Vec::new(),
                    restarts: 0,
                    before: Totals::default(),
                    prev_keys: Vec::new(),
                    lane_keys: Vec::new(),
                    sessions: Vec::new(),
                    keyfile,
                });
            }
            for m in 0..n {
                w.start(m);
            }
            w
        }

        /// The peers machine `m` knows, as its static file would list them.
        fn peers_of(&self, m: usize) -> Vec<Peer> {
            let p = RustCrypto;
            (0..self.o_machines)
                .filter(|j| *j != m)
                .map(|j| {
                    let pair = pair_of(self.o_machines, m, j);
                    let at: Vec<SocketAddr> = self.ports[pair]
                        .iter()
                        .map(|port| path_addr(j, *port))
                        .collect();
                    let key = &self.machines[j].key;
                    Peer {
                        id: key.peer_id,
                        static_key: key.static_public(&p),
                        kem_key: Box::new(key.kem(&p).ek),
                        endpoint: at[0],
                        also: at[1..].to_vec(),
                        inner: vec![inner_ip(j, false), inner_ip(j, true)],
                        path_size: PATH_SIZE,
                    }
                })
                .collect()
        }

        /// The address map of machine `m`: its own sockets, and each forwarder's as the
        /// far machine's.
        fn map_of(&self, m: usize) -> Vec<(SocketAddr, SocketAddr)> {
            let mut map = Vec::new();
            let base = self.machines[m].base;
            for l in 0..self.o_lanes {
                let a = SocketAddr::new(base.ip(), base.port() + l as u16);
                map.push((a, path_addr(m, a.port())));
            }
            for (k, (a, b)) in pairs(self.o_machines).into_iter().enumerate() {
                let far = if a == m {
                    b
                } else if b == m {
                    a
                } else {
                    continue;
                };
                for path in 0..2 {
                    for l in 0..self.o_lanes {
                        let port = self.ports[k][path] + l as u16;
                        map.push((
                            SocketAddr::from(([127, 0, 0, 1], port)),
                            path_addr(far, port),
                        ));
                    }
                }
            }
            map
        }

        /// Makes machine `m`'s loops (at the start, and after a restart).
        fn start(&mut self, m: usize) {
            let peers = self.peers_of(m);
            let map = self.map_of(m);
            let s = settings(self.o_lanes, self.o_helpers);
            let base = self.machines[m].base;
            let now = self.now;
            // With --keys-kept the machine is made from its key file, as the daemon is.
            let mc = &self.machines[m];
            let key = mc.keyfile.as_ref().map_or(&mc.key, |(_, f)| f.key());
            let mut l0 = Dataplane::new(
                key,
                s,
                SoakTun::new(m, Arc::clone(&self.checker)),
                &[base],
                peers,
                OsEntropy,
                now,
            )
            .expect("a machine's lane 0");
            let mut lanes = Vec::new();
            for l in 1..self.o_lanes {
                let at = SocketAddr::new(base.ip(), base.port() + l as u16);
                lanes.push(
                    l0.add_lane(SoakTun::new(m, Arc::clone(&self.checker)), &[at], now)
                        .expect("a lane"),
                );
            }
            l0.set_address_map(map, now);
            if m == 0 && self.tracing {
                l0.record_paths(true, now);
            }
            lanes.insert(0, l0);
            self.machines[m].lanes = lanes;
        }

        fn totals(&self, m: usize) -> Totals {
            let mut t = self.machines[m].before;
            for l in &self.machines[m].lanes {
                if let (Some(u), _) = l.udp_stats() {
                    t.sent += u.sent;
                    t.received += u.received;
                }
            }
            t
        }

        fn restart(&mut self, m: usize, trace: &mut Option<std::fs::File>) {
            if m == 0 && self.tracing {
                // A new machine for the monitor.
                self.flush_trace(trace);
                if let Some(f) = trace.as_mut() {
                    f.write_all(b"RESET\n").expect("the trace file");
                }
            }
            self.machines[m].before = self.totals(m);
            // The pair keys as the key file holds them when the process goes; the new one
            // reads the file again.
            self.save_keys();
            if let Some((dir, _)) = &self.machines[m].keyfile {
                let dir = dir.clone();
                let k = keyfile::load(&keyfile::path(&dir)).expect("the key file read again");
                self.machines[m].keyfile = Some((dir.clone(), KeyFile::new(&dir, k)));
            }
            self.machines[m].lanes.clear();
            self.machines[m].restarts += 1;
            self.machines[m].prev_keys.clear();
            self.machines[m].lane_keys.clear();
            self.machines[m].sessions.clear();
            self.start(m);
        }

        /// With `--keys-kept`: each machine's pair keys that changed, written to its key
        /// file as the daemon writes them (`take_changed_keys`, `KeyFile::set_pair`).
        fn save_keys(&mut self) {
            for mc in &mut self.machines {
                let Some((_, kf)) = mc.keyfile.as_mut() else {
                    continue;
                };
                for l in &mut mc.lanes {
                    for (peer, k) in l.take_changed_keys() {
                        kf.set_pair(peer, k).expect("the soak's key file written");
                    }
                }
            }
        }

        fn flush_trace(&mut self, trace: &mut Option<std::fs::File>) {
            if let (Some(f), Some(l0)) = (trace.as_mut(), self.machines[0].lanes.first_mut()) {
                let (t, _, _) = l0.take_paths_trace();
                f.write_all(t.as_bytes()).expect("the trace file");
            }
        }

        /// Polls every lane of every machine once at `now`; the allocations made inside
        /// the passes.
        fn poll_all(&mut self) -> u64 {
            let now = self.now;
            let mut allocs = 0;
            for m in &mut self.machines {
                for l in &mut m.lanes {
                    let a = ALLOCS.load(Ordering::Relaxed);
                    l.poll(now).expect("a pass");
                    allocs += ALLOCS.load(Ordering::Relaxed) - a;
                }
                // Forwarded after each machine, so a forwarder's socket buffer is not what
                // overflows.
                self.wires.pump(now);
            }
            allocs
        }

        /// One instant: the loops and the forwarders, again and again at the same clock
        /// until nothing moves and loopback has handed over everything sent (macOS hands a
        /// datagram over a moment after it is sent: at most 50 ms of the wall). What a
        /// socket's buffer dropped is never handed over: the shortfall left at the end of
        /// an instant is taken as lost, and not waited for again.
        fn step(&mut self) -> u64 {
            let mut allocs = 0;
            let deadline = Instant::now() + Duration::from_millis(50);
            for _ in 0..200 {
                let before = (self.wires.received, self.wires.sent);
                allocs += self.poll_all();
                self.wires.pump(self.now);
                let (sent, got) = self.sums();
                let moved = (self.wires.received, self.wires.sent) != before;
                let behind =
                    self.wires.received + self.lost.0 < sent || got + self.lost.1 < self.wires.sent;
                if !moved && !behind {
                    break;
                }
                if !moved {
                    if Instant::now() > deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
            let (sent, got) = self.sums();
            self.lost = (
                sent.saturating_sub(self.wires.received),
                self.wires.sent.saturating_sub(got),
            );
            // Outside the passes, so the allocation probes do not count it.
            self.save_keys();
            allocs
        }

        /// Datagrams the machines sent and received, since the start.
        fn sums(&self) -> (u64, u64) {
            (0..self.machines.len()).fold((0, 0), |(s, g), m| {
                let t = self.totals(m);
                (s + t.sent, g + t.received)
            })
        }

        fn stats(&self, m: usize) -> Stats {
            let ls = &self.machines[m].lanes;
            let mut s = ls.first().map(Dataplane::stats).unwrap_or_default();
            for l in ls.iter().skip(1) {
                s = s.plus(l.lane_stats());
            }
            s
        }
    }

    // ---------------------------------------------------------------------------------
    // Memory and threads.

    /// The process's physical footprint in bytes: its dirty memory. macOS: what the
    /// system charges it (`ri_phys_footprint`); Linux: its anonymous resident memory
    /// (`RssAnon` of `/proc/self/status`), the nearest Linux reading.
    fn footprint() -> u64 {
        #[cfg(target_os = "linux")]
        {
            let s = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
            let kib: u64 = s
                .lines()
                .find_map(|l| l.strip_prefix("RssAnon:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
                .expect("RssAnon in /proc/self/status");
            kib * 1024
        }
        #[cfg(target_os = "macos")]
        {
            k5net_io::macos::phys_footprint().expect("the task's physical footprint")
        }
    }

    /// The process's resident memory in bytes.
    fn rss() -> u64 {
        #[cfg(target_os = "linux")]
        {
            let s = std::fs::read_to_string("/proc/self/statm").expect("/proc/self/statm");
            let pages: u64 = s
                .split_whitespace()
                .nth(1)
                .and_then(|x| x.parse().ok())
                .expect("statm's resident pages");
            pages * 4096
        }
        #[cfg(target_os = "macos")]
        {
            k5net_io::macos::task_usage().expect("the task's usage").0
        }
    }

    #[cfg(target_os = "macos")]
    unsafe extern "C" {
        /// libmalloc's (`malloc/malloc.h`): every zone (a null zone) gives back to the
        /// system the free memory it holds, as much as it can (a goal of 0); returns the
        /// bytes given back.
        fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
    }

    /// On macOS, `vmmap -summary` of this process: each kind of memory region and its
    /// resident size, so a resident growth the heap's count doesn't show can be placed
    /// (job 22, item 3). Lines prefixed `VMMAP <tag>`; elsewhere nothing.
    fn vmmap(tag: &str, report: &mut String) {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/usr/bin/vmmap")
                .args(["-summary", &std::process::id().to_string()])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    let mut on = false;
                    for line in text.lines() {
                        if line.starts_with("REGION TYPE") || line.starts_with("Physical footprint")
                        {
                            on = true;
                        }
                        if on && !line.trim().is_empty() {
                            let _ = writeln!(report, "VMMAP {tag} {line}");
                        }
                    }
                }
                Ok(o) => {
                    let _ = writeln!(
                        report,
                        "VMMAP {tag} failed: {} {}",
                        o.status,
                        String::from_utf8_lossy(&o.stderr).trim()
                    );
                }
                Err(e) => {
                    let _ = writeln!(report, "VMMAP {tag} failed: {e}");
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (tag, report);
    }

    /// At the end of a run, on macOS: the system allocator asked to give back the free
    /// memory it keeps for reuse, and the bytes it says it gave back. Then a resident
    /// reading near the start says the growth was the allocator's keeping; one that stays
    /// up, a leak (job 22, item 3). Elsewhere: nothing asked, `None`.
    fn pressure_relief() -> Option<u64> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: a null zone means every zone and a goal of 0 means all it can; the
            // call takes no pointer of ours and frees only memory no allocation holds.
            Some(unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) } as u64)
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// The CPU time of each thread of the process, in milliseconds, by name and id
    /// (Linux), or of the whole process (macOS, one entry).
    fn cpu_by_thread() -> Vec<(String, f64)> {
        #[cfg(target_os = "linux")]
        {
            let mut v = Vec::new();
            for e in std::fs::read_dir("/proc/self/task").expect("/proc/self/task") {
                let e = e.expect("a task");
                let tid = e.file_name().to_string_lossy().to_string();
                let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
                    continue;
                };
                let (name, rest) = match (stat.find('('), stat.rfind(')')) {
                    (Some(a), Some(b)) => (stat[a + 1..b].to_string(), &stat[b + 2..]),
                    _ => continue,
                };
                let f: Vec<&str> = rest.split_whitespace().collect();
                // After the name: state is field 3, utime 14 and stime 15 (1-based).
                let ticks: f64 =
                    f[11].parse::<f64>().unwrap_or(0.0) + f[12].parse::<f64>().unwrap_or(0.0);
                v.push((format!("{name}/{tid}"), ticks * 10.0));
            }
            v
        }
        #[cfg(target_os = "macos")]
        {
            let t = k5net_io::macos::task_usage().expect("the task's usage").1;
            vec![("process".to_string(), t.as_secs_f64() * 1000.0)]
        }
    }

    /// The CPU time the calling thread has used, in milliseconds.
    fn thread_cpu_ms() -> f64 {
        #[cfg(target_os = "linux")]
        let t = k5net_io::linux::thread_cpu_time();
        #[cfg(target_os = "macos")]
        let t = k5net_io::macos::thread_cpu_time();
        t.expect("the thread's CPU time").as_secs_f64() * 1000.0
    }

    // ---------------------------------------------------------------------------------
    // A run.

    /// What a run found, and what it measured.
    pub struct Outcome {
        pub failures: Vec<Failure>,
        pub failed: std::collections::BTreeMap<&'static str, u64>,
        pub events: Vec<(u64, Ev)>,
        pub end_ms: u64,
        pub report: String,
    }

    /// Caps on each table, for one machine of `peers` peers and `lanes` lanes.
    fn table_caps(
        t: &Tables,
        z: &k5net_path::Sizes,
        peers: usize,
        lanes: usize,
    ) -> Vec<(&'static str, usize, usize)> {
        vec![
            ("held", t.held, 32 * peers),
            ("routes", t.routes, 2 * peers),
            ("wires", t.wires, 4096),
            ("ctl_wait", t.ctl_wait, 16),
            ("outbox", t.outbox, 8192),
            ("deliveries", t.deliveries, 4096),
            ("ledgers", t.ledgers, 64 * peers),
            ("clocks", t.clocks, 64 * peers),
            ("locals", t.locals, 4 * lanes),
            ("ep_peers", t.ep_peers, peers),
            ("ep_indexes", t.ep_indexes, 16 * peers),
            ("lane_peers", t.lane_peers, peers),
            ("rx_handles", t.rx_handles, 32),
            ("rx_want", t.rx_want, 256),
            ("pm_peers", z.peers, peers),
            ("pm_sessions", z.sessions, 16 * peers),
            ("pm_limited_tables", z.limited_tables, 8 * peers),
            ("pm_paths", z.paths, 64 * peers),
            ("pm_requests", z.requests, 256 * peers),
            ("pm_samples", z.samples, 1024 * peers),
            ("pm_relays", z.relays, 4 * peers),
            ("pm_tags", z.tags, 64 * peers),
            ("pm_init_sent", z.init_sent, 16 * peers),
            ("pm_budget_ips", z.budget_ips, 64),
            ("pm_budget_requests", z.budget_requests, 4096),
            ("pm_hub_reports", z.hub_reports, 0),
        ]
    }

    /// Machine `m`'s holds, its lanes' hold counters, and its sessions and paths to each
    /// peer (`--watch-from`): what decides when a held packet goes.
    fn watch_line(w: &World, m: usize, now: u64) -> String {
        let mut line = String::new();
        let ls = &w.machines[m].lanes;
        let ec = ls[0].observer().endpoint_counters();
        let st = ls[0].stats();
        // Lane 0's view holds the shared part's counters; every lane's outbox failures are
        // its own.
        let outbox: u64 = ls
            .iter()
            .skip(1)
            .map(|l| l.lane_stats().send_failed_outbox)
            .sum::<u64>()
            + st.send_failed_outbox;
        let _ = write!(
            line,
            " held {} | endpoint dropped {} limited {} | send_failed {} (handshake {} control {} outbox {outbox}) established {} | out INIT {} RESP {} CONF {} CREQ {} CREPLY {} FRAG {} | wants given {} withdrawn {}",
            ls[0].table_sizes().held,
            ec.dropped,
            ec.limited,
            st.send_failed,
            st.send_failed_handshake,
            st.send_failed_control,
            st.established,
            st.out_init,
            st.out_resp,
            st.out_conf,
            st.out_cookie_request,
            st.out_cookie_reply,
            st.out_fragments,
            st.wants_given,
            st.wants_withdrawn
        );
        for (l, lane) in ls.iter().enumerate() {
            // Lane 0's counters include the shared part's.
            let s = if l == 0 {
                lane.stats()
            } else {
                lane.lane_stats()
            };
            let _ = write!(
                line,
                " | l{l} held {} for_path {} dropped {} behind {} flushed {} handed_back {}",
                s.held,
                s.held_for_path,
                s.hold_dropped,
                s.held_behind,
                s.held_flushed,
                s.handle_handed_back
            );
        }
        for j in 0..w.machines.len() {
            if j == m {
                continue;
            }
            let id = w.machines[j].key.peer_id;
            let cur = ls[0].endpoint().session(&id, Slot::Current).map(|s| s.1);
            let _ = write!(line, " | m{j} {cur:?}");
            for v in ls[0].paths_of(&id, now) {
                let via = match v.via {
                    k5net_path::Via::Direct { remote, .. } => format!("D{}", remote.port),
                    k5net_path::Via::Relayed(_) => "R".to_string(),
                };
                let _ = write!(line, " {}{:?}/{via}/{:?}", v.lane, v.table, v.state);
            }
        }
        line
    }

    pub fn run(o: &Opts, source: Source, stop_on: Option<&'static str>, wall: Duration) -> Outcome {
        let start = Instant::now();
        let mut w = World::new(o, o.seed ^ 0x5eed);
        let mut trace = o
            .trace
            .as_ref()
            .map(|p| std::fs::File::create(p).expect("the trace file"));
        if trace.is_some() {
            w.tracing = true;
            w.machines[0].lanes[0].record_paths(true, 0);
        }
        let mut source = source;
        let mut later = Vec::new();
        let mut due = Vec::new();
        let mut events: Vec<(u64, Ev)> = Vec::new();
        let n = o.machines;
        let np = pairs(n).len();
        // Per pair: since when it has been healthy (a usable path, nothing disturbing it).
        let mut healthy_since = vec![0u64; np];
        let mut addr_back: Vec<(u64, usize)> = Vec::new();
        let mut mtu_on: Vec<[usize; 2]> = vec![[0; 2]; np];
        let mut report = String::new();
        vmmap("start", &mut report);
        let mut counts: std::collections::BTreeMap<&'static str, u64> = Default::default();
        let mut idle_cpu_max: f64 = 0.0;
        let mut idle_notes: Vec<String> = Vec::new();
        let mut alloc_probes = (0u64, 0u64, 0u64, 0u64); // done, clean, packets, inconclusive
        let mut alloc_skipped = 0u64;
        let mut table_max: std::collections::BTreeMap<&'static str, (usize, usize)> =
            Default::default();
        let mut table_quarters: Vec<std::collections::BTreeMap<&'static str, usize>> =
            vec![Default::default(); 4];
        let mut rss_samples: Vec<(f64, u64)> = Vec::with_capacity(4096);
        let mut heap_samples: Vec<(f64, u64)> = Vec::with_capacity(4096);
        let mut foot_samples: Vec<(f64, u64)> = Vec::with_capacity(4096);
        let mut last_rss = Instant::now() - RSS_EVERY;
        let mut next_sample = SAMPLE_MS;
        let mut recovery_max = 0u64;
        let mut key_updates = 0u64;
        let mut sessions_seen = 0u64;
        let mut handshakes = 0u64;
        let mut planted_seen = (false, false);
        let mut last_sessions: Vec<String> = Vec::new();
        let mut last_watch: Vec<String> = vec![String::new(); n];
        // Per pair: the last restart of either machine; and the restarts after which a
        // flow took longer than PROGRESS_MS.
        let mut restart_at: Vec<Option<u64>> = vec![None; np];
        let mut recovery_restart_max = 0u64;
        let mut slow_restarts: Vec<(usize, u64)> = Vec::new();
        let mut sent_packets = 0u64;
        let lanes = o.lanes;
        // When each lane's burst of injected send errors ends by the clock (by machine,
        // then lane): the latest burst's, since a burst replaces what was still to give.
        let mut sockerr_ends: Vec<Option<u64>> = vec![None; n * lanes];
        loop {
            let elapsed = start.elapsed();
            if elapsed >= wall || o.until_ms.is_some_and(|u| w.now >= u) {
                break;
            }
            if let Some(k) = stop_on
                && w.checker
                    .lock()
                    .expect("the checker")
                    .failures
                    .iter()
                    .any(|f| f.kind == k)
            {
                break;
            }
            w.now += 1;
            let now = w.now;
            w.checker.lock().expect("the checker").now = now;
            // The events due.
            due.clear();
            source.due(now, &mut later, &mut due);
            for (i, end) in sockerr_ends.iter_mut().enumerate() {
                if end.is_some_and(|e| e <= now) {
                    *end = None;
                    // What is still to give, given up: the burst is over.
                    w.machines[i / lanes].lanes[i % lanes].inject_send_errors(0, 0);
                }
            }
            while addr_back.first().is_some_and(|a| a.0 <= now) {
                let (_, m) = addr_back.remove(0);
                let ip = w.machines[m].base.ip();
                let mut c = Changes::new();
                c.push(Change::Address {
                    index: 1,
                    addr: ip,
                    present: true,
                });
                w.machines[m].lanes[0].network_changed(&c, now);
                for (k, (a, b)) in pairs(n).into_iter().enumerate() {
                    if a == m || b == m {
                        healthy_since[k] = healthy_since[k].max(now);
                        w.checker
                            .lock()
                            .expect("the checker")
                            .disturb(k, now + DISTURBED_MS);
                    }
                }
            }
            for (at, ev) in due.drain(..) {
                events.push((at, ev.clone()));
                *counts.entry(ev_name(&ev)).or_default() += 1;
                let disturb = |w: &mut World, hs: &mut Vec<u64>, pair: usize| {
                    hs[pair] = hs[pair].max(now);
                    let mut c = w.checker.lock().expect("the checker");
                    c.disturb(pair, now + DISTURBED_MS);
                };
                let machine_pairs = |m: usize| -> Vec<usize> {
                    pairs(n)
                        .into_iter()
                        .enumerate()
                        .filter(|(_, (a, b))| *a == m || *b == m)
                        .map(|(k, _)| k)
                        .collect()
                };
                match ev {
                    Ev::Flow {
                        id,
                        src,
                        dst,
                        kind,
                        tcp,
                        v6,
                    } => {
                        if src < n && dst < n && src != dst {
                            let lane = (id as usize) % lanes;
                            let mut c = w.checker.lock().expect("the checker");
                            c.flows[id as usize % SLOTS] =
                                Some(FlowState::new(id, src, dst, kind, tcp, v6, lane, now));
                        }
                    }
                    Ev::Stop { id } => {
                        let mut c = w.checker.lock().expect("the checker");
                        if let Some(f) = c.flow_mut(id) {
                            f.live = false;
                        }
                    }
                    Ev::Cut { pair, path, on } => {
                        if pair < np && path < 2 {
                            w.wires.faults[pair][path].cut = on;
                            disturb(&mut w, &mut healthy_since, pair);
                            if !on && planted_seen.0 && pair == 0 && path == 1 {
                                planted_seen.1 = true;
                            }
                        }
                    }
                    Ev::Burst {
                        pair,
                        path,
                        ms,
                        loss,
                        dup,
                        reorder,
                        delay,
                    } => {
                        if pair < np && path < 2 {
                            let f = &mut w.wires.faults[pair][path];
                            f.loss = loss;
                            f.dup = dup;
                            f.reorder = reorder;
                            f.delay = delay;
                            f.burst_until = now + ms;
                            disturb(&mut w, &mut healthy_since, pair);
                            let mut c = w.checker.lock().expect("the checker");
                            c.disturb(pair, now + ms + delay + 20 + DISTURBED_MS);
                            drop(c);
                            healthy_since[pair] = healthy_since[pair].max(now + ms);
                        }
                    }
                    Ev::Mtu { pair, path, max } => {
                        if pair < np && path < 2 {
                            w.wires.faults[pair][path].max = max;
                            mtu_on[pair][path] = max;
                            disturb(&mut w, &mut healthy_since, pair);
                        }
                    }
                    Ev::Addr { m, ms } => {
                        if m < n {
                            let ip = w.machines[m].base.ip();
                            let mut c = Changes::new();
                            c.push(Change::Address {
                                index: 1,
                                addr: ip,
                                present: false,
                            });
                            w.machines[m].lanes[0].network_changed(&c, now);
                            addr_back.push((now + ms, m));
                            addr_back.sort();
                            for k in machine_pairs(m) {
                                disturb(&mut w, &mut healthy_since, k);
                                healthy_since[k] = healthy_since[k].max(now + ms);
                            }
                        }
                    }
                    Ev::Route { m } => {
                        if m < n {
                            let mut c = Changes::new();
                            c.push(Change::DefaultRoute);
                            w.machines[m].lanes[0].network_changed(&c, now);
                            for k in machine_pairs(m) {
                                disturb(&mut w, &mut healthy_since, k);
                            }
                        }
                    }
                    Ev::Restart { m } => {
                        if m < n {
                            w.restart(m, &mut trace);
                            for k in machine_pairs(m) {
                                disturb(&mut w, &mut healthy_since, k);
                                restart_at[k] = Some(now);
                            }
                            if m == 1 {
                                planted_seen.0 = true;
                            }
                        }
                    }
                    Ev::Connect { m, peer } => {
                        if m < n && peer < n && m != peer {
                            let id = w.machines[peer].key.peer_id;
                            let _ = w.machines[m].lanes[0].connect(&id, now);
                        }
                    }
                    Ev::SockErr {
                        m,
                        lane,
                        enobufs,
                        count,
                    } => {
                        if m < n && lane < lanes {
                            let errno = errno_of(enobufs);
                            w.machines[m].lanes[lane].inject_send_errors(errno, count);
                            sockerr_ends[m * lanes + lane] = Some(now + SOCKERR_MAX_MS);
                            for k in machine_pairs(m) {
                                disturb(&mut w, &mut healthy_since, k);
                            }
                        }
                    }
                    Ev::Idle => {
                        let (cpu, note) = idle_check(&mut w);
                        idle_cpu_max = idle_cpu_max.max(cpu);
                        idle_notes.push(note);
                        // The clock moved with the wall meanwhile: nothing is owed for it.
                        for h in &mut healthy_since {
                            *h = (*h).max(w.now);
                        }
                    }
                    Ev::Alloc => {
                        let quiet = w
                            .wires
                            .faults
                            .iter()
                            .flatten()
                            .all(|f| !f.cut && f.burst_until <= now && f.max == 0)
                            && addr_back.is_empty()
                            && healthy_since.iter().all(|h| now >= h + 5_000);
                        // The path trace allocates for each packet it records: no probe
                        // while it runs.
                        if !quiet || w.tracing {
                            alloc_skipped += 1;
                        } else {
                            let (packets, allocs, off_path, detail) = alloc_probe(&mut w);
                            alloc_probes.0 += 1;
                            alloc_probes.2 += packets;
                            if allocs == 0 {
                                alloc_probes.1 += 1;
                            } else if off_path {
                                alloc_probes.3 += 1;
                            } else {
                                w.checker.lock().expect("the checker").fail(
                                    "allocation",
                                    format!("{allocs} allocations carrying {packets} packets at a frozen clock, nothing off the steady path counted: {detail}"),
                                );
                            }
                        }
                    }
                }
            }
            if o.self_test && planted_seen.1 {
                planted_seen.1 = false;
                w.checker
                    .lock()
                    .expect("the checker")
                    .fail("planted", "the planted failure (self-test)".into());
            }
            // Traffic.
            sent_packets += make_traffic(&mut w, now);
            // The loops and the wire.
            w.step();
            if w.tracing && now > o.trace_ms {
                w.flush_trace(&mut trace);
                w.machines[0].lanes[0].record_paths(false, now);
                w.tracing = false;
                trace = None;
            }
            if now.is_multiple_of(1_000) {
                w.flush_trace(&mut trace);
            }
            // Progress, for every live flow of a healthy pair.
            if now.is_multiple_of(100) {
                let mut c = w.checker.lock().expect("the checker");
                let mut late = Vec::new();
                for f in c.flows.iter_mut().flatten() {
                    if !f.live {
                        continue;
                    }
                    let pair = pair_of(n, f.src, f.dst);
                    let usable = w.wires.faults[pair].iter().any(|x| x.usable(now));
                    if !usable {
                        healthy_since[pair] = healthy_since[pair].max(now);
                        continue;
                    }
                    let since = healthy_since[pair].max(f.started);
                    let from = since.max(f.last_rx.unwrap_or(0)).max(f.stall_reported);
                    // After a restart of either machine, until that is settled:
                    // the machine that kept its pair key may
                    // hold its stale normal session to its REJECT_AFTER.
                    // With the pair keys kept (--keys-kept) there is no widening: a
                    // restart costs one normal handshake.
                    let after_restart =
                        restart_at[pair].is_some_and(|r| r + REJECT_AFTER_MS >= since);
                    let bound = if after_restart && !o.keys_kept {
                        PROGRESS_MS + REJECT_AFTER_MS
                    } else {
                        PROGRESS_MS
                    };
                    // The first delivery seen after the pair healed (to 100 ms).
                    if f.recovered_for != since && f.last_rx.is_some_and(|r| r >= since) {
                        f.recovered_for = since;
                        if o.recovery_log.is_some_and(|r| since >= r) {
                            println!(
                                "RECOVERY pair {pair} healed {since} flow {} ({}->{} {:?}) first delivery {now} after {} ms{}",
                                f.id,
                                f.src,
                                f.dst,
                                f.kind,
                                now - since,
                                if after_restart {
                                    " (after a restart)"
                                } else {
                                    ""
                                }
                            );
                        }
                        if after_restart {
                            recovery_restart_max = recovery_restart_max.max(now - since);
                            if now - since > PROGRESS_MS && !slow_restarts.contains(&(pair, since))
                            {
                                slow_restarts.push((pair, since));
                            }
                        } else {
                            recovery_max = recovery_max.max(now - since);
                        }
                    }
                    if now > from + bound {
                        late.push(format!(
                            "flow {} ({}->{} {:?}) delivered nothing for {} ms with pair {pair} usable since {}",
                            f.id, f.src, f.dst, f.kind, now - from, healthy_since[pair]
                        ));
                        // Once per stall.
                        f.stall_reported = now;
                    }
                }
                for l in late {
                    c.fail("progress", l);
                }
            }
            // With --sample-log, each machine's sessions and pair keys whenever they
            // change (every 10 ms of the clock).
            if o.sample_log && now.is_multiple_of(10) {
                for m in 0..n {
                    let ids: Vec<[u8; 16]> = (0..n)
                        .filter(|j| *j != m)
                        .map(|j| w.machines[j].key.peer_id)
                        .collect();
                    let ep = w.machines[m].lanes[0].endpoint();
                    let mut line = String::new();
                    for id in &ids {
                        for slot in Slot::ALL {
                            if let Some((i, k)) = ep.session(id, slot) {
                                let _ = write!(line, " {slot:?}={:08x}/{k:?}", i);
                            }
                        }
                        if let Some(pk) = ep.pair_keys(id) {
                            let _ = write!(
                                line,
                                " pk(r={} cur={:02x?} prev={:02x?} pend={:02x?} done={})",
                                pk.refresher,
                                pk.current.map(|x| x[0]),
                                pk.previous.map(|x| x[0]),
                                pk.pending.map(|x| x[0]),
                                pk.done
                            );
                        }
                    }
                    let c = ep.counters();
                    drop(ep);
                    if last_sessions.get(m) != Some(&line) {
                        println!(
                            "SESSIONS {now} m{m}:{line} [dropped {} limited {} ctype_refused {} pair_key_ignored {}]",
                            c.dropped, c.limited, c.ctype_refused, c.pair_key_ignored
                        );
                        if last_sessions.len() <= m {
                            last_sessions.resize(n, String::new());
                        }
                        last_sessions[m] = line;
                    }
                }
            }
            // With --progress-every, how far the run is.
            if o.progress_every > 0 && now.is_multiple_of(o.progress_every) {
                let c = w.checker.lock().expect("the checker");
                println!(
                    "AT {now} ms of clock, {} s of wall: failed {:?}; the count's key rule noted {}",
                    start.elapsed().as_secs(),
                    c.failed,
                    c.count_rule_notes
                );
            }
            // With --watch-from, each machine's holds and paths, when they change.
            if o.watch_from.is_some_and(|f| now >= f) {
                for (m, last) in last_watch.iter_mut().enumerate() {
                    let line = watch_line(&w, m, now);
                    if *last != line {
                        println!("WATCH {now} m{m}:{line}");
                        *last = line;
                    }
                }
            }
            // Key erasure, every 100 ms of the clock.
            if now.is_multiple_of(100) {
                let (ku, ss, hs) = check_keys(&mut w);
                key_updates = key_updates.max(ku);
                sessions_seen += ss;
                handshakes = handshakes.max(hs);
            }
            // The tables.
            if now >= next_sample {
                next_sample += SAMPLE_MS;
                let q = ((elapsed.as_secs_f64() / wall.as_secs_f64()) * 4.0) as usize;
                if o.sample_log {
                    for m in 0..n {
                        let l0 = &w.machines[m].lanes[0];
                        let t = l0.table_sizes();
                        let z = l0.path_manager().sizes();
                        let st = w.stats(m);
                        println!(
                            "SAMPLE {now} m{m}: ledgers {} clocks {} ep_indexes {} pm_sessions {} established {} handshakes {:?}",
                            t.ledgers,
                            t.clocks,
                            t.ep_indexes,
                            z.sessions,
                            st.established,
                            l0.observer()
                                .peers()
                                .iter()
                                .map(|p| p.counts.handshakes)
                                .collect::<Vec<_>>()
                        );
                    }
                }
                for (m, mach) in w.machines.iter().enumerate() {
                    let peers = n - 1;
                    for (l, lane) in mach.lanes.iter().enumerate() {
                        let t = lane.table_sizes();
                        let z = lane.path_manager().sizes();
                        for (name, v, cap) in table_caps(&t, &z, peers, lanes) {
                            let e = table_max.entry(name).or_insert((0, cap));
                            e.0 = e.0.max(v);
                            let qq = table_quarters[q.min(3)].entry(name).or_insert(0);
                            *qq = (*qq).max(v);
                            if v > cap {
                                w.checker.lock().expect("the checker").fail(
                                    "memory",
                                    format!("machine {m} lane {l}: table {name} holds {v}, over its cap {cap}"),
                                );
                            }
                        }
                    }
                }
            }
            if last_rss.elapsed() >= RSS_EVERY {
                last_rss = Instant::now();
                rss_samples.push((start.elapsed().as_secs_f64(), rss()));
                heap_samples.push((start.elapsed().as_secs_f64(), LIVE.load(Ordering::Relaxed)));
                foot_samples.push((start.elapsed().as_secs_f64(), footprint()));
            }
        }
        if let Some(f) = trace.as_mut() {
            let (t, lines, repeats) = w.machines[0].lanes[0].take_paths_trace();
            f.write_all(t.as_bytes()).expect("the trace file");
            let _ = writeln!(
                report,
                "TRACE machine 0, the first {} ms: {lines} lines written, {repeats} repeats left out",
                o.trace_ms.min(w.now)
            );
        }
        let end_ms = w.now;
        // The resident memory at the start and the end, and on macOS after the allocator
        // gave back what it keeps (`pressure_relief`), with the live heap then: the
        // reading that tells the allocator's keeping from a leak. Reported, not judged.
        vmmap("end", &mut report);
        let rss_start = rss_samples.first().map_or(0, |x| x.1);
        let rss_end = rss();
        let foot_start = foot_samples.first().map_or(0, |x| x.1);
        let foot_end = footprint();
        let released = pressure_relief();
        let rss_relieved = released.map(|_| rss());
        let heap_end = LIVE.load(Ordering::Relaxed);
        let mib = |b: u64| b as f64 / 1048576.0;
        let _ = writeln!(
            report,
            "RSS start {:.1} MiB, end {:.1} MiB, {}; live heap at the end {:.1} MiB",
            mib(rss_start),
            mib(rss_end),
            match (released, rss_relieved) {
                (Some(r), Some(after)) => format!(
                    "after malloc_zone_pressure_relief {:.1} MiB ({:.1} MiB given back, {:+.1} MiB from the start)",
                    mib(after),
                    mib(r),
                    mib(after) - mib(rss_start)
                ),
                _ => "no pressure relief on this system".to_string(),
            },
            mib(heap_end)
        );
        let _ = writeln!(
            report,
            "FOOTPRINT start {:.1} MiB, end {:.1} MiB ({:+.1} MiB)",
            mib(foot_start),
            mib(foot_end),
            mib(foot_end) - mib(foot_start)
        );
        let mut c = w.checker.lock().expect("the checker");
        // The memory: the slope after the first tenth, and the growth.
        // The heap's live bytes and the physical footprint are what a leak grows, and
        // the judges; the resident memory also holds what the system allocator keeps
        // clean for reuse, which it gives back as it pleases: reported only, never judged
        // (module documentation: it grows with clean pages while the footprint is flat).
        let (slope, growth, rss_max) = rss_verdict(&rss_samples);
        let (hslope, hgrowth, heap_max) = rss_verdict(&heap_samples);
        let (fslope, fgrowth, foot_max) = rss_verdict(&foot_samples);
        let (tolerance, foot_tolerance) = (4.0, 16.0);
        if heap_samples.len() >= 8 && hgrowth > tolerance {
            c.fail(
                "memory",
                format!("the live heap grew {hgrowth:.1} MiB from the second quarter to the last (tolerance {tolerance} MiB); slope {hslope:.2} MiB/h"),
            );
        }
        if foot_samples.len() >= 8 && fgrowth > foot_tolerance {
            c.fail(
                "memory",
                format!("the physical footprint grew {fgrowth:.1} MiB from the second quarter to the last (tolerance {foot_tolerance} MiB); slope {fslope:.2} MiB/h"),
            );
        }
        let failures = c.failures.clone();
        let failed = c.failed.clone();
        let flows: Vec<&FlowState> = c.flows.iter().flatten().collect();
        let _ = writeln!(
            report,
            "RUN seed {} machines {} lanes {} helpers {}: {:.0} s of wall, {} ms of clock ({:.1}x)",
            o.seed,
            n,
            lanes,
            o.helpers,
            start.elapsed().as_secs_f64(),
            end_ms,
            end_ms as f64 / 1000.0 / start.elapsed().as_secs_f64().max(0.001)
        );
        let _ = writeln!(
            report,
            "EVENTS {}",
            counts
                .iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut st = Stats::default();
        for m in 0..n {
            st = st.plus(w.stats(m));
        }
        let restarts: u64 = w.machines.iter().map(|m| m.restarts).sum();
        let _ = writeln!(
            report,
            "TRAFFIC packets made {sent_packets}, delivered {} (checked byte for byte), reordered within a disturbance {}, ICMP too-big taken {}; loops (since their last restart): sealed {} opened {} held {} hold_dropped {} duplicated {} icmp_sent {} helper_sealed {} split_batches {} established {} no_buffers {} send_failed {}; restarts {restarts}",
            c.delivered,
            c.reorder_explained,
            c.icmp_seen,
            st.sealed,
            st.opened,
            st.held,
            st.hold_dropped,
            st.duplicated,
            st.icmp_sent,
            st.helper_sealed,
            st.split_batches,
            st.established,
            st.no_buffers,
            st.send_failed
        );
        let _ = writeln!(
            report,
            "WIRE received {} sent {} dropped {} (too long {}) duplicated {} delayed {}",
            w.wires.received,
            w.wires.sent,
            w.wires.dropped,
            w.wires.too_long,
            w.wires.duplicated,
            w.wires.delayed
        );
        let _ = writeln!(
            report,
            "FLOWS {} (live at the end {})",
            flows.len(),
            flows.iter().filter(|f| f.live).count()
        );
        let _ = writeln!(
            report,
            "PROGRESS bound {PROGRESS_MS} ms; longest wait for a first delivery after a pair healed: {recovery_max} ms; after a restart ({}): longest {recovery_restart_max} ms, {} recoveries longer than {PROGRESS_MS} ms (a pair key lost at a restart), {} restarts",
            if o.keys_kept {
                format!("pair keys kept: bound {PROGRESS_MS} ms, no widening")
            } else {
                format!(
                    "bound {} ms while a pair key lost at a restart is not resent",
                    PROGRESS_MS + REJECT_AFTER_MS
                )
            },
            slow_restarts.len(),
            counts.get("restart").copied().unwrap_or(0)
        );
        let _ = writeln!(
            report,
            "KEYS key updates seen (most phases on one lane) {key_updates}, sessions seen {sessions_seen}, handshakes (most with one peer) {handshakes}; keys the count's rule (before job 20) flagged, noted not failed: {}",
            c.count_rule_notes
        );
        let _ = writeln!(
            report,
            "ALLOC probes {} (clean {}, inconclusive {}: something off the steady path ran; {alloc_skipped} skipped: a fault in force, or the path trace on), packets carried {}",
            alloc_probes.0, alloc_probes.1, alloc_probes.3, alloc_probes.2
        );
        let _ = writeln!(
            report,
            "IDLE checks {}, the busiest thread {idle_cpu_max:.1}% of a core",
            idle_notes.len()
        );
        for note in &idle_notes {
            let _ = writeln!(report, "  {note}");
        }
        let _ = writeln!(
            report,
            "RSS samples {}, max {:.1} MiB, slope after the first tenth {slope:.2} MiB/h, growth second quarter to last {growth:.1} MiB (report-only, never judged); live heap max {:.1} MiB, slope {hslope:.2} MiB/h, growth {hgrowth:.1} MiB; footprint max {:.1} MiB, slope {fslope:.2} MiB/h, growth {fgrowth:.1} MiB",
            rss_samples.len(),
            rss_max as f64 / 1048576.0,
            heap_max as f64 / 1048576.0,
            foot_max as f64 / 1048576.0
        );
        let mut tl = String::new();
        for (name, (max, cap)) in &table_max {
            let qs: Vec<String> = table_quarters
                .iter()
                .map(|q| q.get(name).map_or("-".into(), |v| v.to_string()))
                .collect();
            let _ = write!(tl, " {name} {max}/{cap} [{}]", qs.join(" "));
        }
        let _ = writeln!(report, "TABLES (max/cap [by quarter]){tl}");
        drop(c);
        Outcome {
            failures,
            failed,
            events,
            end_ms,
            report,
        }
    }

    fn ev_name(e: &Ev) -> &'static str {
        match e {
            Ev::Flow { .. } => "flow",
            Ev::Stop { .. } => "stop",
            Ev::Cut { .. } => "cut",
            Ev::Burst { .. } => "burst",
            Ev::Mtu { .. } => "mtu",
            Ev::Addr { .. } => "addr",
            Ev::Route { .. } => "route",
            Ev::Restart { .. } => "restart",
            Ev::Connect { .. } => "connect",
            Ev::SockErr { .. } => "sockerr",
            Ev::Idle => "idle",
            Ev::Alloc => "alloc",
        }
    }

    fn errno_of(enobufs: bool) -> i32 {
        #[cfg(target_os = "linux")]
        {
            if enobufs { 105 } else { 11 }
        }
        #[cfg(target_os = "macos")]
        {
            if enobufs { 55 } else { 35 }
        }
    }

    /// The slope of the resident memory after the first tenth (MiB an hour), its growth
    /// from the second quarter's mean to the last quarter's (MiB), and its most.
    fn rss_verdict(s: &[(f64, u64)]) -> (f64, f64, u64) {
        let max = s.iter().map(|x| x.1).max().unwrap_or(0);
        if s.len() < 8 {
            return (0.0, 0.0, max);
        }
        let tail = &s[s.len() / 10..];
        let n = tail.len() as f64;
        let mx = tail.iter().map(|x| x.0).sum::<f64>() / n;
        let my = tail.iter().map(|x| x.1 as f64).sum::<f64>() / n;
        let sxy: f64 = tail.iter().map(|x| (x.0 - mx) * (x.1 as f64 - my)).sum();
        let sxx: f64 = tail.iter().map(|x| (x.0 - mx).powi(2)).sum();
        let slope = if sxx > 0.0 {
            sxy / sxx * 3600.0 / 1048576.0
        } else {
            0.0
        };
        let q = s.len() / 4;
        let mean =
            |v: &[(f64, u64)]| v.iter().map(|x| x.1 as f64).sum::<f64>() / v.len().max(1) as f64;
        let growth = (mean(&s[3 * q..]) - mean(&s[q..2 * q])) / 1048576.0;
        (slope, growth, max)
    }

    /// Makes this millisecond's packets of every live flow.
    fn make_traffic(w: &mut World, now: u64) -> u64 {
        let mut c = w.checker.lock().expect("the checker");
        let mut made = 0;
        let mut out: Vec<(usize, usize, Vec<u8>)> = Vec::new();
        for f in c.flows.iter_mut().flatten() {
            if !f.live {
                continue;
            }
            let t = template(f.id, f.src, f.dst, f.tcp, f.v6);
            let hl = if f.v6 { 40 } else { 20 } + if f.tcp { 20 } else { 8 };
            let lane = f.lane;
            match (f.kind, f.tcp) {
                (Kind::Latency, _) if now.is_multiple_of(10) => {
                    let len = HEAD + (f.next % 100) as usize;
                    out.push((
                        f.src,
                        lane,
                        t.read(f.next as u16, 0, ACK, &payload(f.id, f.next, 0, len)),
                    ));
                    f.next += 1;
                    made += 1;
                }
                (Kind::Bulk | Kind::Elephant, true) => {
                    let (supers, segs) = match f.kind {
                        Kind::Elephant => (4, 32),
                        _ if now.is_multiple_of(2) => (1, 8),
                        _ => (0, 0),
                    };
                    let seg = if f.v6 { TCP_SEG_V6 } else { TCP_SEG_V4 } - 20;
                    for _ in 0..supers {
                        let mut data = Vec::with_capacity(seg * segs);
                        for i in 0..segs as u64 {
                            data.extend_from_slice(&payload(
                                f.id,
                                f.next + i,
                                f.tcp_next.wrapping_add((i as usize * seg) as u32),
                                seg,
                            ));
                        }
                        out.push((
                            f.src,
                            lane,
                            t.super_packet(f.next as u16, f.tcp_next, ACK, &data, seg as u16),
                        ));
                        f.next += segs as u64;
                        f.tcp_next = f.tcp_next.wrapping_add((seg * segs) as u32);
                        made += segs as u64;
                    }
                }
                (Kind::Bulk | Kind::Elephant, false) => {
                    let k = if f.kind == Kind::Elephant { 160 } else { 2 };
                    for _ in 0..k {
                        let len = f.inner - hl;
                        out.push((
                            f.src,
                            lane,
                            t.read(f.next as u16, 0, ACK, &payload(f.id, f.next, 0, len)),
                        ));
                        f.next += 1;
                        made += 1;
                    }
                }
                _ => {}
            }
        }
        drop(c);
        for (m, lane, p) in out {
            if let Some(l) = w.machines[m].lanes.get_mut(lane) {
                l.tun_mut().input.push_back(p);
            }
        }
        made
    }

    /// Key erasure: each (machine, peer)'s previous lane keys go within 3 s of coming,
    /// and no session index lives past `REJECT_AFTER`. Returns the most key phases seen
    /// on one lane, the sessions newly seen, and the most handshakes with one peer.
    fn check_keys(w: &mut World) -> (u64, u64, u64) {
        let now = w.now;
        let n = w.machines.len();
        let mut fails = Vec::new();
        let mut notes = Vec::new();
        let mut new_sessions = 0;
        let mut ku = 0;
        let mut hs = 0;
        for m in 0..n {
            let ids: Vec<(usize, [u8; 16])> = (0..n)
                .filter(|j| *j != m)
                .map(|j| (j, w.machines[j].key.peer_id))
                .collect();
            let mach = &mut w.machines[m];
            let Some(l0) = mach.lanes.first() else {
                continue;
            };
            let ep = l0.endpoint();
            for (j, id) in &ids {
                let count = ep.previous_lane_keys(id, Slot::Current).unwrap_or(0);
                // The rule before job 20, kept to compare: the keys counted over every
                // lane, held while the count neither rose nor went to 0. It can't tell
                // one lane's key erased and another's new one within a sample from one
                // key held on: it only notes, and the lane by lane rule below decides.
                match mach.prev_keys.iter_mut().find(|x| x.0 == *j) {
                    Some(e) => {
                        if count != e.1 {
                            if count > e.1 || count == 0 {
                                e.2 = now;
                            }
                            e.1 = count;
                        } else if count > 0 && now > e.2 + PREVIOUS_KEY_LIMIT_MS {
                            notes.push(format!(
                                "machine {m}, peer {j}: {count} previous lane keys held for {} ms (the count's rule)",
                                now - e.2
                            ));
                            e.2 = now;
                        }
                    }
                    None => mach.prev_keys.push((*j, count, now)),
                }
                // Lane by lane: a receiving lane gets a previous key when its phase moves
                // (K5P §7), so there may be no more of them than lanes whose phase moved
                // in the last `PREVIOUS_KEY_LIMIT_MS`. Each lane's phase is the highest
                // the forwarders handed this machine for the current session.
                let Some((index, _)) = ep.session(id, Slot::Current) else {
                    continue;
                };
                let (seen, phase) = w.wires.phases_of(m, index);
                let lk = match mach.lane_keys.iter_mut().find(|x| x.0 == *j) {
                    Some(x) => &mut x.1,
                    None => {
                        mach.lane_keys.push((*j, LaneKeys::default()));
                        &mut mach.lane_keys.last_mut().expect("pushed").1
                    }
                };
                if let Some(f) = lk.look(now, count, seen, phase) {
                    notes.push(format!(
                        "machine {m}, peer {j}: {f} (the phases handed over: a cross-check)"
                    ));
                }
                // The property itself, lane by lane: a lane that holds a previous key
                // holds it no later than its own erase instant, plus a tick and a sample
                // (`Endpoint::previous_lane_erase_at`).
                if let Some(lanes) = ep.previous_lane_erase_at(id, Slot::Current)
                    && let Some(f) = over_held(now, &lanes)
                {
                    fails.push(format!("machine {m}, peer {j}: {f}"));
                }
                for slot in Slot::ALL {
                    if let Some((index, _)) = ep.session(id, slot) {
                        match mach.sessions.iter().find(|s| s.0 == *j && s.1 == index) {
                            Some(s) => {
                                if now > s.2 + REJECT_AFTER_MS + 200 {
                                    fails.push(format!("machine {m}, peer {j}: session {index} ({slot:?}) alive {} ms after it was first seen (REJECT_AFTER {REJECT_AFTER_MS})", now - s.2));
                                }
                            }
                            None => {
                                mach.sessions.push((*j, index, now));
                                new_sessions += 1;
                            }
                        }
                    }
                }
            }
            drop(ep);
            // Forget sessions no longer in any slot.
            let alive: Vec<(usize, u32)> = {
                let ep = mach.lanes[0].endpoint();
                ids.iter()
                    .flat_map(|(j, id)| {
                        Slot::ALL
                            .iter()
                            .filter_map(|s| ep.session(id, *s).map(|x| (*j, x.0)))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            };
            mach.sessions.retain(|s| alive.contains(&(s.0, s.1)));
            for p in mach.lanes[0].observer().peers() {
                ku = ku.max(p.counts.key_updates_out);
                hs = hs.max(p.counts.handshakes);
            }
        }
        let mut c = w.checker.lock().expect("the checker");
        for f in fails {
            c.fail("key-erasure", f);
        }
        for n in notes {
            c.count_rule_notes += 1;
            println!("NOTE key-erasure at {now} ms: {n}");
        }
        (ku, new_sessions, hs)
    }

    /// One peer's receiving lanes, for the key-erasure invariant: the phase each was last
    /// seen at, and when it last moved forward (each lane's highest phase handed over for
    /// the current session, [`PhaseSeen`]).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct LaneKeys {
        last: [Option<u8>; 8],
        moved: [Option<u64>; 8],
    }

    impl LaneKeys {
        /// One look at `now`: the session's previous lane keys (`count`) and each lane's
        /// last phase (bit `l` of `seen`: lane `l` has one). A lane's phase one above
        /// the last is a move: it may hold a previous key for `PREVIOUS_KEY_LIMIT_MS`
        /// from then. Any other change (a new session, a late packet of the phase
        /// before) is taken as the lane's phase with no move. A lane holds one previous
        /// key at most, and phases move a minute apart, so a move within the limit of
        /// the lane's last (a late packet of the phase before, then the current phase
        /// again) gives no more time. Returns a failure if more keys are held than lanes
        /// moved within the limit.
        pub fn look(&mut self, now: u64, count: usize, seen: u8, phase: [u8; 8]) -> Option<String> {
            for (l, &p) in phase.iter().enumerate() {
                if seen & (1 << l) == 0 {
                    continue;
                }
                let again =
                    self.moved[l].is_some_and(|t| now.saturating_sub(t) <= PREVIOUS_KEY_LIMIT_MS);
                match self.last[l] {
                    Some(q) if p == q.wrapping_add(1) && !again => self.moved[l] = Some(now),
                    _ => {}
                }
                self.last[l] = Some(p);
            }
            let fresh: Vec<(usize, u64)> = (0..8)
                .filter_map(|l| {
                    self.moved[l]
                        .filter(|t| now.saturating_sub(*t) <= PREVIOUS_KEY_LIMIT_MS)
                        .map(|t| (l, now - t))
                })
                .collect();
            (count > fresh.len()).then(|| {
                format!(
                    "{count} previous lane keys held, {} lanes moved phase in the last {PREVIOUS_KEY_LIMIT_MS} ms (lane, ms ago: {fresh:?}; last moves {:?})",
                    fresh.len(),
                    self.moved
                        .iter()
                        .enumerate()
                        .filter_map(|(l, t)| t.map(|t| (l, now.saturating_sub(t))))
                        .collect::<Vec<_>>()
                )
            })
        }
    }

    /// The key-erasure rule: a lane of `lanes` (each with its erase instant, `Some` while
    /// it holds a previous key) holding one past its instant plus [`ERASE_SLACK_MS`].
    pub fn over_held(now: u64, lanes: &[(u8, Option<u64>)]) -> Option<String> {
        let over: Vec<(u8, u64)> = lanes
            .iter()
            .filter_map(|(l, at)| {
                at.filter(|at| now > at + ERASE_SLACK_MS)
                    .map(|at| (*l, now - at))
            })
            .collect();
        (!over.is_empty()).then(|| {
            format!("a previous lane key held past its erase instant (lane, ms past it): {over:?}")
        })
    }

    /// The key-erasure rule lane by lane, on made-up looks every 100 ms: each lane's
    /// erase instant as `Endpoint::previous_lane_erase_at` gives it. One key held on
    /// fails; one lane's key erased as another's comes doesn't; two lanes with the older
    /// held on fails; a lane that moves while another holds on fails (a move elsewhere
    /// gives it no time); a late packet changes no instant, so the key held on fails.
    fn lane_rule_self_test() -> bool {
        let mut ok = true;
        // The disturbance window: a later event that ends sooner does not cut it short
        // (seed 1001: a burst on pair 1 to 22,824,415, then an address back at
        // 22,820,568 setting 22,823,568).
        let mut c = Checker::new(3);
        c.disturb(1, 22_817_175 + 4_220 + 20 + DISTURBED_MS);
        c.disturb(1, 22_820_568 + DISTURBED_MS);
        let good = c.disturbed[1] == 22_824_415;
        println!(
            "DISTURB a burst's window, then a shorter one: ends at {}, wanted 22824415: {}",
            c.disturbed[1],
            if good { "ok" } else { "WRONG" }
        );
        ok &= good;
        let mut check = |name: &str, f: &dyn Fn(u64) -> [Option<u64>; 2], want: Option<u64>| {
            let mut first = None;
            for t in (0..=6_000u64).step_by(100) {
                let i = f(t);
                let lanes = [(0u8, i[0]), (1u8, i[1])];
                if over_held(t, &lanes).is_some() && first.is_none() {
                    first = Some(t);
                }
            }
            let good = first == want;
            println!(
                "KEY RULE (lane by lane) {name}: first failure at {first:?}, wanted {want:?}: {}",
                if good { "ok" } else { "WRONG" }
            );
            ok &= good;
        };
        // Lane 0 moves at 100 (its instant 3,100) and is never erased.
        let held = |t: u64| (t >= 100).then_some(3_100);
        check("one key held on", &|t| [held(t), None], Some(3_400));
        check(
            "one lane's key, then the other's",
            &|t| match t {
                100..3_100 => [Some(3_100), None],
                3_100..6_100 => [None, Some(6_100)],
                _ => [None, None],
            },
            None,
        );
        check(
            "two lanes, the older held on",
            &|t| [held(t), (2_000..5_000).contains(&t).then_some(5_000)],
            Some(3_400),
        );
        check(
            "lane 1 moves while lane 0 holds on",
            &|t| [held(t), (t >= 3_200).then_some(6_200)],
            Some(3_400),
        );
        check(
            "a late packet is no new instant",
            &|t| [held(t), None],
            Some(3_400),
        );
        ok
    }

    /// The cross-check by phases handed over ([`LaneKeys`]) on made-up looks, every 100 ms
    /// as the soak looks: one key
    /// held past its limit fails; a second lane's key that comes as the first is erased
    /// (the count stays 1) does not, though the count's rule flags it; two lanes, the
    /// older held on, fails. Run with `--self-test`.
    fn key_rule_self_test() -> bool {
        let mut ok = true;
        let mut check = |name: &str, looks: &[(u64, usize, [u8; 2])], want_fail_at: Option<u64>| {
            let mut lk = LaneKeys::default();
            let mut first = None;
            for (t, count, ph) in looks {
                let phase = [ph[0], ph[1], 0, 0, 0, 0, 0, 0];
                if lk.look(*t, *count, 0b11, phase).is_some() && first.is_none() {
                    first = Some(*t);
                }
            }
            let good = first == want_fail_at;
            println!(
                "KEY RULE {name}: first failure at {first:?}, wanted {want_fail_at:?}: {}",
                if good { "ok" } else { "WRONG" }
            );
            ok &= good;
        };
        let every = |from: u64,
                     to: u64,
                     f: &dyn Fn(u64) -> (usize, [u8; 2])|
         -> Vec<(u64, usize, [u8; 2])> {
            (from..=to)
                .step_by(100)
                .map(|t| {
                    let (c, p) = f(t);
                    (t, c, p)
                })
                .collect()
        };
        // Lane 0 moves at 100 and its key is never erased: fails once past the limit.
        check(
            "one key held on",
            &every(0, 6_000, &|t| {
                if t < 100 { (0, [0, 0]) } else { (1, [1, 0]) }
            }),
            Some(100 + PREVIOUS_KEY_LIMIT_MS + 100),
        );
        // Lane 0 moves at 100 (erased at 3,100); lane 1 moves at 3,100: one key all along.
        check(
            "one lane's key, then the other's",
            &every(0, 6_000, &|t| match t {
                0..100 => (0, [0, 0]),
                100..3_100 => (1, [1, 0]),
                3_100..6_100 => (1, [1, 1]),
                _ => (0, [1, 1]),
            }),
            None,
        );
        // Lane 0 moves at 100, lane 1 at 2,000; lane 0's key is never erased.
        check(
            "two lanes, the older held on",
            &every(0, 6_000, &|t| match t {
                0..100 => (0, [0, 0]),
                100..2_000 => (1, [1, 0]),
                2_000..5_000 => (2, [1, 1]),
                _ => (1, [1, 1]),
            }),
            Some(100 + PREVIOUS_KEY_LIMIT_MS + 100),
        );
        // Lane 1 moves (its key counted) just as lane 0's key, held since 100, passes its
        // limit: lane 1's move gives lane 0 no time. (In this form, which compares counts,
        // that holds while lane 1's own key is counted; a move seen on the wire that made
        // no key would hide lane 0's: the per-lane erase instants close that.)
        check(
            "lane 1 moves while lane 0 holds on",
            &every(0, 6_000, &|t| match t {
                0..100 => (0, [0, 0]),
                100..3_200 => (1, [1, 0]),
                _ => (2, [1, 1]),
            }),
            Some(100 + PREVIOUS_KEY_LIMIT_MS + 100),
        );
        // A late packet of the phase before on lane 0, then the current phase again, is
        // no new move: the key held on still fails at its limit.
        check(
            "a late packet is no new move",
            &every(0, 6_000, &|t| match t {
                0..100 => (0, [0, 0]),
                100..1_000 => (1, [1, 0]),
                1_000..1_100 => (1, [0, 0]),
                _ => (1, [1, 0]),
            }),
            Some(100 + PREVIOUS_KEY_LIMIT_MS + 100),
        );
        // The count's rule on the second case: it flags the key lane 1 got at 3,100.
        let mut old = (0usize, 0u64);
        let mut flagged = None;
        for t in (0..=6_000u64).step_by(100) {
            let count = usize::from((100..6_100).contains(&t));
            if count != old.0 {
                if count > old.0 || count == 0 {
                    old.1 = t;
                }
                old.0 = count;
            } else if count > 0 && t > old.1 + PREVIOUS_KEY_LIMIT_MS && flagged.is_none() {
                flagged = Some(t);
            }
        }
        println!(
            "KEY RULE the count's rule on one lane's key, then the other's: flagged at {flagged:?} (a false alarm)"
        );
        ok &= flagged.is_some();
        ok
    }

    /// No allocation per packet: at a frozen clock, after what is due has run, every
    /// live flow's next packets are carried, and the allocations inside the passes are
    /// counted. Returns the packets delivered, the allocations, whether anything off the
    /// steady path was counted meanwhile, and what changed.
    fn alloc_probe(w: &mut World) -> (u64, u64, bool, String) {
        // Let what is due run, and the wire settle, at this instant.
        for _ in 0..5 {
            w.step();
        }
        let key = |s: &Stats| {
            [
                s.probes_in,
                s.probes_out,
                s.held,
                s.control_waited,
                s.established,
                s.ticks,
                s.fragments,
                s.duplicated,
                s.icmp_sent,
                s.net_changes,
                s.lanes_quiet,
                s.send_failed,
                s.hold_dropped,
            ]
        };
        let before: Vec<_> = (0..w.machines.len()).map(|m| key(&w.stats(m))).collect();
        let d0 = w.checker.lock().expect("the checker").delivered;
        let mut allocs = 0;
        for _ in 0..20 {
            make_traffic(w, w.now - w.now % 10);
            allocs += w.step();
        }
        let after: Vec<_> = (0..w.machines.len()).map(|m| key(&w.stats(m))).collect();
        let d1 = w.checker.lock().expect("the checker").delivered;
        let off = before != after;
        let detail = if off {
            format!("before {before:?} after {after:?}")
        } else {
            String::new()
        };
        (d1 - d0, allocs, off, detail)
    }

    /// No thread spins: every lane of every machine runs the daemon's own loop for
    /// three seconds with nothing to do (each on a thread of its own; the clock is the
    /// wall's, from the run's), and every thread's CPU time is measured. Returns the
    /// busiest thread's share of a core (macOS: the process's), and a note.
    fn idle_check(w: &mut World) -> (f64, String) {
        // Let the flows' last packets land first.
        for _ in 0..50 {
            w.now += 1;
            w.step();
        }
        let base = w.now;
        let window = Duration::from_secs(3);
        let stop = AtomicBool::new(false);
        let t0 = Instant::now();
        let before = cpu_by_thread();
        let mut waits = Vec::new();
        let mut loops: Vec<(f64, f64)> = Vec::new();
        let s0: Vec<Stats> = w
            .machines
            .iter()
            .flat_map(|m| m.lanes.iter().map(Dataplane::lane_stats))
            .collect();
        // The forwarders are pumped by this thread meanwhile (job 21): what the loops send
        // while they run on their own (keepalives, probes, a path's last packets) crosses
        // as it would at any other time, rather than waiting in the forwarders' sockets
        // for the check to end. This thread's own CPU is left out of the measure.
        let main_cpu0 = thread_cpu_ms();
        let (wires, machines) = (&mut w.wires, &mut w.machines);
        let carried0 = wires.received;
        let mut main_cpu = 0.0;
        std::thread::scope(|s| {
            let mut hs = Vec::new();
            for m in machines.iter_mut() {
                for l in &mut m.lanes {
                    let stop = &stop;
                    hs.push(s.spawn(move || {
                        let clock = || base + t0.elapsed().as_millis() as u64;
                        // The loop thread's own CPU time, from its first wait to its last.
                        let mut first: Option<(f64, Instant)> = None;
                        let mut last = (0.0, Instant::now());
                        l.run(stop, clock, |_| {
                            let t = (thread_cpu_ms(), Instant::now());
                            first.get_or_insert(t);
                            last = t;
                        })
                        .expect("the loop runs");
                        first.map_or((0.0, 0.0), |f| {
                            (last.0 - f.0, (last.1 - f.1).as_secs_f64() * 1000.0)
                        })
                    }));
                }
            }
            while t0.elapsed() < window {
                wires.pump(base + t0.elapsed().as_millis() as u64);
                std::thread::sleep(Duration::from_millis(1));
            }
            let mid = cpu_by_thread();
            main_cpu = thread_cpu_ms() - main_cpu0;
            stop.store(true, Ordering::SeqCst);
            waits.push(mid);
            for h in hs {
                loops.push(h.join().expect("a loop thread"));
            }
        });
        let mid = waits.pop().expect("a sample");
        let secs = window.as_secs_f64();
        let mut worst = (0.0f64, String::new());
        let main_tid = format!("/{}", std::process::id());
        for (name, ms) in &mid {
            // This thread pumped the forwarders: not a loop's CPU (Linux: its own entry,
            // the process's id; macOS: its time taken from the process's).
            if name.ends_with(&main_tid) {
                continue;
            }
            let was = before.iter().find(|b| &b.0 == name).map_or(0.0, |b| b.1);
            let mine = if cfg!(target_os = "macos") {
                main_cpu
            } else {
                0.0
            };
            let pct = (ms - was - mine) / (secs * 1000.0) * 100.0;
            if pct > worst.0 {
                worst = (pct, name.clone());
            }
        }
        // Each loop thread by its own clock (both platforms).
        for (k, (cpu, span)) in loops.iter().enumerate() {
            if *span < 1000.0 {
                w.checker.lock().expect("the checker").fail(
                    "spin",
                    format!("loop thread {k} called back over only {span:.0} ms of the {secs} s"),
                );
                continue;
            }
            let pct = cpu / span * 100.0;
            if pct > worst.0 {
                worst = (pct, format!("loop thread {k}"));
            }
        }
        let s1: Vec<Stats> = w
            .machines
            .iter()
            .flat_map(|m| m.lanes.iter().map(Dataplane::lane_stats))
            .collect();
        let (mut waits_n, mut zero, mut idle_wakes) = (0, 0, 0);
        for (a, b) in s0.iter().zip(&s1) {
            waits_n += b.waits - a.waits;
            zero += b.zero_waits - a.zero_waits;
            idle_wakes += b.idle_wakes - a.idle_wakes;
        }
        w.now = base + t0.elapsed().as_millis() as u64;
        let carried = w.wires.received - carried0;
        // Each loop thread by its own clock; and Linux: every thread of the process (the
        // helpers' too; the main thread pumps the forwarders, and is left out); macOS: the
        // whole process, less the main thread's own time.
        let limit = if cfg!(target_os = "linux") { 5.0 } else { 10.0 };
        if worst.0 > limit {
            w.checker.lock().expect("the checker").fail(
                "spin",
                format!("{} used {:.1}% of a core in {secs} s with nothing to do (limit {limit}%); waits {waits_n}, zero waits {zero}, idle wakes {idle_wakes}", worst.1, worst.0),
            );
        }
        (
            worst.0,
            format!(
                "at {base} ms: busiest {} {:.1}% of a core over {secs} s; loops' waits {waits_n}, zero waits {zero}, idle wakes {idle_wakes}; the forwarders carried {carried} datagrams meanwhile (pumped by the main thread, {main_cpu:.0} ms of CPU, left out)",
                worst.1, worst.0
            ),
        )
    }

    // ---------------------------------------------------------------------------------
    // The minimizer.

    /// Shrinks `events` to a shorter list that still fails `kind` (each candidate run from
    /// a fresh start to the failure's clock plus a minute), within `budget` of the wall.
    pub fn minimize(
        o: &Opts,
        events: Vec<(u64, Ev)>,
        kind: &'static str,
        until: u64,
        budget: Duration,
    ) -> (Vec<(u64, Ev)>, u64) {
        let start = Instant::now();
        let mut best = events;
        let mut tries = 0;
        let mut parts = 2usize;
        let fails = |cand: &[(u64, Ev)], tries: &mut u64| -> bool {
            *tries += 1;
            let mut oo = Opts {
                trace: None,
                until_ms: Some(until),
                quiet: true,
                ..o.clone_opts()
            };
            oo.seconds = u64::MAX / 4;
            let out = run(
                &oo,
                Source::List(cand.iter().cloned().collect()),
                Some(kind),
                Duration::from_secs(3600),
            );
            out.failures.iter().any(|f| f.kind == kind)
        };
        while best.len() > 1 && start.elapsed() < budget {
            let chunk = best.len().div_ceil(parts);
            let mut removed = false;
            let mut k = 0;
            while k * chunk < best.len() && start.elapsed() < budget {
                let lo = k * chunk;
                let hi = ((k + 1) * chunk).min(best.len());
                let cand: Vec<(u64, Ev)> = best[..lo].iter().chain(&best[hi..]).cloned().collect();
                if !cand.is_empty() && fails(&cand, &mut tries) {
                    best = cand;
                    removed = true;
                    parts = (parts - 1).max(2);
                    break;
                }
                k += 1;
            }
            if !removed {
                if parts >= best.len() {
                    break;
                }
                parts = (parts * 2).min(best.len());
            }
        }
        (best, tries)
    }

    impl Opts {
        fn clone_opts(&self) -> Opts {
            Opts {
                seconds: self.seconds,
                seed: self.seed,
                machines: self.machines,
                lanes: self.lanes,
                helpers: self.helpers,
                trace: self.trace.clone(),
                trace_ms: self.trace_ms,
                schedule: self.schedule.clone(),
                until_ms: self.until_ms,
                minimize_secs: self.minimize_secs,
                self_test: self.self_test,
                quiet: self.quiet,
                sample_log: self.sample_log,
                watch_from: self.watch_from,
                progress_every: self.progress_every,
                print_schedule: self.print_schedule,
                handshake_log: self.handshake_log,
                keys_kept: self.keys_kept,
                recovery_log: self.recovery_log,
                provider: self.provider.clone(),
            }
        }
    }

    fn print_schedule(title: &str, events: &[(u64, Ev)]) {
        println!("{title} ({} events):", events.len());
        for (at, e) in events {
            println!("  {}", e.to_line(*at));
        }
    }

    /// The minimizer on a planted failure: a schedule of noise with, somewhere in it, a
    /// restart of machine 1 and later a restore of path 1 of pair 0 (the planted failure
    /// is that restore after that restart). The minimizer must find those two events.
    fn self_test(o: &Opts) -> bool {
        let mut rng = Rng::new(o.seed);
        let mut events = Vec::new();
        for i in 0..24u64 {
            let at = 1_000 + i * 400;
            let ev = match rng.below(4) {
                0 => Ev::Route {
                    m: rng.below(3) as usize,
                },
                1 => Ev::Connect { m: 0, peer: 2 },
                2 => Ev::Cut {
                    pair: 1,
                    path: rng.below(2) as usize,
                    on: rng.per_mille(500),
                },
                _ => Ev::Burst {
                    pair: 2,
                    path: 0,
                    ms: 100,
                    loss: 10,
                    dup: 0,
                    reorder: 0,
                    delay: 0,
                },
            };
            events.push((at, ev));
        }
        events.push((3_100, Ev::Restart { m: 1 }));
        events.push((
            7_300,
            Ev::Cut {
                pair: 0,
                path: 1,
                on: false,
            },
        ));
        events.sort_by_key(|e| e.0);
        let mut oo = o.clone_opts();
        oo.self_test = true;
        oo.trace = None;
        let first = run(
            &oo,
            Source::List(events.iter().cloned().collect()),
            Some("planted"),
            Duration::from_secs(600),
        );
        let Some(f) = first.failures.iter().find(|f| f.kind == "planted") else {
            println!("SELF-TEST the planted failure did not fail");
            return false;
        };
        let until = f.at + 100;
        let (small, tries) = minimize(
            &oo,
            events.clone(),
            "planted",
            until,
            Duration::from_secs(300),
        );
        print_schedule(
            &format!(
                "SELF-TEST minimized from {} events in {tries} runs",
                events.len()
            ),
            &small,
        );
        let want = vec![
            (3_100, Ev::Restart { m: 1 }),
            (
                7_300,
                Ev::Cut {
                    pair: 0,
                    path: 1,
                    on: false,
                },
            ),
        ];
        let ok = small == want;
        println!(
            "SELF-TEST {}",
            if ok {
                "passed"
            } else {
                "FAILED: not the two planted events"
            }
        );
        ok
    }

    pub fn main() {
        let o = Opts::parse();
        // A wait that never returns (a lock taken twice, a join that never ends) is a
        // failure with a message, not a silent run to the job's time limit: the
        // self-test's runs are bounded at 600 + 300 s of wall, a soak at its seconds and
        // its minimizer's, so the whole program gets those plus 10 minutes.
        let bound = if o.self_test {
            600 + 300 + 600
        } else {
            o.seconds + o.minimize_secs + 600
        };
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(bound));
            eprintln!(
                "SOAK HUNG: still running {bound} s after it started (its own bound); a wait never returned"
            );
            println!("SOAK HUNG after {bound} s");
            std::process::exit(3);
        });
        if o.self_test {
            if !lane_rule_self_test() || !key_rule_self_test() {
                std::process::exit(1);
            }
            if !self_test(&o) {
                std::process::exit(1);
            }
            return;
        }
        if let Some(until) = o.print_schedule {
            let mut g = Generator::new(o.seed, o.machines, o.lanes);
            let mut all = Vec::new();
            while g.minute * 60_000 <= until {
                all.extend(g.next_minute());
            }
            all.sort_by_key(|e| e.0);
            for (at, e) in all.iter().filter(|e| e.0 <= until) {
                println!("{}", e.to_line(*at));
            }
            return;
        }
        let source = match &o.schedule {
            Some(p) => {
                let text = std::fs::read_to_string(p).expect("the schedule file");
                let list: VecDeque<(u64, Ev)> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.ends_with(':'))
                    .map(|l| Ev::parse(l).unwrap_or_else(|| panic!("a schedule line: {l}")))
                    .collect();
                Source::List(list)
            }
            None => Source::Seed(Generator::new(o.seed, o.machines, o.lanes)),
        };
        println!(
            "SOAK seed {} for {} s ({} machines, {} lanes, {} helpers{})",
            o.seed,
            o.seconds,
            o.machines,
            o.lanes,
            o.helpers,
            if o.keys_kept {
                ", pair keys kept across restarts"
            } else {
                ""
            }
        );
        let out = run(&o, source, None, Duration::from_secs(o.seconds));
        print!("{}", out.report);
        let mut kinds: Vec<&'static str> = out.failures.iter().map(|f| f.kind).collect();
        kinds.dedup();
        for k in [
            "corruption",
            "duplicate",
            "progress",
            "reorder",
            "allocation",
            "memory",
            "spin",
            "key-erasure",
        ] {
            let n = out.failed.get(k).copied().unwrap_or(0);
            println!(
                "INVARIANT {k}: {}",
                if n == 0 {
                    "held".to_string()
                } else {
                    format!("FAILED {n} times")
                }
            );
        }
        if out.failures.is_empty() {
            println!("SOAK PASSED seed {} clock {} ms", o.seed, out.end_ms);
            return;
        }
        for f in out.failures.iter().take(40) {
            println!("FAILURE {} at {} ms: {}", f.kind, f.at, f.detail);
        }
        let first = out.failures[0].clone();
        let upto: Vec<(u64, Ev)> = out
            .events
            .iter()
            .filter(|e| e.0 <= first.at)
            .cloned()
            .collect();
        print_schedule(
            &format!(
                "SCHEDULE seed {} up to the first failure ({} at {} ms)",
                o.seed, first.kind, first.at
            ),
            &upto,
        );
        if o.minimize_secs > 0 {
            let (small, tries) = minimize(
                &o,
                upto,
                first.kind,
                first.at + 60_000,
                Duration::from_secs(o.minimize_secs),
            );
            print_schedule(
                &format!(
                    "MINIMIZED ({} in {tries} runs; replay with --schedule FILE --until-ms {})",
                    first.kind,
                    first.at + 60_000
                ),
                &small,
            );
        }
        println!("SOAK FAILED seed {}", o.seed);
        std::process::exit(1);
    }
}

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    soak::main();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    println!("the soak test runs on Linux and macOS only");
}
