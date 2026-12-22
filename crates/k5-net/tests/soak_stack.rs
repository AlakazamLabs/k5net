//! The whole stack, soaked: two hubs, three members, the signer, a machine outside the
//! roster and two machines that join during the soak, each a WHOLE daemon (`Daemon::with_control`: the real `k5node::Node` on its
//! control thread, two lanes on threads of their own, the relay, the key file, unattended
//! recovery) over a stand-in interface, with real UDP on loopback between them, driven by
//! a seeded schedule of events for a set time, with invariants checked as it runs. A
//! program of its own (no test harness), run by name; built without `dev-static-peers`,
//! so every peer, path and relayed path comes from the control plane and the hubs, as in
//! a release build.
//!
//! **The network** is made by its own tools, as an operator makes it (`k5net network`,
//! `src/tools/`; `tests/network.rs` checks their refusals): each machine makes its keys
//! with `k5net key` on its own disk (`--signer` on the signer host) and writes its
//! record; the admin's machine (alpha) makes two tokens, the standby key, `network.conf`
//! (the hubs' tunnel addresses in it) and entry 0, approved by both tokens; the signer
//! host co-signs it and writes the signer's start-up state (signer time 0, an empty
//! record); every hub and member starts from it (`network start`). **The signer is the
//! daemon's own signer role** (`role signer`): its node signs a heartbeat every 60
//! seconds with its signer key (control §5.2), each through the daemon's `SignNow`, after
//! catching up its time from the hubs at each start. Nothing of the network is written
//! by this program.
//!
//! **The network's changes**, once it has settled, while the traffic runs: two machines
//! join (delta, then echo: `k5net add` on alpha, `cosign-invite` at the signer's console,
//! `invite issue`, `k5net join <line-file>` on the joiner, the two CHECK CODEs compared,
//! `invite decide … yes`, the add approved by both token key files with `k5net approve`
//! and sent with `publish 23`); the leases of the role server change (both tokens); and
//! echo is removed (one token). Every command goes through the command line's own code
//! to the daemon's real control socket. Epochs 1 to 4.
//!
//! **The paths.** Alpha-bravo and bravo-charlie are DIRECT pairs: each lane's path between
//! them goes through a forwarder of this program (so it can be cut), and their data is on
//! a direct path once their candidates are validated. Alpha-charlie is RELAYED ONLY: what
//! each would send to the other's address goes to a socket nobody reads, so everything
//! between them goes through a hub. Every pair carries data both ways all the time: two
//! flows each way (IPv4 and IPv6), 500 packets a second each (`--rate`), of a length made from the
//! flow and the packet's number; each flow ends after 2 to 10 minutes and a new one
//! takes its place. The machine outside the roster (the "outsider") has a key file of its
//! own and the three members as static peers at their real sockets, and keeps trying to
//! reach them, with traffic of its own.
//!
//! **The events** (the schedule made from the seed, the five kinds in a shuffled order
//! each round, one at a time, after the network has settled and a quiet gap of 20 to 60
//! s): a member restart (clean or a crash); a hub restart (clean or a crash; started
//! again at once); the signer silent for 30 to 240 s (its daemon stopped, then started
//! again from its disk); a member restart while the signer is silent (the re-arm,
//! control §6.3 rule 7; the signer back 10 to 60 s later); a cut of both lanes of one
//! direct pair's path for 2 to 15 s.
//!
//! **The invariants**, checked as it runs (a failure names its invariant, its time and
//! the seed). The eight of `tests/soak.rs`, as they apply to whole daemons on the
//! process's clock:
//!
//! - **corruption**: every inner packet written to a stand-in interface is byte-identical
//!   to the one its flow made for that number, at its flow's machine, from its flow's
//!   addresses and ports;
//! - **duplicate**: none arrives twice;
//! - **progress**: a live flow delivers within [`PROGRESS_MS`] of its start, of the last
//!   event that disturbed its pair, of its machines' last start and of its last delivery;
//! - **reorder**: none within a flow, but within [`DISTURBED_MS`] of an event that
//!   disturbed its pair, of a change of the path either machine sends the pair's data
//!   on (its kind, direct or relayed, or for one lane another path of the same kind:
//!   another hub's relayed path, another direct path), or of a failover copy (Paths §5:
//!   the path in use Suspect while another is Validated;, as ruled; the
//!   sampler and its rule are `tests/sampler`, tested by `tests/soak_sampler.rs`, and
//!   every reorder judged has the pair's path events of the 5 s before it printed,
//!   `PATHEVENTS`), or of a change of the lanes the pair's session agreed that a machine's
//!   configured lanes made (seen every 100 ms; such a change is a disturbance as a cut is
//!   in the soak). Judged in the order the receiving machine's lanes wrote the packets
//!   to its interface (the stand-in kernel numbers each write, and drains its queues
//!   under the lock the writes take): not in the order it happens to drain its queues,
//!   one after the other, which put one flow's packets from two lanes out of order
//!   whenever a turn came late on a loaded host;
//! - **allocation**: the daemons' lane threads (counted by this program's allocator, by
//!   thread name), over the quiet windows of 5 s. At [`ALLOC_PER_PACKET_RATE`] packets a
//!   second a flow and above: at most one block per ten packets carried, in every window
//!   that carried 1,000 packets or more. Below it, blocks per SECOND (what the timers
//!   allocate does not shrink with the traffic): at most [`ALLOC_WORST_PER_S`] in any
//!   window, and at most [`ALLOC_MEAN_PER_S`] over all of them (measured
//!   mean 238, worst 386 on Linux at 100 a flow). The soak's own rule (any
//!   allocation in a pass at a frozen clock, unless something off the steady path ran)
//!   needs a clock that can be stopped; here timers run, so each window is also
//!   classed (none, with something off the steady path counted, or with nothing else
//!   counted) and the classes are reported, with the blocks a second. What the lanes'
//!   timers and control frames allocate does not grow with the packets (job 33, Linux,
//!   after the path manager's per-tick allocations were removed: 430 to 470 blocks a
//!   second at 100 packets a second a flow, 460 at 500; about half of it is k5-p's
//!   `Endpoint::tick`), so at 100 packets a second a
//!   flow it alone was 0.18 to 0.23 blocks a packet, and at 500 about 0.04; an
//!   allocation per packet on even a third of the traffic (at 100 a flow, about 800
//!   blocks a second) goes over either bound;
//! - **memory**: every table of every lane (the loop's `Tables`, read by the lanes once
//!   a second) and of every path manager against a cap, every 10 s; the daemons' live
//!   heap (this program's allocator's count, less what its own replay record holds) may
//!   not grow more than 4 MiB, and the physical footprint less the resident pages of the
//!   blocks of 128 KiB or more not more than 16 MiB, from the second quarter of the run
//!   to the last; the whole footprint and the resident size are reported only. Those
//!   blocks are mostly the data loop's batch slabs, made zeroed at a daemon's start and
//!   written only as deep as its batches go: their pages become resident when a starved
//!   lane reads a deeper batch, or when a restarted daemon's slabs are zeroed in memory
//!   the allocator kept, a rise bounded by their size,
//!   `soak-memory`). Their bytes are judged with the live heap; on Linux with glibc each
//!   is given its own mapping (the allocator's threshold fixed, `own_mappings`), so a
//!   freed slab leaves the footprint rather than staying behind as dirty free memory;
//! - **spin**: every 20 minutes, the traffic paused, each daemon thread's CPU over 3 s
//!   with no data (Linux: every thread but this program's own, at most 5% of a core;
//!   macOS: each lane thread by its own clock and the process less this program's own
//!   threads, at most 10%);
//! - **key-erasure**: every 100 ms, a lane that holds a previous key holds it no later
//!   than its erase instant plus [`ERASE_SLACK_MS`], and no session is kept past
//!   `REJECT_AFTER` from when it was first seen.
//!
//! And seven of the whole stack:
//!
//! - **recovery**: every pair carries data again, both ways, within [`RECOVERY_MS`] of
//!   each event (all five kinds are ones the spec says the network recovers from);
//! - **admission**: no machine ever admits a peer the roster doesn't: every `Admit` of
//!   every node names a roster machine; every second, no data loop holds a peer outside
//!   the roster, none has a session with the outsider, and no packet of the outsider is
//!   ever delivered. The one peer outside the roster a data loop may hold is a join
//!   principal (K5P §4.9, control §9.2: the hub admits a joiner on a join session under
//!   an invite), and only for as long as a join session can live: from when it is first
//!   seen on one, REJECT_AFTER (a join session is never rekeyed) and
//!   [`PRINCIPAL_SLACK_MS`]. A data loop holds a peer while its id map has it
//!   (`has_peer`);
//! - **slots**: the slot a peer the data loop no longer holds had (a removed member, a
//!   join principal) is freed once k5-p holds nothing of it, and listed no more: none is
//!   listed for longer than [`SLOT_FREE_MS`] after it is first seen so, and each
//!   machine's table ends as many slots as it holds peers, but for the free ones the next
//!   peers take (`SLOTS`);
//! - **replay**: every input each node was given in a life (from its `Start` to its stop)
//!   is recorded, and replayed against a new `k5node::Node` after the life ends: the
//!   same effects, in the same order (compared by a hash of their trace lines). The
//!   operator's commands are inputs too, and each signature the node asks for (the
//!   signer's heartbeats, a device signature) is recorded with the fresh bytes it drew
//!   and replayed with the machine's key from its disk and the same bytes. A life
//!   longer than [`REPLAY_MAX`] inputs is replayed for its first [`REPLAY_MAX`];
//! - **policy**: no packet the access rules refuse is ever delivered
//!   (`spec/k5net-policy-v1.md` §3). The roster's rules let every member reach every
//!   other on UDP port 5001, the flows' port, and nothing else; with every tenth batch of
//!   each flow goes one packet to port [`REFUSED_PORT`], which no rule allows. None may
//!   reach any interface; the senders' own checks refuse them, and their senders are told
//!   with ICMP "administratively prohibited" (counted, and shown in the `POLICY` line);
//! - **lanes**: every normal session between two members agrees the smaller of the two
//!   machines' configured lanes (a pair's lane count comes from its machines,
//!   never from the path a handshake was made over), seen every 100 ms. Only a change of
//!   a machine's configured lanes (at a restart; the schedule makes none today) changes
//!   it, and such a change is a disturbance of the pair;
//! - **lease**: the signer's heartbeats lease the members throughout: once the network has
//!   settled, every second, each member's own node says its lease holds (the lease of its
//!   role in its roster, `k5node::Node::lease_holds`), from [`LEASE_GRACE_MS`] after its
//!   daemon's start (a joined member: from [`JOINED_LEASE_GRACE_MS`] after its join
//!   ended); and at the end, every member that joined during the soak and was not removed
//!   has a valid lease, has accepted heartbeats, and every member of entry 0 lets data go
//!   to it;
//! - **removal**: from [`REMOVAL_MS`] after a machine holds the removal's epoch, its data
//!   loop holds the removed member no more and no lane of it has a session with it; and
//!   no node that holds that epoch ever admits it (with **admission**).
//!
//! **Run (a compute job, never on a Mac):**
//!
//! ```text
//! cargo test --locked -p k5-net --profile host-test --test soak_stack -- --seconds 7200 --seed 1
//! ```
//!
//! Options: `--seconds N` (wall-clock seconds, the whole run; 600; no event starts that
//! could not end within it), `--seed N` (from the clock if not
//! given; printed), `--print-schedule N` (the seed's first N events, and exit),
//! `--alloc-trace N` (every Nth block a lane thread allocates is traced, and the call
//! sites printed at the end by count), `--rate N` (each flow's packets a second; 500, at
//! least 100), `--memory-trace` (every memory sample printed, a `MEMSAMPLE` line, with
//! the allocator's own counts on Linux), `--plant-leak-kib N` (a planted failure: at each
//! memory sample N KiB in blocks of 64 KiB are taken from the C allocator, written and
//! never freed, a leak the live heap cannot see, as a C library's would be; the memory
//! invariant must fail). The
//! daemons' own log lines go to stderr; the soak's lines to stdout.

mod common;
mod sampler;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod stack {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::io::{self, IoSlice};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::net::UnixDatagram;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use super::common::free_ports;
    use super::sampler::{self, DISTURBED_MS, Drained, Look, PathWatch, SEEN_LATE_MS, Seen};
    use k5net_daemon::Peer;
    use k5net_daemon::clock::Clock;
    use k5net_daemon::config::Config;
    use k5net_daemon::control::{self, Access};
    use k5net_daemon::daemon::{Daemon, Device, Live, Opened};
    use k5net_daemon::dataplane::{Stats, Tables};
    use k5net_daemon::hex;
    use k5net_daemon::keyfile;
    use k5net_daemon::node::run::{self, OwnedCommand};
    use k5net_daemon::node::{
        Answer, Command, ControlNode, Effect, ExportKind, FileId, FreshBytes, Input, JoinFrom, Key,
        KeyError, KeyKind, Missing, Now, OwnRecord, PeerId, ReadId, Role, SessionKind, WriteId,
    };
    use k5net_daemon::tools;
    use k5net_io::{GroConfig, PacketSink, PacketSource, VNET_HDR_LEN, csum};
    use k5node::Counts;
    use k5node::files;
    use k5p::session::{Kind, REJECT_AFTER_MS};
    use k5p_crypto::{Provider, RustCrypto};

    const P: RustCrypto = RustCrypto;

    // -------------------------------------------------------------------------------------
    // Numbers.

    /// Every pair carries data again within this long of each event (the recovery target
    /// is 30 s, `tests/recovery.rs`; the 5 s above it guard against a flake on a loaded
    /// host).
    const RECOVERY_MS: u64 = 35_000;
    /// A live flow delivers within this long of its start, of the last event that
    /// disturbed its pair, of its machines' last start and of its last delivery (the
    /// soak's bound).
    const PROGRESS_MS: u64 = 90_000;
    /// A lane's previous key may outlive its erase instant by this much: a tick and a
    /// sample (the soak's).
    const ERASE_SLACK_MS: u64 = 100 + 100;
    /// A member's own node must say its lease holds from this long after its daemon
    /// started (a heartbeat handed over at a hub's session, or a re-arm, comes well
    /// within it: the data's recovery is judged on the same bound).
    const LEASE_GRACE_MS: u64 = RECOVERY_MS;
    /// A joined member's, from when its join ended: the signer's next heartbeat (one a
    /// minute, control §5.2) and a margin.
    const JOINED_LEASE_GRACE_MS: u64 = 60_000 + RECOVERY_MS;
    /// How long after a machine applied a removal no session with the removed member
    /// may be left on it.
    const REMOVAL_MS: u64 = 10_000;
    /// A join principal may outlive its join session's REJECT_AFTER by this much (the
    /// checks run once a second; erasing is the lane's next turn).
    const PRINCIPAL_SLACK_MS: u64 = 10_000;
    /// How long a slot whose peer the data loop no longer holds may stay listed: it is
    /// freed at once when nothing of the peer is left in k5-p, else at the loop's sweep
    /// once a second after that (the checks run once a second).
    const SLOT_FREE_MS: u64 = 10_000;
    /// Lanes of every machine.
    const LANES: usize = 2;
    /// The traffic goes out this often, each flow's packets for the interval at once.
    const FLOW_EVERY_MS: u64 = 10;
    /// Each flow's packets a second (`--rate`).
    static RATE: AtomicU64 = AtomicU64::new(500);
    /// With `--memory-trace`: every memory sample (5 s) printed as a `MEMSAMPLE` line, with
    /// the allocator's own count of what it holds (Linux) and the anonymous memory by kind
    /// of mapping.
    static MEMORY_TRACE: AtomicBool = AtomicBool::new(false);
    /// With `--plant-leak-kib N`: N KiB leaked through the C allocator at each memory
    /// sample.
    static PLANT_LEAK_KIB: AtomicU64 = AtomicU64::new(0);
    /// The numbers a flow remembers having seen, behind its highest.
    const WINDOW: usize = 4096;
    /// A node's life is replayed for at most this many inputs.
    const REPLAY_MAX: usize = 400_000;
    /// When a `SLOW` line is printed for an event not yet recovered, from the event.
    const SLOW_MARKS_MS: [u64; 4] = [5_000, 15_000, 25_000, 35_000];
    /// The traffic is paused and the threads measured this often.
    const IDLE_EVERY: Duration = Duration::from_secs(20 * 60);
    /// What an event takes beyond its own length: the 35 s it is judged for, and a margin
    /// (`Ev::most`).
    const EVENT_MARGIN: u64 = RECOVERY_MS / 1000 + 30;
    /// The allocation windows.
    const ALLOC_WINDOW_MS: u64 = 5_000;
    /// A flow's packets a second (`--rate`) from which the lane threads' allocations are
    /// judged per packet (at most one block per ten); below it, per second.
    const ALLOC_PER_PACKET_RATE: u64 = 500;
    /// Below [`ALLOC_PER_PACKET_RATE`]: the most blocks a second on the lane threads in
    /// any quiet window, and over all of them.
    const ALLOC_WORST_PER_S: f64 = 500.0;
    const ALLOC_MEAN_PER_S: f64 = 300.0;
    /// The test's packets: this, then the flow and the number.
    const MAGIC: &[u8; 8] = b"k5-stack";
    const HEAD: usize = 8 + 4 + 8;
    /// The flows' destination port: the one port the roster's rules allow.
    const FLOW_PORT: u16 = 5001;
    /// A port no rule allows: the policy invariant's packets go there.
    const REFUSED_PORT: u16 = 5002;
    /// One refused packet a flow goes with every this many batches.
    const REFUSED_EVERY: u64 = 10;

    fn now_ms() -> u64 {
        Clock::process().now_ms()
    }

    fn short(id: &PeerId) -> String {
        hex::encode(&id[..4])
    }

    fn hash8(b: &[u8]) -> [u8; 8] {
        let mut out = [0u8; 8];
        out.copy_from_slice(&P.hash(&[b])[..8]);
        out
    }

    // -------------------------------------------------------------------------------------
    // Allocations: the heap's live bytes on every thread, and the blocks the daemons' lane
    // threads allocate.

    static LIVE: AtomicU64 = AtomicU64::new(0);
    static LANE_ALLOCS: AtomicU64 = AtomicU64::new(0);
    /// Live bytes in blocks of [`LARGE`] or more: what the system allocator gives its own
    /// mapping, whose pages are resident only once written (the `FOOTPRINT` lines).
    static LIVE_LARGE: AtomicU64 = AtomicU64::new(0);
    const LARGE: usize = 128 * 1024;

    /// Every live block of [`LARGE`] or more, by address and size, so the sampler can ask
    /// the kernel which of their pages are resident ([`large_resident`]). Such a block is
    /// most often made zeroed (`vec![0; n]`, the data loop's batch slabs): from memory the
    /// allocator has fresh from the system, none of its pages is resident until written.
    /// A few dozen are live at once; a full table is a failure of the soak, not a guess.
    struct Larges {
        at: [(usize, usize); LARGES_MAX],
        n: usize,
        full: bool,
    }
    const LARGES_MAX: usize = 2048;
    static LARGES: Mutex<Larges> = Mutex::new(Larges {
        at: [(0, 0); LARGES_MAX],
        n: 0,
        full: false,
    });

    /// A block of `size` bytes at `ptr` is now live (`add`) or freed. Takes a lock and
    /// never allocates (it runs inside the allocator).
    fn large(ptr: *mut u8, size: usize, add: bool) {
        if size < LARGE || ptr.is_null() {
            return;
        }
        let mut l = LARGES.lock().unwrap_or_else(PoisonError::into_inner);
        if add {
            LIVE_LARGE.fetch_add(size as u64, Ordering::Relaxed);
            if l.n < LARGES_MAX {
                let n = l.n;
                l.at[n] = (ptr as usize, size);
                l.n += 1;
            } else {
                l.full = true;
            }
        } else {
            LIVE_LARGE.fetch_sub(size as u64, Ordering::Relaxed);
            let n = l.n;
            if let Some(i) = l.at[..n].iter().position(|b| b.0 == ptr as usize) {
                l.at.swap(i, n - 1);
                l.n -= 1;
            }
        }
    }

    /// Linux with glibc: every block of [`LARGE`] or more gets a mapping of its own, now
    /// and for the whole run. glibc starts with that threshold but raises it to the size
    /// of each such block freed (up to 32 MiB); after the first daemon restart the next
    /// daemon's slabs come out of the heap, are zeroed by writing (calloc of reused
    /// memory) and, once freed, stay resident as free memory: a footprint that steps up
    /// at each restart with no byte leaked (`soak-memory`). A threshold set
    /// by `mallopt` is fixed. Elsewhere nothing: there the large blocks' resident pages
    /// are still left out, and a freed one's pages may stay in the footprint.
    fn own_mappings() {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            /// glibc's `M_MMAP_THRESHOLD` (`malloc.h`).
            const M_MMAP_THRESHOLD: i32 = -3;
            unsafe extern "C" {
                fn mallopt(param: i32, value: i32) -> i32;
            }
            // SAFETY: `mallopt` takes two integers; glibc's malloc is safe to tune while
            // threads run, and none but this one runs yet.
            let ok = unsafe { mallopt(M_MMAP_THRESHOLD, LARGE as i32) };
            assert_eq!(ok, 1, "mallopt(M_MMAP_THRESHOLD, {LARGE}) refused");
        }
    }

    /// The planted leak (`--plant-leak-kib`): `kib` KiB in blocks of 64 KiB from the C
    /// allocator (not this program's, so the live heap does not count them), written so
    /// that they are resident, and never freed.
    fn plant_leak(kib: u64) {
        unsafe extern "C" {
            fn malloc(size: usize) -> *mut std::ffi::c_void;
        }
        const BLOCK: usize = 64 * 1024;
        for _ in 0..kib.div_ceil(64) {
            // SAFETY: `malloc` takes a size; a null answer is checked before use.
            let p = unsafe { malloc(BLOCK) }.cast::<u8>();
            assert!(!p.is_null(), "the planted leak's malloc failed");
            // SAFETY: `p` is a fresh block of `BLOCK` bytes.
            unsafe { std::ptr::write_bytes(p, 0xa5, BLOCK) };
            // Seen to escape, or the compiler may drop the block and its writes alike
            // (a run without it leaked nothing).
            std::hint::black_box(p);
        }
    }

    unsafe extern "C" {
        /// The pages of `[addr, addr + len)` resident in memory, one byte a page (bit 0),
        /// into `vec` (Linux and macOS alike; `addr` page-aligned).
        fn mincore(addr: *mut std::ffi::c_void, len: usize, vec: *mut u8) -> i32;
        fn getpagesize() -> i32;
    }

    /// The resident bytes of every live block of [`LARGE`] or more: whole pages inside
    /// each block (a page it shares with a neighbour is left out), as `mincore` sees them.
    /// Panics if the table of blocks was ever full, or `mincore` fails.
    fn large_resident() -> u64 {
        // SAFETY: `getpagesize` takes nothing.
        let page = unsafe { getpagesize() } as usize;
        let mut vec = [0u8; 256];
        let l = LARGES.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            !l.full,
            "more than {LARGES_MAX} live blocks of 128 KiB or more"
        );
        let mut bytes = 0u64;
        for &(ptr, size) in &l.at[..l.n] {
            let start = ptr.div_ceil(page) * page;
            let end = (ptr + size) / page * page;
            let mut at = start;
            while at < end {
                let pages = ((end - at) / page).min(vec.len());
                // SAFETY: `[at, at + pages * page)` lies inside a live block (the lock
                // keeps it from being freed meanwhile), so it is mapped; `vec` holds
                // `pages` bytes.
                let r =
                    unsafe { mincore(at as *mut std::ffi::c_void, pages * page, vec.as_mut_ptr()) };
                assert_eq!(r, 0, "mincore: {}", io::Error::last_os_error());
                bytes += vec[..pages].iter().filter(|b| *b & 1 == 1).count() as u64 * page as u64;
                at += pages * page;
            }
        }
        bytes
    }

    thread_local! {
        /// What this thread is: 0 not looked at yet, 1 a lane thread, 2 another, 3 being
        /// looked at (an allocation made while its name is read is not a lane's).
        static ROLE: Cell<u8> = const { Cell::new(0) };
    }

    fn on_lane() -> bool {
        ROLE.try_with(|r| match r.get() {
            1 => true,
            0 => {
                r.set(3);
                let lane = std::thread::current()
                    .name()
                    .is_some_and(|n| n.starts_with("k5net-lane"));
                r.set(if lane { 1 } else { 2 });
                lane
            }
            _ => false,
        })
        .unwrap_or(false)
    }

    /// With `--alloc-trace N`: every Nth block a lane thread allocates is traced, and the
    /// soak's own frames left out, the first frames of k5net's code kept: where the lanes
    /// allocate, by count.
    static TRACE_EVERY: AtomicU64 = AtomicU64::new(0);
    static TRACES: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

    fn lane_alloc() {
        let n = LANE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        let every = TRACE_EVERY.load(Ordering::Relaxed);
        if every == 0 || !n.is_multiple_of(every) {
            return;
        }
        // Whatever the trace allocates is neither counted nor traced: the thread is marked
        // "being looked at" meanwhile.
        let _ = ROLE.try_with(|r| r.set(3));
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let frames: Vec<&str> = bt
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("at "))
            .filter_map(|l| l.split_once(": ").map(|x| x.1))
            .filter(|f| {
                (f.contains("k5") || f.contains("alloc::"))
                    && !f.contains("soak_stack")
                    && !f.contains("__rust")
            })
            .take(8)
            .collect();
        let key = frames.join(" < ");
        let mut t = TRACES.lock().unwrap_or_else(PoisonError::into_inner);
        *t.get_or_insert_with(HashMap::new).entry(key).or_insert(0) += 1;
        drop(t);
        let _ = ROLE.try_with(|r| r.set(1));
    }

    struct Counting;

    // SAFETY: every method forwards its arguments unchanged to `System`, whose contract
    // is the one the caller already upholds. The counters are static atomics and the
    // thread's role a thread-local `Cell` read with `try_with` (which never panics during
    // a thread's teardown); reading the thread's name may allocate, which re-enters here
    // with the role marked "being looked at" and so does not recurse further.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if on_lane() {
                lane_alloc();
            }
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
            let p = unsafe { System.alloc(layout) };
            large(p, layout.size(), true);
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            large(ptr, layout.size(), false);
            // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if on_lane() {
                lane_alloc();
            }
            LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
            // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
            let p = unsafe { System.alloc_zeroed(layout) };
            large(p, layout.size(), true);
            p
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if on_lane() {
                lane_alloc();
            }
            LIVE.fetch_add(new_size as u64, Ordering::Relaxed);
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            // The old block is taken out of the table before the call (its address may be
            // the new one's) and put back if the call fails.
            large(ptr, layout.size(), false);
            // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
            let p = unsafe { System.realloc(ptr, layout, new_size) };
            if p.is_null() {
                large(ptr, layout.size(), true);
            } else {
                large(p, new_size, true);
            }
            p
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    // -------------------------------------------------------------------------------------
    // This program's own threads' CPU time, so the spin check can leave it out.

    static OWN_CPU: Mutex<Vec<Arc<AtomicU64>>> = Mutex::new(Vec::new());

    /// The calling thread's CPU time, in microseconds.
    fn thread_cpu_us() -> u64 {
        #[cfg(target_os = "linux")]
        let t = k5net_io::linux::thread_cpu_time();
        #[cfg(target_os = "macos")]
        let t = k5net_io::macos::thread_cpu_time();
        t.map_or(0, |d| d.as_micros() as u64)
    }

    /// A slot this thread writes its own CPU time to.
    fn own_cpu_slot() -> Arc<AtomicU64> {
        let s = Arc::new(AtomicU64::new(0));
        OWN_CPU
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&s));
        s
    }

    fn own_cpu_us() -> u64 {
        OWN_CPU
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|s| s.load(Ordering::Relaxed))
            .sum()
    }

    // -------------------------------------------------------------------------------------
    // A small deterministic generator (splitmix64).

    #[derive(Clone)]
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        /// From `lo` to `hi`, both included.
        fn range(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.below(hi - lo + 1)
        }
    }

    fn mix(a: u64, b: u64) -> u64 {
        Rng(a ^ b.rotate_left(29) ^ 0x6A09_E667_F3BC_C908).next()
    }

    // -------------------------------------------------------------------------------------
    // The machines, by index.

    const HUB1: usize = 0;
    const HUB2: usize = 1;
    const ALPHA: usize = 2;
    const BRAVO: usize = 3;
    const CHARLIE: usize = 4;
    const SIGNER: usize = 5;
    const OUTSIDER: usize = 6;
    /// The two machines that join during the soak: delta stays a member to the end;
    /// echo is removed.
    const DELTA: usize = 7;
    const ECHO: usize = 8;
    const MACHINES: usize = 9;
    const MEMBERS: [usize; 3] = [ALPHA, BRAVO, CHARLIE];
    const JOINERS: [usize; 2] = [DELTA, ECHO];
    const NAMES: [&str; MACHINES] = [
        "hub1", "hub2", "alpha", "bravo", "charlie", "signer", "outsider", "delta", "echo",
    ];
    /// The pairs of members: alpha-bravo and bravo-charlie direct, alpha-charlie relayed
    /// only.
    const PAIRS: [(usize, usize); 3] = [(ALPHA, BRAVO), (ALPHA, CHARLIE), (BRAVO, CHARLIE)];
    const DIRECT: [bool; 3] = [true, false, true];

    fn pair_of(a: usize, b: usize) -> usize {
        PAIRS
            .iter()
            .position(|p| *p == (a, b) || *p == (b, a))
            .expect("a pair of members")
    }

    /// The directions of the pairs: (from, to), two per pair.
    fn directions() -> Vec<(usize, usize)> {
        PAIRS
            .iter()
            .flat_map(|(a, b)| [(*a, *b), (*b, *a)])
            .collect()
    }

    // -------------------------------------------------------------------------------------
    // The test's packets.

    /// Each machine's inner addresses.
    #[derive(Clone)]
    struct Inner {
        v4: [[u8; 4]; MACHINES],
        v6: [[u8; 16]; MACHINES],
    }

    #[derive(Clone, Copy, Debug)]
    struct FlowDef {
        id: u32,
        src: usize,
        dst: usize,
        v6: bool,
    }

    /// A flow's packet `seq`: UDP with good checksums, carrying the magic, the flow and the
    /// number, then bytes made from them; its length too is made from them.
    fn make_packet(f: &FlowDef, inner: &Inner, seq: u64) -> Vec<u8> {
        let total = 80 + (mix(u64::from(f.id), seq) % 1000) as usize;
        let (hl, src, dst): (usize, Vec<u8>, Vec<u8>) = if f.v6 {
            (40, inner.v6[f.src].to_vec(), inner.v6[f.dst].to_vec())
        } else {
            (20, inner.v4[f.src].to_vec(), inner.v4[f.dst].to_vec())
        };
        let ulen = total - hl;
        let mut p = vec![0u8; total];
        if f.v6 {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
            p[6] = 17;
            p[7] = 64;
            p[8..24].copy_from_slice(&src);
            p[24..40].copy_from_slice(&dst);
        } else {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            p[4..6].copy_from_slice(&(seq as u16).to_be_bytes());
            p[6] = 0x40;
            p[8] = 64;
            p[9] = 17;
            p[12..16].copy_from_slice(&src);
            p[16..20].copy_from_slice(&dst);
            let c = csum::finish(csum::add(0, &p[..20]));
            p[10..12].copy_from_slice(&c.to_be_bytes());
        }
        let u = hl;
        p[u..u + 2].copy_from_slice(&(40_000 + (f.id % 20_000) as u16).to_be_bytes());
        p[u + 2..u + 4].copy_from_slice(&FLOW_PORT.to_be_bytes());
        p[u + 4..u + 6].copy_from_slice(&(ulen as u16).to_be_bytes());
        let pl = u + 8;
        p[pl..pl + 8].copy_from_slice(MAGIC);
        p[pl + 8..pl + 12].copy_from_slice(&f.id.to_be_bytes());
        p[pl + 12..pl + 20].copy_from_slice(&seq.to_be_bytes());
        let mut r = Rng(mix(u64::from(f.id), seq));
        for chunk in p[pl + HEAD..].chunks_mut(8) {
            let v = r.next().to_be_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        let s = csum::add(csum::pseudo(&src, &dst, 17, ulen), &p[u..]);
        let c = match csum::finish(s) {
            0 => 0xFFFF,
            c => c,
        };
        p[u + 6..u + 8].copy_from_slice(&c.to_be_bytes());
        p
    }

    /// A flow's packet `seq` sent to [`REFUSED_PORT`] in place of the flow's port, with its
    /// UDP checksum made again: a packet the rules refuse.
    fn make_refused(f: &FlowDef, inner: &Inner, seq: u64) -> Vec<u8> {
        let mut p = make_packet(f, inner, seq);
        let (hl, src, dst): (usize, Vec<u8>, Vec<u8>) = if f.v6 {
            (40, p[8..24].to_vec(), p[24..40].to_vec())
        } else {
            (20, p[12..16].to_vec(), p[16..20].to_vec())
        };
        let ulen = p.len() - hl;
        p[hl + 2..hl + 4].copy_from_slice(&REFUSED_PORT.to_be_bytes());
        p[hl + 6..hl + 8].fill(0);
        let c = match csum::finish(csum::add(csum::pseudo(&src, &dst, 17, ulen), &p[hl..])) {
            0 => 0xFFFF,
            c => c,
        };
        p[hl + 6..hl + 8].copy_from_slice(&c.to_be_bytes());
        p
    }

    /// What [`parse`] reads of an inner packet.
    type Parsed<'a> = (bool, usize, u8, &'a [u8], &'a [u8]);

    /// An inner packet's version, header length, protocol, source and destination.
    fn parse(p: &[u8]) -> Option<Parsed<'_>> {
        match p.first()? >> 4 {
            4 if p.len() >= 20 => Some((false, 20, p[9], &p[12..16], &p[16..20])),
            6 if p.len() >= 40 => Some((true, 40, p[6], &p[8..24], &p[24..40])),
            _ => None,
        }
    }

    // -------------------------------------------------------------------------------------
    // The checker: every delivery, the flows, and every failure.

    struct Failure {
        kind: &'static str,
        at: u64,
        detail: String,
    }

    const KINDS: [&str; 16] = [
        "corruption",
        "duplicate",
        "progress",
        "reorder",
        "allocation",
        "memory",
        "spin",
        "key-erasure",
        "recovery",
        "admission",
        "replay",
        "lanes",
        "policy",
        "lease",
        "removal",
        "slots",
    ];

    struct FlowSt {
        def: FlowDef,
        started: u64,
        stopped: Option<u64>,
        next_seq: u64,
        delivered: u64,
        highest: Option<u64>,
        /// Where the highest came from: the lane that wrote it, and its write's order.
        highest_from: (usize, u64),
        /// `seq + 1` of the packet seen at `seq % WINDOW`.
        seen: Vec<u64>,
        last_rx: Option<u64>,
        stall_reported: u64,
    }

    /// A packet delivered behind a later number of its flow, waiting to be judged (a
    /// disturbance may be seen a little after): when, its pair, flow and number, the lane
    /// that wrote it and its write's order, and the same of the flow's highest number.
    struct Late {
        at: u64,
        pair: usize,
        id: u32,
        seq: u64,
        from: (usize, u64),
        highest: u64,
        highest_from: (usize, u64),
    }

    /// The event being judged: the numbers each flow had reached when it began.
    struct Judging {
        at: u64,
        marks: HashMap<u32, u64>,
        /// When each direction (in `directions()` order) first delivered a packet sent at
        /// or after `at`.
        recovered: Vec<Option<u64>>,
    }

    struct Checker {
        inner: Inner,
        flows: BTreeMap<u32, FlowSt>,
        next_id: u32,
        delivered: u64,
        icmp: u64,
        failures: Vec<Failure>,
        failed: BTreeMap<&'static str, u64>,
        judging: Option<Judging>,
        /// Reorders waiting to be judged (a disturbance may be seen a little after):
        /// Reorders waiting to be judged, each a [`Late`].
        pending: Vec<Late>,
        reorders_explained: u64,
        /// Packets handed to the interfaces, by every flow but the outsider's.
        handed: u64,
        duplicates: u64,
        too_old: u64,
        /// Packets of a flow that the stand-in kernel's draining alone put behind a later
        /// number (out of order as drained, not as written): not reorders of the daemon's.
        drained_out_of_order: u64,
        outsider_delivered: u64,
        /// Packets to [`REFUSED_PORT`] handed to the interfaces, and delivered (never).
        refused_handed: u64,
        refused_delivered: u64,
        /// ICMP "administratively prohibited" written to the interfaces.
        prohibited: u64,
    }

    impl Checker {
        fn fail(&mut self, kind: &'static str, detail: String) {
            let at = now_ms();
            *self.failed.entry(kind).or_insert(0) += 1;
            // The first 60, and the first 5 of each kind: a kind that fails only after
            // another has filled the 60 is still shown.
            if self.failures.len() < 60 || self.failed[kind] <= 5 {
                println!("FAILURE {kind} at {at} ms: {detail}");
                self.failures.push(Failure { kind, at, detail });
            }
        }

        fn start_flow(&mut self, src: usize, dst: usize, v6: bool, now: u64) -> u32 {
            let id = self.next_id;
            self.next_id += 1;
            self.flows.insert(
                id,
                FlowSt {
                    def: FlowDef { id, src, dst, v6 },
                    started: now,
                    stopped: None,
                    next_seq: 0,
                    delivered: 0,
                    highest: None,
                    highest_from: (0, 0),
                    seen: vec![0; WINDOW],
                    last_rx: None,
                    stall_reported: 0,
                },
            );
            id
        }

        /// One inner packet written to machine `m`'s interface.
        fn arrived(&mut self, m: usize, p: &[u8], from: (usize, u64), now: u64) {
            let Some((_, hl, proto, src, _)) = parse(p) else {
                self.fail(
                    "corruption",
                    format!("machine {}: not an IP packet ({} bytes)", NAMES[m], p.len()),
                );
                return;
            };
            if proto == 1 || proto == 58 {
                self.icmp += 1;
                // Policy §3.2's answer: IPv4 3/13, IPv6 1/1.
                let answer: [u8; 2] = if proto == 1 { [3, 13] } else { [1, 1] };
                if p.get(hl..hl + 2) == Some(&answer[..]) {
                    self.prohibited += 1;
                }
                return;
            }
            let from_outsider = src == self.inner.v4[OUTSIDER] || src == self.inner.v6[OUTSIDER];
            // The policy invariant: a packet to a port no rule allows reaches nobody.
            if proto == 17
                && p.len() >= hl + 4
                && u16::from_be_bytes([p[hl + 2], p[hl + 3]]) == REFUSED_PORT
            {
                self.refused_delivered += 1;
                self.fail(
                    "policy",
                    format!(
                        "machine {}: a packet to port {REFUSED_PORT}, which no rule allows, delivered ({} bytes)",
                        NAMES[m],
                        p.len()
                    ),
                );
                return;
            }
            if proto != 17 || p.len() < hl + 8 + HEAD || &p[hl + 8..hl + 16] != MAGIC {
                if from_outsider {
                    self.outsider_delivered += 1;
                    self.fail(
                        "admission",
                        format!("machine {}: a packet of the outsider delivered", NAMES[m]),
                    );
                } else {
                    self.fail(
                        "corruption",
                        format!(
                            "machine {}: an inner packet this soak never made ({} bytes, protocol {proto})",
                            NAMES[m],
                            p.len()
                        ),
                    );
                }
                return;
            }
            let id = u32::from_be_bytes(p[hl + 16..hl + 20].try_into().expect("4 bytes"));
            let seq = u64::from_be_bytes(p[hl + 20..hl + 28].try_into().expect("8 bytes"));
            let Some(def) = self.flows.get(&id).map(|f| f.def) else {
                self.fail(
                    "corruption",
                    format!(
                        "machine {}: a packet of no flow ({id}, number {seq})",
                        NAMES[m]
                    ),
                );
                return;
            };
            if def.src == OUTSIDER {
                self.outsider_delivered += 1;
                self.fail(
                    "admission",
                    format!(
                        "machine {}: the outsider's flow {id} delivered number {seq}",
                        NAMES[m]
                    ),
                );
                return;
            }
            if m != def.dst {
                self.fail(
                    "corruption",
                    format!(
                        "flow {id} ({}->{}) number {seq} delivered at {}",
                        NAMES[def.src], NAMES[def.dst], NAMES[m]
                    ),
                );
                return;
            }
            let want = make_packet(&def, &self.inner, seq);
            if p != want.as_slice() {
                let at = p.iter().zip(&want).position(|(a, b)| a != b);
                self.fail(
                    "corruption",
                    format!(
                        "flow {id} ({}->{}) number {seq}: {} bytes, {} made; first difference at {at:?}",
                        NAMES[def.src],
                        NAMES[def.dst],
                        p.len(),
                        want.len()
                    ),
                );
                return;
            }
            let (dup, behind, before) = {
                let f = self.flows.get_mut(&id).expect("the flow");
                let slot = (seq % WINDOW as u64) as usize;
                // Too far behind to tell a duplicate: counted, and judged as a reorder.
                let behind = f.highest.is_some_and(|h| seq + WINDOW as u64 <= h);
                let dup = !behind && f.seen[slot] == seq + 1;
                if dup {
                    (true, behind, None)
                } else {
                    if !behind {
                        f.seen[slot] = seq + 1;
                    }
                    let before = f.highest.filter(|h| seq < *h).map(|h| (h, f.highest_from));
                    if before.is_none() {
                        f.highest = Some(seq);
                        f.highest_from = from;
                    }
                    f.last_rx = Some(now);
                    f.delivered += 1;
                    (false, behind, before)
                }
            };
            if behind {
                self.too_old += 1;
            }
            if dup {
                self.duplicates += 1;
                self.fail(
                    "duplicate",
                    format!(
                        "flow {id} ({}->{}) number {seq} delivered twice",
                        NAMES[def.src], NAMES[def.dst]
                    ),
                );
                return;
            }
            if let Some((highest, highest_from)) = before {
                self.pending.push(Late {
                    at: now,
                    pair: pair_of(def.src, def.dst),
                    id,
                    seq,
                    from,
                    highest,
                    highest_from,
                });
            }
            self.delivered += 1;
            if let Some(j) = &mut self.judging {
                let mark = j.marks.get(&id).copied().unwrap_or(0);
                if seq >= mark {
                    let d = directions()
                        .iter()
                        .position(|x| *x == (def.src, def.dst))
                        .expect("a direction");
                    j.recovered[d].get_or_insert(now);
                }
            }
        }
    }

    // -------------------------------------------------------------------------------------
    // The stand-in interface and kernel.

    struct MemQueue {
        sock: UnixDatagram,
        /// What a write gathers its parts into (after the write's order): made once, so a
        /// lane's write allocates nothing.
        buf: Vec<u8>,
        /// The machine's kernel ends: a write is made under their lock, numbered in the
        /// order of every write to the interface.
        ends: Ends,
    }

    impl PacketSource for MemQueue {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.sock.recv(buf)
        }
    }

    impl PacketSink for MemQueue {
        /// The write, after its order among every write to the machine's interface (8
        /// bytes the stand-in kernel takes off), made under the lock the kernel drains
        /// under: a turn drains every write made before it, and puts them in this order.
        fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            let mut ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
            ends.written += 1;
            self.buf.clear();
            self.buf.extend_from_slice(&ends.written.to_be_bytes());
            for p in parts {
                self.buf.extend_from_slice(p);
            }
            let r = self
                .sock
                .send(&self.buf)
                .map(|n| n.saturating_sub(ORDER_LEN));
            drop(ends);
            if r.is_err() {
                REFUSED.fetch_add(1, Ordering::Relaxed);
            }
            r
        }
    }

    impl AsFd for MemQueue {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.sock.as_fd()
        }
    }

    /// Writes of the lanes the stand-in interfaces refused (their socket full): packets
    /// lost in this program's stand-in for the kernel, not in the daemon.
    static REFUSED: AtomicU64 = AtomicU64::new(0);

    /// The order a write to a stand-in interface carries before its bytes.
    const ORDER_LEN: usize = 8;

    /// A machine's stand-in kernel's ends of its interface's queues, and the writes its
    /// lanes made to them: one interface, whose writes the kernel takes in the order made.
    #[derive(Default)]
    struct KernelEnds {
        socks: Vec<UnixDatagram>,
        written: u64,
    }

    type Ends = Arc<Mutex<KernelEnds>>;

    struct MemDevice {
        kernel_ends: Ends,
    }

    impl Device for MemDevice {
        type Queue = MemQueue;

        fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<MemQueue>> {
            let mut queues = Vec::new();
            let mut ends = self
                .kernel_ends
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            ends.socks.clear();
            for _ in 0..lanes {
                let (d, k) = UnixDatagram::pair()?;
                d.set_nonblocking(true)?;
                k.set_nonblocking(true)?;
                queues.push(MemQueue {
                    sock: d,
                    buf: Vec::with_capacity(70_000),
                    ends: Arc::clone(&self.kernel_ends),
                });
                ends.socks.push(k);
            }
            Ok(Opened {
                queues,
                name: "mem0".into(),
                index: None,
                gro: GroConfig::OFF,
                offloads: "none (a stand-in)".into(),
            })
        }

        fn kernel(&self) -> bool {
            false
        }

        fn exists(&self, _name: &str) -> bool {
            false
        }
    }

    /// A soak flow's packet: its flow and number (as `Checker::arrived` reads them).
    fn flow_number(p: &[u8]) -> Option<(u32, u64)> {
        let (_, hl, proto, _, _) = parse(p)?;
        if proto != 17 || p.len() < hl + 8 + HEAD || &p[hl + 8..hl + 16] != MAGIC {
            return None;
        }
        let id = u32::from_be_bytes(p[hl + 16..hl + 20].try_into().ok()?);
        let seq = u64::from_be_bytes(p[hl + 20..hl + 28].try_into().ok()?);
        Some((id, seq))
    }

    /// A machine's stand-in kernel: what its lanes write is handed to the checker, in
    /// the order they wrote it. A turn drains the queues one after the other under the
    /// lock the lanes write under (so it holds every write made before it), then puts
    /// what it drained back in the order written (`sampler::in_write_order`): the queues
    /// are one interface, and a kernel takes each write as it is made. Drained queue by
    /// queue and judged as drained, one flow's packets written by two lanes were out of
    /// order whenever a turn came late; those are counted apart.
    fn kernel_thread(
        m: usize,
        ends: Ends,
        checker: Arc<Mutex<Checker>>,
        stop: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        std::thread::Builder::new()
            .name(format!("soak-kernel-{m}"))
            .spawn(move || {
                let cpu = own_cpu_slot();
                let mut buf = vec![0u8; 70_000];
                let mut got: Vec<Drained> = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    {
                        let ends = ends.lock().unwrap_or_else(PoisonError::into_inner);
                        for (queue, k) in ends.socks.iter().enumerate() {
                            while let Ok(n) = k.recv(&mut buf) {
                                let at = ORDER_LEN + VNET_HDR_LEN;
                                if n > at {
                                    let order = u64::from_be_bytes(
                                        buf[..ORDER_LEN].try_into().expect("8 bytes"),
                                    );
                                    got.push(Drained {
                                        order,
                                        queue,
                                        flow: flow_number(&buf[at..n]),
                                        bytes: buf[at..n].to_vec(),
                                    });
                                }
                            }
                        }
                    }
                    if got.is_empty() {
                        std::thread::sleep(Duration::from_millis(1));
                    } else {
                        let now = now_ms();
                        let draining = sampler::in_write_order(&mut got);
                        let mut c = checker.lock().unwrap_or_else(PoisonError::into_inner);
                        c.drained_out_of_order += draining;
                        for d in got.drain(..) {
                            c.arrived(m, &d.bytes, (d.queue, d.order), now);
                        }
                    }
                    cpu.store(thread_cpu_us(), Ordering::Relaxed);
                }
            })
            .expect("a kernel thread")
    }

    /// The traffic: every `FLOW_EVERY_MS`, the packets of each live flow whose machine is
    /// up, into its machine's interface (the lane `id % LANES` reads it), unless paused.
    fn generator_thread(
        ends: Vec<Ends>,
        up: Arc<Vec<AtomicBool>>,
        checker: Arc<Mutex<Checker>>,
        paused: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        std::thread::Builder::new()
            .name("soak-gen".into())
            .spawn(move || {
                let cpu = own_cpu_slot();
                let mut next = Instant::now();
                let mut batch = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    next += Duration::from_millis(FLOW_EVERY_MS);
                    if !paused.load(Ordering::Relaxed) {
                        let mut c = checker.lock().unwrap_or_else(PoisonError::into_inner);
                        let inner = c.inner.clone();
                        let mut handed = 0;
                        let mut refused = 0;
                        batch += 1;
                        let per = (RATE.load(Ordering::Relaxed) * FLOW_EVERY_MS / 1000).max(1);
                        for f in c.flows.values_mut() {
                            if f.stopped.is_some() || !up[f.def.src].load(Ordering::Relaxed) {
                                continue;
                            }
                            for _ in 0..per {
                                let seq = f.next_seq;
                                f.next_seq += 1;
                                let mut w = vec![0u8; VNET_HDR_LEN];
                                w.extend_from_slice(&make_packet(&f.def, &inner, seq));
                                let ends = ends[f.def.src]
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if let Some(k) = ends.socks.get(f.def.id as usize % LANES)
                                    && k.send(&w).is_ok()
                                    && f.def.src != OUTSIDER
                                {
                                    handed += 1;
                                }
                            }
                            // The policy invariant's packet, with every tenth batch.
                            if f.def.src != OUTSIDER && batch.is_multiple_of(REFUSED_EVERY) {
                                let mut w = vec![0u8; VNET_HDR_LEN];
                                w.extend_from_slice(&make_refused(&f.def, &inner, f.next_seq));
                                let ends = ends[f.def.src]
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if let Some(k) = ends.socks.get(f.def.id as usize % LANES)
                                    && k.send(&w).is_ok()
                                {
                                    refused += 1;
                                }
                            }
                        }
                        c.handed += handed;
                        c.refused_handed += refused;
                    }
                    cpu.store(thread_cpu_us(), Ordering::Relaxed);
                    let now = Instant::now();
                    if next > now {
                        std::thread::sleep(next - now);
                    } else {
                        next = now;
                    }
                }
            })
            .expect("the generator thread")
    }

    // -------------------------------------------------------------------------------------
    // The forwarders of the direct pairs, one socket per lane, which can be cut.

    struct Forwarder {
        /// Per direct pair: its sockets (one per lane), its two machines' real lane-0
        /// sockets, and whether it is cut.
        pairs: Vec<(Vec<UdpSocket>, SocketAddr, SocketAddr, Arc<AtomicBool>)>,
    }

    fn forwarder_thread(
        f: Forwarder,
        stop: Arc<AtomicBool>,
        carried: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
    ) -> JoinHandle<()> {
        std::thread::Builder::new()
            .name("soak-forward".into())
            .spawn(move || {
                let cpu = own_cpu_slot();
                let mut buf = vec![0u8; 70_000];
                while !stop.load(Ordering::Relaxed) {
                    let mut any = false;
                    for (socks, a, b, cut) in &f.pairs {
                        for (l, s) in socks.iter().enumerate() {
                            let (al, bl) = (lane_addr(*a, l), lane_addr(*b, l));
                            while let Ok((n, from)) = s.recv_from(&mut buf) {
                                any = true;
                                let to = if from == al {
                                    bl
                                } else if from == bl {
                                    al
                                } else {
                                    dropped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                };
                                if cut.load(Ordering::Relaxed) {
                                    dropped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                if s.send_to(&buf[..n], to).is_ok() {
                                    carried.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    if !any {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    cpu.store(thread_cpu_us(), Ordering::Relaxed);
                }
            })
            .expect("the forwarder thread")
    }

    fn lane_addr(a: SocketAddr, l: usize) -> SocketAddr {
        SocketAddr::new(a.ip(), a.port() + l as u16)
    }

    // -------------------------------------------------------------------------------------
    // What each node was given: every input, owned, with a hash of the effects it gave.

    #[derive(Clone)]
    enum Owned {
        Start(Role, PeerId, Option<PeerId>),
        Tick,
        /// A session up, with what the daemon knows of a join session (interface v2.6):
        /// a hub's join session carries it, and the node's answer depends on it.
        Up(PeerId, u32, SessionKind, (u64, [u8; 8]), Option<JoinFrom>),
        Down(PeerId, u32),
        Frame(PeerId, u32, u8, Arc<[u8]>),
        Read(ReadId, FileId, Result<Vec<u8>, Missing>),
        Written(WriteId, FileId),
        WriteFailed(WriteId, FileId, io::ErrorKind),
        Shutdown,
        Command(u64, OwnedCmd),
        SignFailed(KeyKind, KeyError),
        /// Not inputs: what the daemon gives the node beside them (interface v2.11 to
        /// v2.13), each in its order among the inputs.
        Seed([u8; 32]),
        Own(OwnRecord),
        CheckKey([u8; 8], [u8; 32]),
        LongestAbsence(u64),
        /// Not an input: a `sign` call, with the key's kind and the fresh bytes it drew.
        Sign(KeyKind, Vec<u8>),
    }

    /// An operator's command, owned ([`Command`]).
    #[derive(Clone)]
    enum OwnedCmd {
        Status,
        TimeSettle(Option<u64>),
        Export(ExportKind, Vec<u8>),
        Submit(Vec<u8>, Option<[u8; 32]>, bool),
        CosignInvite(Vec<u8>),
        Publish(u8, Vec<u8>),
        Join(String),
        IssueInvite(Vec<u8>, k5node::Secret),
        JoinDecision([u8; 8], bool),
        Rotate([u8; 32], Box<[u8; k5p_crypto::KEM_EK_LEN]>),
        RotateCancel,
    }

    impl OwnedCmd {
        fn of(c: &Command<'_>) -> OwnedCmd {
            match *c {
                Command::Status => OwnedCmd::Status,
                Command::TimeSettle { confirm } => OwnedCmd::TimeSettle(confirm),
                Command::Export { kind, id } => OwnedCmd::Export(kind, id.to_vec()),
                Command::Submit {
                    body,
                    confirm,
                    hub_guard,
                } => OwnedCmd::Submit(body.to_vec(), confirm, hub_guard),
                Command::CosignInvite { approved } => OwnedCmd::CosignInvite(approved.to_vec()),
                Command::Publish { ctype, body } => OwnedCmd::Publish(ctype, body.to_vec()),
                Command::Join { line } => OwnedCmd::Join(line.to_string()),
                Command::IssueInvite { invite, join_psk } => {
                    OwnedCmd::IssueInvite(invite.to_vec(), join_psk.clone())
                }
                Command::JoinDecision { invite_id, yes } => OwnedCmd::JoinDecision(invite_id, yes),
                Command::Rotate { s, ek_s } => OwnedCmd::Rotate(*s, Box::new(*ek_s)),
                Command::RotateCancel => OwnedCmd::RotateCancel,
            }
        }

        fn command(&self) -> Command<'_> {
            match self {
                OwnedCmd::Status => Command::Status,
                OwnedCmd::TimeSettle(confirm) => Command::TimeSettle { confirm: *confirm },
                OwnedCmd::Export(kind, id) => Command::Export { kind: *kind, id },
                OwnedCmd::Submit(body, confirm, hub_guard) => Command::Submit {
                    body,
                    confirm: *confirm,
                    hub_guard: *hub_guard,
                },
                OwnedCmd::CosignInvite(approved) => Command::CosignInvite { approved },
                OwnedCmd::Publish(ctype, body) => Command::Publish {
                    ctype: *ctype,
                    body,
                },
                OwnedCmd::Join(line) => Command::Join { line },
                OwnedCmd::IssueInvite(invite, join_psk) => {
                    Command::IssueInvite { invite, join_psk }
                }
                OwnedCmd::JoinDecision(invite_id, yes) => Command::JoinDecision {
                    invite_id: *invite_id,
                    yes: *yes,
                },
                OwnedCmd::Rotate(s, ek_s) => Command::Rotate { s, ek_s },
                OwnedCmd::RotateCancel => Command::RotateCancel,
            }
        }
    }

    /// Fresh bytes drawn once and recorded, for a signature's replay.
    struct Drawn<'a> {
        from: &'a mut dyn FreshBytes,
        got: Vec<u8>,
    }

    impl FreshBytes for Drawn<'_> {
        fn fill(&mut self, out: &mut [u8]) {
            self.from.fill(out);
            self.got.extend_from_slice(out);
        }
    }

    /// The recorded bytes, given back in order on replay.
    struct Again<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl FreshBytes for Again<'_> {
        fn fill(&mut self, out: &mut [u8]) {
            let end = self.at + out.len();
            let take = &self.bytes[self.at.min(self.bytes.len())..end.min(self.bytes.len())];
            out[..take.len()].copy_from_slice(take);
            out[take.len()..].fill(0);
            self.at = end;
        }
    }

    impl Owned {
        /// The input it was; `None` for a `sign` call.
        fn input(&self) -> Option<Input<'_>> {
            Some(match self {
                Owned::Start(role, me, next) => Input::Start {
                    role: *role,
                    me: *me,
                    next: *next,
                },
                Owned::Tick => Input::Tick,
                Owned::Up(peer, session, kind, roster, join) => Input::SessionUp {
                    peer: *peer,
                    session: *session,
                    kind: *kind,
                    roster: *roster,
                    join: *join,
                },
                Owned::Down(peer, session) => Input::SessionDown {
                    peer: *peer,
                    session: *session,
                },
                Owned::Frame(peer, session, ctype, body) => Input::Frame {
                    peer: *peer,
                    session: *session,
                    ctype: *ctype,
                    body,
                },
                Owned::Read(what, file, result) => Input::Read {
                    what: *what,
                    file: *file,
                    result: result.as_deref().map_err(|m| *m),
                },
                Owned::Written(what, file) => Input::Written {
                    what: *what,
                    file: *file,
                },
                Owned::WriteFailed(what, file, why) => Input::WriteFailed {
                    what: *what,
                    file: *file,
                    why: *why,
                },
                Owned::Shutdown => Input::Shutdown,
                Owned::Command(id, cmd) => Input::Command {
                    id: *id,
                    cmd: cmd.command(),
                },
                Owned::SignFailed(with, why) => Input::SignFailed {
                    with: *with,
                    why: *why,
                },
                Owned::Sign(..)
                | Owned::Seed(_)
                | Owned::Own(_)
                | Owned::CheckKey(..)
                | Owned::LongestAbsence(_) => return None,
            })
        }

        fn brief(&self) -> String {
            match self {
                Owned::Start(role, me, _) => format!("Start {role:?} {}", short(me)),
                Owned::Tick => "Tick".into(),
                Owned::Up(peer, session, kind, _, _) => {
                    format!("SessionUp {} {session} {kind:?}", short(peer))
                }
                Owned::Down(peer, session) => format!("SessionDown {} {session}", short(peer)),
                Owned::Frame(peer, session, ctype, body) => format!(
                    "Frame {} {session} {ctype:#04x} ({} bytes)",
                    short(peer),
                    body.len()
                ),
                Owned::Read(_, file, result) => {
                    format!("Read {} {:?}", file.name(), result.as_ref().map(Vec::len))
                }
                Owned::Written(_, file) => format!("Written {}", file.name()),
                Owned::WriteFailed(_, file, why) => format!("WriteFailed {} {why:?}", file.name()),
                Owned::Shutdown => "Shutdown".into(),
                Owned::Command(id, _) => format!("Command {id}"),
                Owned::SignFailed(with, why) => format!("SignFailed {with:?} {why:?}"),
                Owned::Sign(with, fresh) => format!("sign {with:?} ({} fresh bytes)", fresh.len()),
                Owned::Seed(_) => "seed".into(),
                Owned::Own(_) => "own record".into(),
                Owned::CheckKey(id, _) => format!("check key {}", hex::encode(id)),
                Owned::LongestAbsence(s) => format!("longest absence {s}"),
            }
        }
    }

    /// Every effect as the daemon's trace writes it, bodies by their hash.
    fn describe(effects: &[Effect]) -> Vec<String> {
        let hash = |b: &[u8]| hex::encode(&P.hash(&[b])[..8]);
        effects
            .iter()
            .map(|e| run::describe_effect(e, Some(&hash)))
            .collect()
    }

    fn effects_hash(effects: &[Effect]) -> [u8; 8] {
        hash8(describe(effects).join("\n").as_bytes())
    }

    /// One life of a node: from its `Start` to its stop.
    struct Life {
        name: &'static str,
        /// Its machine's state directory (its keys, for a signature's replay) and id.
        dir: PathBuf,
        me: PeerId,
        started: u64,
        inputs: Vec<(u64, Owned, [u8; 8])>,
        /// Frame bodies, once each (a heartbeat comes from each hub).
        bodies: HashMap<[u8; 8], Arc<[u8]>>,
        /// Bytes held outside `inputs` (bodies, files read).
        extra: usize,
        /// Inputs past `REPLAY_MAX`, not recorded.
        past: u64,
        /// An input this program can't record, if one came.
        unreplayable: Option<String>,
        /// The node's counts after its last input.
        counts: Counts,
        /// After its last input: whether its own lease holds, as its node says it (the
        /// lease of its role in its roster; `None` if it is in no roster as a member),
        /// and its roster's head epoch.
        lease: Option<bool>,
        epoch: Option<u64>,
        /// On the signer's machine: its signer time and whether it has caught up.
        signer: Option<(u64, bool)>,
    }

    impl Life {
        fn new(name: &'static str, dir: PathBuf, me: PeerId) -> Life {
            Life {
                name,
                dir,
                me,
                started: now_ms(),
                inputs: Vec::new(),
                bodies: HashMap::new(),
                extra: 0,
                past: 0,
                unreplayable: None,
                counts: Counts::default(),
                lease: None,
                epoch: None,
                signer: None,
            }
        }

        fn bytes(&self) -> usize {
            self.inputs.capacity() * std::mem::size_of::<(u64, Owned, [u8; 8])>()
                + self.extra
                + self.bodies.capacity() * 48
        }

        fn own(&mut self, i: &Input<'_>) -> Option<Owned> {
            Some(match *i {
                Input::Start { role, me, next } => Owned::Start(role, me, next),
                Input::Tick => Owned::Tick,
                Input::SessionUp {
                    peer,
                    session,
                    kind,
                    roster,
                    join,
                } => Owned::Up(peer, session, kind, roster, join),
                Input::SessionDown { peer, session } => Owned::Down(peer, session),
                Input::Frame {
                    peer,
                    session,
                    ctype,
                    body,
                } => {
                    let h = hash8(body);
                    let b = match self.bodies.get(&h) {
                        Some(b) => Arc::clone(b),
                        None => {
                            let b: Arc<[u8]> = Arc::from(body);
                            self.extra += body.len();
                            self.bodies.insert(h, Arc::clone(&b));
                            b
                        }
                    };
                    Owned::Frame(peer, session, ctype, b)
                }
                Input::Read { what, file, result } => {
                    self.extra += result.map_or(0, <[u8]>::len);
                    Owned::Read(what, file, result.map(<[u8]>::to_vec))
                }
                Input::Written { what, file } => Owned::Written(what, file),
                Input::WriteFailed { what, file, why } => Owned::WriteFailed(what, file, why),
                Input::Shutdown => Owned::Shutdown,
                Input::Command { id, ref cmd } => Owned::Command(id, OwnedCmd::of(cmd)),
                Input::SignFailed { with, why } => Owned::SignFailed(with, why),
                ref other => {
                    self.unreplayable.get_or_insert_with(|| {
                        format!("an input the soak does not record: {other:?}")
                    });
                    return None;
                }
            })
        }
    }

    /// Replays a life against a new node: `Ok(inputs)` if every input gave the effects it
    /// gave the first time.
    fn replay(life: &Life) -> Result<usize, String> {
        if let Some(why) = &life.unreplayable {
            return Err(format!("{}: {why}", life.name));
        }
        let mut node = k5node::Node::new();
        for (n, (ms, input, want)) in life.inputs.iter().enumerate() {
            let effects = match (input.input(), input) {
                (Some(i), _) => node.handle(&P, Now { ms: *ms }, i),
                (None, Owned::Sign(with, fresh)) => {
                    let key =
                        run::read_signing_key(&life.dir.join("keys"), *with).map_err(|e| {
                            format!("{}: its {with:?} key for a replay: {e}", life.name)
                        })?;
                    let lent = match with {
                        KeyKind::Signer => Key::Signer(&key),
                        KeyKind::Device => Key::Device(&key),
                    };
                    node.sign(
                        &P,
                        Now { ms: *ms },
                        lent,
                        &mut Again {
                            bytes: fresh,
                            at: 0,
                        },
                    )
                }
                (None, Owned::Seed(seed)) => {
                    ControlNode::seed(&mut node, seed);
                    Vec::new()
                }
                (None, Owned::Own(own)) => {
                    ControlNode::own_record(&mut node, own);
                    Vec::new()
                }
                (None, Owned::CheckKey(id, key)) => {
                    ControlNode::check_key(&mut node, *id, key);
                    Vec::new()
                }
                (None, Owned::LongestAbsence(s)) => {
                    ControlNode::set_longest_absence(&mut node, *s);
                    Vec::new()
                }
                (None, _) => unreachable!("every input is one"),
            };
            if &effects_hash(&effects) != want {
                return Err(format!(
                    "{} (started {} ms): input {n} at {ms} ms ({}) gave other effects on replay: {:?}",
                    life.name,
                    life.started,
                    input.brief(),
                    describe(&effects)
                ));
            }
        }
        Ok(life.inputs.len())
    }

    /// Each node's last lease for each peer: (node, peer) -> (direct, relayed).
    type LeaseSeen = HashMap<(&'static str, PeerId), (bool, bool)>;

    /// What every node's wrapper reports to: the roster, and the admits it saw.
    struct Watch {
        /// Every machine of the roster, entry 0's and every one whose add was approved.
        roster: Mutex<BTreeSet<PeerId>>,
        /// Removed members, each with the epoch its removal made: a node that holds that
        /// epoch or a later one never admits it.
        removed: Mutex<Vec<(PeerId, u64)>>,
        admits: AtomicU64,
        outside: Mutex<Vec<String>>,
        /// Each node's last lease for each peer (node, peer) -> (direct, relayed), and the
        /// changes not yet printed (`LEASE` lines).
        leases: Mutex<(LeaseSeen, Vec<String>)>,
    }

    /// The real node, recorded and watched.
    struct Recorded {
        node: k5node::Node,
        life: Arc<Mutex<Life>>,
        watch: Arc<Watch>,
    }

    impl ControlNode for Recorded {
        fn handle<Q: Provider>(&mut self, p: &Q, now: Now, input: Input<'_>) -> Vec<Effect> {
            let mut life = self.life.lock().unwrap_or_else(PoisonError::into_inner);
            let keep = life.inputs.len() < REPLAY_MAX && life.unreplayable.is_none();
            let owned = if keep { life.own(&input) } else { None };
            let effects = self.node.handle(p, now, input);
            for e in &effects {
                if let Effect::Admit { peer, data, .. } = e {
                    self.watch.admits.fetch_add(1, Ordering::Relaxed);
                    let mut l = self
                        .watch
                        .leases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let now_l = (data.direct, data.relayed);
                    let was = l.0.insert((life.name, *peer), now_l);
                    if was.is_some_and(|w| w != now_l) {
                        l.1.push(format!(
                            "LEASE at {} ms: {}'s node gives {} direct {} relayed {} (was direct {} relayed {})",
                            now.ms,
                            life.name,
                            short(peer),
                            now_l.0,
                            now_l.1,
                            was.is_some_and(|w| w.0),
                            was.is_some_and(|w| w.1)
                        ));
                    }
                    drop(l);
                    // A removed member is never admitted by a node that holds its
                    // removal (the epoch it made, or a later one).
                    let epoch = self.node.machine().map(|m| m.log().head_epoch());
                    let removed_at = self
                        .watch
                        .removed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .iter()
                        .find(|(r, _)| r == peer)
                        .map(|(_, e)| *e);
                    if let (Some(at), Some(e)) = (removed_at, epoch)
                        && e >= at
                    {
                        self.watch
                            .outside
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(format!(
                                "{}'s node admitted {} at epoch {e}, removed at epoch {at}, at {} ms",
                                life.name,
                                short(peer),
                                now.ms
                            ));
                    }
                    let listed = self
                        .watch
                        .roster
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains(peer);
                    if !listed {
                        self.watch
                            .outside
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(format!(
                                "{}'s node admitted {}, not in the roster, at {} ms",
                                life.name,
                                short(peer),
                                now.ms
                            ));
                    }
                }
            }
            match owned {
                Some(o) => {
                    let h = effects_hash(&effects);
                    life.inputs.push((now.ms, o, h));
                }
                None if life.unreplayable.is_none() => life.past += 1,
                None => {}
            }
            life.counts = self.node.counts();
            self.after(&mut life);
            effects
        }

        fn next_deadline(&self) -> Option<u64> {
            self.node.next_deadline()
        }

        fn sign<Q: Provider>(
            &mut self,
            p: &Q,
            now: Now,
            key: Key<'_>,
            fresh: &mut dyn FreshBytes,
        ) -> Vec<Effect> {
            // Recorded as a call of its own, with the fresh bytes it drew: a replay
            // lends the same key from the machine's disk and gives the same bytes back.
            let with = match key {
                Key::Signer(_) => KeyKind::Signer,
                Key::Device(_) => KeyKind::Device,
            };
            let mut drawn = Drawn {
                from: fresh,
                got: Vec::new(),
            };
            let effects = self.node.sign(p, now, key, &mut drawn);
            let mut life = self.life.lock().unwrap_or_else(PoisonError::into_inner);
            if life.inputs.len() < REPLAY_MAX && life.unreplayable.is_none() {
                let h = effects_hash(&effects);
                life.inputs.push((now.ms, Owned::Sign(with, drawn.got), h));
            } else if life.unreplayable.is_none() {
                life.past += 1;
            }
            life.counts = self.node.counts();
            self.after(&mut life);
            effects
        }

        fn seed(&mut self, seed: &[u8; 32]) {
            self.beside(Owned::Seed(*seed));
            ControlNode::seed(&mut self.node, seed);
        }

        fn own_record(&mut self, own: &OwnRecord) {
            self.beside(Owned::Own(own.clone()));
            ControlNode::own_record(&mut self.node, own);
        }

        fn check_key(&mut self, invite_id: [u8; 8], check_key: &[u8; 32]) {
            self.beside(Owned::CheckKey(invite_id, *check_key));
            ControlNode::check_key(&mut self.node, invite_id, check_key);
        }

        fn set_longest_absence(&mut self, seconds: u64) {
            self.beside(Owned::LongestAbsence(seconds));
            ControlNode::set_longest_absence(&mut self.node, seconds);
        }
    }

    impl Recorded {
        /// A call beside the inputs, recorded in its place among them.
        fn beside(&self, what: Owned) {
            let mut life = self.life.lock().unwrap_or_else(PoisonError::into_inner);
            if life.inputs.len() < REPLAY_MAX && life.unreplayable.is_none() {
                life.inputs.push((now_ms(), what, effects_hash(&[])));
            } else if life.unreplayable.is_none() {
                life.past += 1;
            }
        }

        /// What the soak reads of the node after each call: its own lease, as the node
        /// says it holds (the lease of its role in its roster), and its head epoch.
        fn after(&self, life: &mut Life) {
            let Some(m) = self.node.machine() else {
                life.lease = None;
                life.epoch = None;
                return;
            };
            life.epoch = Some(m.log().head_epoch());
            life.signer = self.node.signer().map(|s| (s.time(), s.caught_up()));
            let st = m.log().state();
            life.lease = st
                .members
                .iter()
                .find(|x| x.peer_id == life.me)
                .and_then(|x| st.leases.get(usize::from(x.role).saturating_sub(1)))
                .map(|secs| self.node.lease_holds(u64::from(*secs)));
        }
    }

    // -------------------------------------------------------------------------------------
    // A machine.

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Is {
        Hub,
        Member,
        Signer,
        Outsider,
    }

    /// The control socket, served while the daemon runs (`control::handle` for each
    /// connection, as `k5net run` serves it), stopped before the daemon is taken down
    /// so that a crash stays a crash.
    struct Serving {
        stop: Arc<AtomicBool>,
        shutting: Arc<AtomicBool>,
        thread: JoinHandle<()>,
    }

    struct Machine {
        m: usize,
        is: Is,
        dir: PathBuf,
        /// Its configuration file (`k5net.conf`), what the tools and the daemon read.
        conf: PathBuf,
        id: PeerId,
        /// Lane 0's real socket (lane `l` at its port plus `l`).
        real: SocketAddr,
        /// Lane 0's path address (lane `l` at its port plus `l`).
        virt: SocketAddr,
        v4: Ipv4Addr,
        v6: Ipv6Addr,
        map: Vec<(SocketAddr, SocketAddr)>,
        ends: Ends,
        daemon: Option<Arc<Mutex<Daemon<MemDevice>>>>,
        serving: Option<Serving>,
        life: Option<Arc<Mutex<Life>>>,
        /// When its daemon last came up, and how many times it did.
        started: u64,
        starts: u64,
        /// The outsider's static peers.
        statics: Vec<Peer>,
        /// The lanes its configuration gives it (`lanes`), each life's: what a pair's
        /// sessions agree is the smaller of its two machines'.
        lanes: u8,
    }

    fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 6];
        k5net_daemon::random::os_random(&mut n).expect("the system's generator");
        std::env::temp_dir().join(format!("k5stack-{name}-{}", hex::encode(&n)))
    }

    /// A machine's static keys, for the outsider's peer file.
    struct Made {
        id: PeerId,
        s: [u8; 32],
        ek: Box<[u8; 1184]>,
    }

    impl Machine {
        /// Its disk and configuration (for a network not made yet), and its keys made on
        /// it by `k5net key` (`--signer` on the signer host).
        fn new(m: usize, is: Is, virt: SocketAddr, v4: Ipv4Addr, v6: Ipv6Addr) -> (Machine, Made) {
            let dir = scratch(NAMES[m]);
            std::fs::create_dir_all(&dir).expect("its directory");
            let mut mach = Machine {
                m,
                is,
                conf: dir.join("k5net.conf"),
                dir,
                id: [0; 16],
                real: free_ports(LANES),
                virt,
                v4,
                v6,
                map: Vec::new(),
                ends: Arc::default(),
                daemon: None,
                serving: None,
                life: None,
                started: 0,
                starts: 0,
                statics: Vec::new(),
                lanes: LANES as u8,
            };
            mach.write_conf(&[0; 32]);
            let mut key = vec!["key".to_string(), "--config".into(), mach.conf_str()];
            if is == Is::Signer {
                key.push("--signer".into());
            }
            assert_eq!(k5net_daemon::run::main(&key), 0, "{}: k5net key", NAMES[m]);
            mach.id = run::device_peer_id(&P, &mach.dir.join("keys")).expect("the peer_id");
            let key = keyfile::load_or_create_as(&mach.dir, mach.id).expect("the key file");
            let made = Made {
                id: mach.id,
                s: key.static_public(&P),
                ek: Box::new(key.kem(&P).ek),
            };
            (mach, made)
        }

        fn conf_str(&self) -> String {
            self.conf.display().to_string()
        }

        fn socket(&self) -> PathBuf {
            self.dir.join("run").join("k5net.sock")
        }

        /// Its configuration file, for `network`.
        fn write_conf(&self, network: &[u8; 32]) {
            let mut v6net = self.v6.octets();
            v6net[6..].fill(0);
            let text = format!(
                "network-id {}\naddress {}\naddress {}\nmesh 198.18.0.0/24\nmesh {}/48\n\
                 listen {}\nmtu 1400\nlanes {}\nrole {}\nstate-dir {}\nsocket {}\nlog info\n",
                hex::encode(network),
                self.v4,
                self.v6,
                Ipv6Addr::from(v6net),
                self.real,
                self.lanes,
                match self.is {
                    Is::Hub => "hub",
                    Is::Signer => "signer",
                    Is::Member | Is::Outsider => "member",
                },
                self.dir.display(),
                self.socket().display(),
            );
            std::fs::write(&self.conf, text).expect("its configuration");
        }

        fn config(&self) -> Config {
            let mut cfg = k5net_daemon::run::read_config(&self.conf)
                .unwrap_or_else(|e| panic!("{}: the configuration: {e}", NAMES[self.m]));
            cfg.address_map = self.map.clone();
            cfg
        }

        fn running(&self) -> bool {
            self.daemon.is_some()
        }

        fn live(&self) -> Option<Live> {
            self.daemon
                .as_ref()
                .and_then(|d| d.lock().unwrap_or_else(PoisonError::into_inner).live())
        }

        /// A tool of the `k5net` program run on this machine (its configuration given):
        /// its exit code, what it printed and what it said on standard error.
        fn tool(&self, words: &[&str]) -> (i32, String, String) {
            let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
            if !matches!(words, ["network", "token" | "standby" | "create", ..]) {
                args.push("--config".into());
                args.push(self.conf_str());
            }
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = tools::main(&args, &mut out, &mut err).expect("a tool");
            (
                code,
                String::from_utf8_lossy(&out).into_owned(),
                String::from_utf8_lossy(&err).into_owned(),
            )
        }

        /// `k5net --socket <this machine's> <words…>`: the command line's own code to
        /// the daemon's real control socket.
        fn ctl(&self, words: &[&str]) -> (i32, String, String) {
            let mut args = vec!["--socket".to_string(), self.socket().display().to_string()];
            args.extend(words.iter().map(|w| (*w).to_string()));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
            (
                code,
                String::from_utf8_lossy(&out).into_owned(),
                String::from_utf8_lossy(&err).into_owned(),
            )
        }

        /// The node's status (its `Status` command).
        fn node_status(&self) -> String {
            let Some(port) = self
                .daemon
                .as_ref()
                .and_then(|d| d.lock().unwrap_or_else(PoisonError::into_inner).port())
            else {
                return "down".into();
            };
            match port.call(OwnedCommand::Status, Duration::from_secs(5)) {
                Some(Answer::Done(t)) => t,
                other => format!("no status: {other:?}"),
            }
        }

        /// The head epoch of the roster this machine has saved (what the tools read).
        fn saved_epoch(&self) -> Option<u64> {
            let bytes = std::fs::read(self.dir.join("state")).ok()?;
            let saved = files::read_state(&P, &bytes).ok()?;
            Some(
                k5roster::reroot::Machine::restore(&P, &saved, None)
                    .ok()?
                    .log()
                    .head_epoch(),
            )
        }

        fn start(&mut self, watch: &Arc<Watch>) {
            assert!(self.daemon.is_none(), "{} is already up", NAMES[self.m]);
            let cfg = self.config();
            let key = keyfile::load_or_create_as(&self.dir, self.id).expect("the key file");
            let device = MemDevice {
                kernel_ends: Arc::clone(&self.ends),
            };
            let mut daemon = if self.is == Is::Outsider {
                Daemon::new(cfg, key, self.statics.clone(), device)
            } else {
                let life = Arc::new(Mutex::new(Life::new(
                    NAMES[self.m],
                    self.dir.clone(),
                    self.id,
                )));
                self.life = Some(Arc::clone(&life));
                let rec = Recorded {
                    node: k5node::Node::new(),
                    life,
                    watch: Arc::clone(watch),
                };
                Daemon::with_control(cfg, key, self.id, Vec::new(), device, rec, false)
                    .unwrap_or_else(|e| panic!("{}: the daemon: {e}", NAMES[self.m]))
            };
            daemon
                .up()
                .unwrap_or_else(|e| panic!("{}: up: {e}", NAMES[self.m]));
            let daemon = Arc::new(Mutex::new(daemon));
            if self.is != Is::Outsider {
                self.serving = Some(serve(&daemon, &self.socket(), NAMES[self.m]));
            }
            self.daemon = Some(daemon);
            self.started = now_ms();
            self.starts += 1;
        }

        /// Taken down: `clean`, its node told `Shutdown` first; otherwise a crash. Returns
        /// its node's life, ended.
        fn stop(&mut self, clean: bool) -> Option<Arc<Mutex<Life>>> {
            if let Some(s) = self.serving.take() {
                s.shutting.store(true, Ordering::Relaxed);
                s.stop.store(true, Ordering::Relaxed);
                s.thread.join().expect("the socket's thread");
            }
            let mut d = self.daemon.take().expect("running");
            // A connection being answered holds the daemon a moment longer.
            let t0 = Instant::now();
            let mut d = loop {
                match Arc::try_unwrap(d) {
                    Ok(m) => break m.into_inner().unwrap_or_else(PoisonError::into_inner),
                    Err(back) => {
                        assert!(
                            t0.elapsed() < Duration::from_secs(10),
                            "{}: a control connection still holds the daemon",
                            NAMES[self.m]
                        );
                        d = back;
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            };
            if clean {
                d.shutdown_control();
            }
            let report = d.down().expect("it was up");
            assert!(
                report.left.is_empty(),
                "{}: left after down: {:?}",
                NAMES[self.m],
                report.left
            );
            drop(d);
            let _ = std::fs::remove_file(self.socket());
            self.life.take()
        }
    }

    /// Serves a daemon's control socket: each connection on a thread of its own, through
    /// `control::handle` (the access check, one request, its answer).
    fn serve(daemon: &Arc<Mutex<Daemon<MemDevice>>>, socket: &Path, name: &str) -> Serving {
        let listener = control::bind_socket(socket).expect("the control socket");
        listener.set_nonblocking(true).expect("non-blocking");
        let stop = Arc::new(AtomicBool::new(false));
        let shutting = Arc::new(AtomicBool::new(false));
        let (d, st, sh) = (Arc::clone(daemon), Arc::clone(&stop), Arc::clone(&shutting));
        let thread = std::thread::Builder::new()
            .name(format!("soak-ctl-{name}"))
            .spawn(move || {
                let access = Access {
                    uid: k5net_io::process::euid(),
                    peer_uid: |s| k5net_io::process::peer_uid(s),
                };
                let mut conns: Vec<JoinHandle<()>> = Vec::new();
                while !st.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let (d, sh) = (Arc::clone(&d), Arc::clone(&sh));
                            conns.push(
                                std::thread::Builder::new()
                                    .name("soak-ctl-conn".into())
                                    .spawn(move || control::handle(&d, stream, access, &sh))
                                    .expect("a connection's thread"),
                            );
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                    conns.retain(|c| !c.is_finished());
                }
                for c in conns {
                    let _ = c.join();
                }
            })
            .expect("the socket's thread");
        Serving {
            stop,
            shutting,
            thread,
        }
    }

    // -------------------------------------------------------------------------------------
    // The schedule.

    #[derive(Clone, Copy, Debug)]
    enum Ev {
        MemberRestart { m: usize, clean: bool },
        HubRestart { h: usize, clean: bool },
        SignerSilent { secs: u64 },
        RestartWhileSilent { m: usize, clean: bool, after: u64 },
        Cut { pair: usize, secs: u64 },
    }

    impl Ev {
        fn kind(&self) -> &'static str {
            match self {
                Ev::MemberRestart { .. } => "member restart",
                Ev::HubRestart { .. } => "hub restart",
                Ev::SignerSilent { .. } => "signer silent",
                Ev::RestartWhileSilent { .. } => "member restart, signer silent (re-arm)",
                Ev::Cut { .. } => "cut of a direct path",
            }
        }

        fn describe(&self) -> String {
            let how = |c: bool| if c { "clean" } else { "a crash" };
            match self {
                Ev::MemberRestart { m, clean } => {
                    format!("{} restarts ({})", NAMES[*m], how(*clean))
                }
                Ev::HubRestart { h, clean } => format!("{} restarts ({})", NAMES[*h], how(*clean)),
                Ev::SignerSilent { secs } => format!("the signer silent for {secs} s"),
                Ev::RestartWhileSilent { m, clean, after } => format!(
                    "the signer silent; {} restarts ({}); the signer back {after} s later",
                    NAMES[*m],
                    how(*clean)
                ),
                Ev::Cut { pair, secs } => format!(
                    "the direct path {}-{} cut for {secs} s",
                    NAMES[PAIRS[*pair].0], NAMES[PAIRS[*pair].1]
                ),
            }
        }

        /// The longest it can take, its judging and a margin included: none starts that
        /// could not end within the run.
        fn most(&self) -> Duration {
            Duration::from_secs(
                EVENT_MARGIN
                    + match self {
                        Ev::MemberRestart { .. } | Ev::HubRestart { .. } => 0,
                        Ev::SignerSilent { secs } | Ev::Cut { secs, .. } => *secs,
                        Ev::RestartWhileSilent { after, .. } => 3 + *after,
                    },
            )
        }

        /// The pairs it disturbs.
        fn pairs(&self) -> Vec<usize> {
            match self {
                Ev::MemberRestart { m, .. } | Ev::RestartWhileSilent { m, .. } => (0..PAIRS.len())
                    .filter(|p| PAIRS[*p].0 == *m || PAIRS[*p].1 == *m)
                    .collect(),
                Ev::HubRestart { .. } => (0..PAIRS.len()).collect(),
                Ev::SignerSilent { .. } => Vec::new(),
                Ev::Cut { pair, .. } => vec![*pair],
            }
        }
    }

    /// The seed's events: the five kinds in a shuffled order each round; and the quiet
    /// gap before each.
    struct Schedule {
        rng: Rng,
        round: Vec<u64>,
    }

    impl Schedule {
        fn new(seed: u64) -> Schedule {
            Schedule {
                rng: Rng(seed),
                round: Vec::new(),
            }
        }

        fn next(&mut self) -> (u64, Ev) {
            if self.round.is_empty() {
                let mut r: Vec<u64> = (0..5).collect();
                for i in (1..r.len()).rev() {
                    let j = self.rng.below(i as u64 + 1) as usize;
                    r.swap(i, j);
                }
                self.round = r;
            }
            let k = self.round.remove(0);
            let gap = self.rng.range(20, 60);
            let r = &mut self.rng;
            let ev = match k {
                0 => Ev::MemberRestart {
                    m: MEMBERS[r.below(3) as usize],
                    clean: r.below(2) == 0,
                },
                1 => Ev::HubRestart {
                    h: r.below(2) as usize,
                    clean: r.below(2) == 0,
                },
                2 => Ev::SignerSilent {
                    secs: r.range(30, 240),
                },
                3 => Ev::RestartWhileSilent {
                    m: MEMBERS[r.below(3) as usize],
                    clean: r.below(2) == 0,
                    after: r.range(10, 60),
                },
                _ => Ev::Cut {
                    pair: if r.below(2) == 0 { 0 } else { 2 },
                    secs: r.range(2, 15),
                },
            };
            (gap, ev)
        }
    }

    /// A writer the soak reads while a command runs (`k5net join`'s screen).
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Shared {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(b);
            Ok(b.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The six digits after `CHECK CODE ` in a text, if any.
    fn code_in(text: &str) -> Option<String> {
        let at = text.find("CHECK CODE ")? + 11;
        let code = text.get(at..at + 6)?;
        code.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| code.to_string())
    }

    // -------------------------------------------------------------------------------------
    // The world.

    struct Opts {
        seconds: u64,
        seed: u64,
        print_schedule: Option<usize>,
    }

    impl Opts {
        fn parse() -> Opts {
            let args: Vec<String> = std::env::args().skip(1).collect();
            let val = |name: &str| -> Option<u64> {
                args.iter().position(|a| a == name).map(|i| {
                    args.get(i + 1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or_else(|| panic!("{name} takes a number"))
                })
            };
            for a in &args {
                if a.starts_with("--")
                    && ![
                        "--seconds",
                        "--seed",
                        "--print-schedule",
                        "--alloc-trace",
                        "--rate",
                        "--memory-trace",
                        "--plant-leak-kib",
                    ]
                    .contains(&a.as_str())
                {
                    panic!("an option this program does not know: {a}");
                }
            }
            let seed = val("--seed").unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_secs())
            });
            TRACE_EVERY.store(val("--alloc-trace").unwrap_or(0), Ordering::Relaxed);
            MEMORY_TRACE.store(
                args.iter().any(|a| a == "--memory-trace"),
                Ordering::Relaxed,
            );
            PLANT_LEAK_KIB.store(val("--plant-leak-kib").unwrap_or(0), Ordering::Relaxed);
            RATE.store(val("--rate").unwrap_or(500).max(100), Ordering::Relaxed);
            Opts {
                seconds: val("--seconds").unwrap_or(600),
                seed,
                print_schedule: val("--print-schedule").map(|n| n as usize),
            }
        }
    }

    /// One event's result.
    struct Done {
        n: usize,
        ev: Ev,
        at: u64,
        /// Each direction's recovery, in ms from the event.
        rec: Vec<Option<u64>>,
    }

    struct World {
        ms: Vec<Machine>,
        /// The admin's files: the network's configuration, the tokens, what the tools
        /// write.
        desk: PathBuf,
        /// The machines that joined, each with when its join ended.
        joined: Vec<(usize, u64)>,
        /// The member removed, and the epoch its removal made.
        removal: Option<(usize, u64)>,
        /// When each machine first held that epoch (seen once a second).
        removal_seen: Vec<Option<u64>>,
        /// The changes made during the soak (`NETWORK` lines).
        changes: Vec<String>,
        /// The lease is judged from this instant (the network settled) on.
        lease_from: Option<u64>,
        /// Lease checks made, and of them by machine and second.
        lease_checks: u64,
        /// The lease failures reported, by machine and life (one each).
        lease_reported: BTreeSet<(usize, u64)>,
        removal_checks: u64,
        /// Each (machine, peer outside the roster) its data loop held: first and last
        /// seen (`HELD-OUTSIDE` lines at the end).
        held_outside: BTreeMap<(usize, PeerId), (u64, u64)>,
        /// Each machine's most slots of peers its data loop no longer holds (forgotten
        /// peers: a removed member, a join principal), for the report.
        stale_slots: BTreeMap<usize, usize>,
        /// Each machine's peer table at the end (`SLOTS` lines).
        slots_at_end: Vec<String>,
        /// Each such slot listed now: when first seen so (`slots`).
        stale_since: BTreeMap<(usize, PeerId), u64>,
        /// The (machine, peer) whose slot stayed too long, reported once each.
        stale_reported: BTreeSet<(usize, PeerId)>,
        /// Join principals: each first seen on a join session (`check_admission`).
        principals: BTreeMap<PeerId, u64>,
        /// The (machine, principal) held too long, reported once each.
        principal_reported: BTreeSet<(usize, PeerId)>,
        /// The last `HEARTBEATS` line.
        beats_said: String,
        watch: Arc<Watch>,
        checker: Arc<Mutex<Checker>>,
        up: Arc<Vec<AtomicBool>>,
        paused: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        threads: Vec<JoinHandle<()>>,
        cuts: Vec<Arc<AtomicBool>>,
        carried: Arc<AtomicU64>,
        fwd_dropped: Arc<AtomicU64>,
        _sinks: Vec<UdpSocket>,
        rng: Rng,
        run_start: Instant,
        // Periodic work.
        last_100: u64,
        last_1s: u64,
        last_5s: u64,
        last_10s: u64,
        last_report: u64,
        // Disturbances: per pair, (start, end) intervals (end `u64::MAX` while open).
        disturbed: Vec<Vec<(u64, u64)>>,
        /// Per pair: when its last disturbance ended (for progress).
        quiet_from: Vec<u64>,
        pause_end: u64,
        /// The paths each member sends each peer's data on, as `tests/sampler` judges
        /// them: what disturbs a pair (a change of the path in use, of its kind or for one
        /// lane, and a failover copy), and the pair's path events.
        paths: PathWatch,
        /// Path events printed beside judged reorders (`PATHEVENTS` lines).
        path_event_lines: u64,
        /// The last (pair, second) whose reorder had its path events printed.
        path_events_last: Option<(usize, u64)>,
        direct_samples: Vec<(u64, u64)>,
        /// Each member's counters that say a path was in trouble, every 100 ms, for the
        /// last 3 s: what a reorder is shown beside (`DIAG` lines).
        trouble: Vec<std::collections::VecDeque<(u64, [u64; 10])>>,
        diag_lines: u64,
        /// (machine, peer machine) -> the lanes its current normal session agreed.
        lanes: HashMap<(usize, usize), u8>,
        /// The changes of those lanes: (when, from, to, before, now), for the `DIAG` and
        /// `LANES` lines.
        lane_changes: std::collections::VecDeque<(u64, usize, usize, u8, u8)>,
        lane_changes_seen: u64,
        // Key erasure: (machine, peer machine) -> (session index, first seen).
        sessions: HashMap<(usize, usize), Vec<(u32, u64)>>,
        sessions_seen: u64,
        prev_keys_seen: u64,
        // Replay.
        to_replay: Vec<Arc<Mutex<Life>>>,
        replayed_lives: u64,
        replayed_inputs: u64,
        replay_capped: u64,
        // Memory.
        heap: Vec<(f64, u64)>,
        foot: Vec<(f64, u64)>,
        /// The footprint less the resident pages of the blocks of 128 KiB or more.
        foot_small: Vec<(f64, u64)>,
        rss: Vec<(f64, u64)>,
        tables_max: BTreeMap<&'static str, (usize, usize)>,
        // Allocation windows.
        win: Option<(u64, u64, u64, [u64; 11])>,
        alloc_windows: (u64, u64, u64, u64),
        alloc_totals: (u64, u64),
        alloc_worst: f64,
        /// The quiet windows' blocks a second on the lane threads: the worst window's, and
        /// the windows' time in all (ms).
        alloc_rate_worst: f64,
        alloc_ms: u64,
        // Spin.
        idle_notes: Vec<String>,
        last_idle: Instant,
        // Events.
        done: Vec<Done>,
        judging_ev: Option<(usize, Ev, u64)>,
        /// The `SLOW` lines printed for the event being judged.
        slow_marks: usize,
        notes: Vec<String>,
    }

    /// Every machine of the roster (entry 0's, and the two that join), and the outsider
    /// not.
    fn roster_machines() -> [usize; 8] {
        [HUB1, HUB2, ALPHA, BRAVO, CHARLIE, SIGNER, DELTA, ECHO]
    }

    /// Each machine's role, path address and tunnel addresses.
    fn plan_of(m: usize) -> (Is, SocketAddr, Ipv4Addr, Ipv6Addr) {
        let v6 = |sub: u16| Ipv6Addr::new(0x2001, 2, 0, sub, 0, 0, 0, 1);
        match m {
            HUB1 | HUB2 => (
                Is::Hub,
                SocketAddr::from(([198, 19, 0, 1 + m as u8], 5000)),
                Ipv4Addr::new(198, 18, 0, 201 + m as u8),
                v6(0xF0 + m as u16),
            ),
            SIGNER => (
                Is::Signer,
                "198.19.0.25:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 23),
                v6(0x23),
            ),
            OUTSIDER => (
                Is::Outsider,
                "198.19.0.26:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 250),
                v6(0xFA),
            ),
            ALPHA => (
                Is::Member,
                "198.19.0.22:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 21),
                v6(0x21),
            ),
            BRAVO => (
                Is::Member,
                "198.19.0.23:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 22),
                v6(0x22),
            ),
            CHARLIE => (
                Is::Member,
                "198.19.0.24:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 30),
                v6(0x3C),
            ),
            DELTA => (
                Is::Member,
                "198.19.0.27:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 40),
                v6(0x40),
            ),
            _ => (
                Is::Member,
                "198.19.0.28:4000".parse().expect("an address"),
                Ipv4Addr::new(198, 18, 0, 41),
                v6(0x41),
            ),
        }
    }

    /// A tool's run that must succeed: what it printed.
    fn must(what: &str, (code, out, err): (i32, String, String)) -> String {
        assert_eq!(code, 0, "{what}: exit {code}\n{out}{err}");
        out
    }

    /// The word after `what` in a text.
    fn after<'a>(text: &'a str, what: &str) -> &'a str {
        let at = text
            .find(what)
            .unwrap_or_else(|| panic!("`{what}` in:\n{text}"))
            + what.len();
        text[at..].split_whitespace().next().unwrap_or("")
    }

    /// The network, made by its own tools as an operator makes it (`tests/network.rs`
    /// runs the same steps and checks each tool's refusals): each machine of entry 0
    /// writes its record; the admin's machine (alpha) makes the two tokens, the standby
    /// key, `network.conf` and entry 0; the signer host co-signs it and writes the
    /// signer's start-up state; every hub and member starts from it. Returns the
    /// network's id and the desk (the admin's files).
    fn make_network(ms: &[Machine]) -> ([u8; 32], PathBuf) {
        let admin = &ms[ALPHA];
        let desk = admin.dir.join("desk");
        std::fs::create_dir_all(&desk).expect("the desk");
        let d = |f: &str| desk.join(f).display().to_string();
        for m in [HUB1, HUB2, ALPHA, BRAVO, CHARLIE, SIGNER] {
            must(
                "network record",
                ms[m].tool(&["network", "record", &d(&format!("{}.record", NAMES[m]))]),
            );
        }
        let mut records = Vec::new();
        for t in ["t1", "t2"] {
            let out = must("network token", admin.tool(&["network", "token", &d(t)]));
            records.push(after(&out, "\ntoken ").to_string());
        }
        must(
            "network standby",
            admin.tool(&[
                "network",
                "standby",
                &d("standby.key"),
                &d("standby.public"),
            ]),
        );
        let hub = |m: usize| {
            format!(
                "hub {0}.record {1}\nhub-address {0}.record {2} {3}\n",
                NAMES[m], ms[m].virt, ms[m].v4, ms[m].v6
            )
        };
        let member = |m: usize, role: &str| {
            format!(
                "member {0}.record {0} {role} {1} {2}\n",
                NAMES[m], ms[m].v4, ms[m].v6
            )
        };
        // The access rules (policy §1): the admins to anyone on TCP 22, and the flows'
        // port, UDP 5001, between any two members; nothing reaches port 5002.
        let conf = format!(
            "name soak\ntest-network yes\nv4 198.18.0.0/24\nv6 2001:2::/48\n\
             signer signer.record\nstandby standby.public\ntoken {}\ntoken {}\n{}{}{}{}{}{}\
             routine-need 2\nremove-need 1\nhold-one 86400\n\
             rule role:admin any tcp 22\nrule any any udp {FLOW_PORT}\n",
            records[0],
            records[1],
            hub(HUB1),
            hub(HUB2),
            member(ALPHA, "admin"),
            member(BRAVO, "server"),
            member(CHARLIE, "admin"),
            member(SIGNER, "signer"),
        );
        std::fs::write(desk.join("network.conf"), conf).expect("network.conf");
        let out = must(
            "network create",
            admin.tool(&[
                "network",
                "create",
                &d("network.conf"),
                "--token",
                &d("t1"),
                "--token",
                &d("t2"),
                "--out",
                &d("soak.entry0.approved"),
            ]),
        );
        let network: [u8; 32] =
            hex::decode(after(&out, "network soak: id ")).expect("the network id");
        for m in ms {
            m.write_conf(&network);
        }
        must(
            "network cosign",
            ms[SIGNER].tool(&[
                "network",
                "cosign",
                &d("soak.entry0.approved"),
                "--out",
                &d("soak.entry0"),
            ]),
        );
        for m in [HUB1, HUB2, ALPHA, BRAVO, CHARLIE] {
            must(
                "network start",
                ms[m].tool(&["network", "start", &d("soak.entry0")]),
            );
        }
        (network, desk)
    }

    impl World {
        fn new(seed: u64) -> World {
            let mut ms = Vec::new();
            let mut made = Vec::new();
            for m in 0..MACHINES {
                let (is, virt, v4, v6) = plan_of(m);
                let (mach, k) = Machine::new(m, is, virt, v4, v6);
                ms.push(mach);
                made.push(k);
            }
            let mut inner = Inner {
                v4: [[0; 4]; MACHINES],
                v6: [[0; 16]; MACHINES],
            };
            for m in &ms {
                inner.v4[m.m] = m.v4.octets();
                inner.v6[m.m] = m.v6.octets();
            }
            let roster_ids: BTreeSet<PeerId> = [HUB1, HUB2, ALPHA, BRAVO, CHARLIE, SIGNER]
                .iter()
                .map(|m| ms[*m].id)
                .collect();
            // The address maps.
            let own = |x: &Machine| -> Vec<(SocketAddr, SocketAddr)> {
                (0..LANES)
                    .map(|l| (lane_addr(x.real, l), lane_addr(x.virt, l)))
                    .collect()
            };
            let mut sinks = Vec::new();
            let mut sink_for = |v: SocketAddr| -> Vec<(SocketAddr, SocketAddr)> {
                (0..LANES)
                    .map(|l| {
                        let s = UdpSocket::bind("127.0.0.1:0").expect("a sink");
                        let r = s.local_addr().expect("its address");
                        sinks.push(s);
                        (r, lane_addr(v, l))
                    })
                    .collect()
            };
            let mut cuts = Vec::new();
            let mut fwd = Forwarder { pairs: Vec::new() };
            let mut pair_socks: Vec<Option<Vec<SocketAddr>>> = vec![None; PAIRS.len()];
            for (p, (a, b)) in PAIRS.iter().enumerate() {
                if !DIRECT[p] {
                    continue;
                }
                let socks: Vec<UdpSocket> = (0..LANES)
                    .map(|_| {
                        let s = UdpSocket::bind("127.0.0.1:0").expect("a forwarder socket");
                        s.set_nonblocking(true).expect("non-blocking");
                        s
                    })
                    .collect();
                pair_socks[p] = Some(
                    socks
                        .iter()
                        .map(|s| s.local_addr().expect("its address"))
                        .collect(),
                );
                let cut = Arc::new(AtomicBool::new(false));
                cuts.push(Arc::clone(&cut));
                fwd.pairs.push((socks, ms[*a].real, ms[*b].real, cut));
            }
            let hub_maps: Vec<(SocketAddr, SocketAddr)> =
                [HUB1, HUB2].iter().flat_map(|h| own(&ms[*h])).collect();
            let mut maps: Vec<Vec<(SocketAddr, SocketAddr)>> = Vec::new();
            for m in 0..MACHINES {
                let mut map = own(&ms[m]);
                match ms[m].is {
                    Is::Hub => {
                        for x in [ALPHA, BRAVO, CHARLIE, SIGNER, DELTA, ECHO] {
                            map.extend(own(&ms[x]));
                        }
                    }
                    // The two that join reach every other machine through a hub only
                    // (they carry no flows).
                    Is::Member if JOINERS.contains(&m) => {
                        map.extend(hub_maps.iter().copied());
                        for x in [ALPHA, BRAVO, CHARLIE, SIGNER, DELTA, ECHO] {
                            if x != m {
                                map.extend(sink_for(ms[x].virt));
                            }
                        }
                    }
                    Is::Member => {
                        map.extend(hub_maps.iter().copied());
                        for x in MEMBERS {
                            if x == m {
                                continue;
                            }
                            let p = pair_of(m, x);
                            match &pair_socks[p] {
                                Some(socks) => {
                                    for (l, s) in socks.iter().enumerate() {
                                        map.push((*s, lane_addr(ms[x].virt, l)));
                                    }
                                }
                                None => map.extend(sink_for(ms[x].virt)),
                            }
                        }
                        for x in [SIGNER, DELTA, ECHO] {
                            map.extend(sink_for(ms[x].virt));
                        }
                    }
                    Is::Signer => {
                        map.extend(hub_maps.iter().copied());
                        for x in [ALPHA, BRAVO, CHARLIE, DELTA, ECHO] {
                            map.extend(sink_for(ms[x].virt));
                        }
                    }
                    Is::Outsider => {
                        for x in MEMBERS {
                            map.extend(own(&ms[x]));
                        }
                    }
                }
                maps.push(map);
            }
            for (m, map) in maps.into_iter().enumerate() {
                ms[m].map = map;
            }
            // The outsider's static peers: the members, at their path addresses.
            let statics: Vec<Peer> = MEMBERS
                .iter()
                .map(|x| Peer {
                    id: made[*x].id,
                    static_key: made[*x].s,
                    kem_key: made[*x].ek.clone(),
                    endpoint: ms[*x].virt,
                    also: vec![lane_addr(ms[*x].virt, 1)],
                    inner: vec![IpAddr::V4(ms[*x].v4), IpAddr::V6(ms[*x].v6)],
                    path_size: 1472,
                })
                .collect();
            ms[OUTSIDER].statics = statics;
            let (network, desk) = make_network(&ms);
            let checker = Arc::new(Mutex::new(Checker {
                inner,
                flows: BTreeMap::new(),
                next_id: 1,
                delivered: 0,
                icmp: 0,
                failures: Vec::new(),
                failed: BTreeMap::new(),
                judging: None,
                pending: Vec::new(),
                reorders_explained: 0,
                handed: 0,
                duplicates: 0,
                too_old: 0,
                drained_out_of_order: 0,
                outsider_delivered: 0,
                refused_handed: 0,
                refused_delivered: 0,
                prohibited: 0,
            }));
            let stop = Arc::new(AtomicBool::new(false));
            let up: Arc<Vec<AtomicBool>> =
                Arc::new((0..MACHINES).map(|_| AtomicBool::new(false)).collect());
            let paused = Arc::new(AtomicBool::new(false));
            let carried = Arc::new(AtomicU64::new(0));
            let fwd_dropped = Arc::new(AtomicU64::new(0));
            let mut threads = Vec::new();
            for m in &ms {
                threads.push(kernel_thread(
                    m.m,
                    Arc::clone(&m.ends),
                    Arc::clone(&checker),
                    Arc::clone(&stop),
                ));
            }
            threads.push(generator_thread(
                ms.iter().map(|m| Arc::clone(&m.ends)).collect(),
                Arc::clone(&up),
                Arc::clone(&checker),
                Arc::clone(&paused),
                Arc::clone(&stop),
            ));
            threads.push(forwarder_thread(
                fwd,
                Arc::clone(&stop),
                Arc::clone(&carried),
                Arc::clone(&fwd_dropped),
            ));
            println!("NETWORK made by its tools: id {}", hex::encode(&network));
            World {
                ms,
                desk,
                joined: Vec::new(),
                removal: None,
                removal_seen: vec![None; MACHINES],
                changes: Vec::new(),
                lease_from: None,
                lease_checks: 0,
                lease_reported: BTreeSet::new(),
                removal_checks: 0,
                beats_said: String::new(),
                held_outside: BTreeMap::new(),
                principals: BTreeMap::new(),
                stale_slots: BTreeMap::new(),
                stale_since: BTreeMap::new(),
                slots_at_end: Vec::new(),
                stale_reported: BTreeSet::new(),
                principal_reported: BTreeSet::new(),
                watch: Arc::new(Watch {
                    roster: Mutex::new(roster_ids),
                    removed: Mutex::new(Vec::new()),
                    admits: AtomicU64::new(0),
                    outside: Mutex::new(Vec::new()),
                    leases: Mutex::new((HashMap::new(), Vec::new())),
                }),
                checker,
                up,
                paused,
                stop,
                threads,
                cuts,
                carried,
                fwd_dropped,
                _sinks: sinks,
                rng: Rng(seed ^ 0x00C0_FFEE),
                run_start: Instant::now(),
                last_100: 0,
                last_1s: 0,
                last_5s: 0,
                last_10s: 0,
                last_report: now_ms(),
                disturbed: vec![Vec::new(); PAIRS.len()],
                quiet_from: vec![0; PAIRS.len()],
                pause_end: 0,
                paths: PathWatch::new(),
                path_event_lines: 0,
                path_events_last: None,
                direct_samples: vec![(0, 0); PAIRS.len()],
                trouble: vec![std::collections::VecDeque::new(); MACHINES],
                diag_lines: 0,
                lanes: HashMap::new(),
                lane_changes: std::collections::VecDeque::new(),
                lane_changes_seen: 0,
                sessions: HashMap::new(),
                sessions_seen: 0,
                prev_keys_seen: 0,
                to_replay: Vec::new(),
                replayed_lives: 0,
                replayed_inputs: 0,
                replay_capped: 0,
                heap: Vec::new(),
                foot: Vec::new(),
                foot_small: Vec::new(),
                rss: Vec::new(),
                tables_max: BTreeMap::new(),
                win: None,
                alloc_windows: (0, 0, 0, 0),
                alloc_totals: (0, 0),
                alloc_worst: 0.0,
                alloc_rate_worst: 0.0,
                alloc_ms: 0,
                idle_notes: Vec::new(),
                last_idle: Instant::now(),
                done: Vec::new(),
                judging_ev: None,
                slow_marks: 0,
                notes: Vec::new(),
            }
        }

        fn checker(&self) -> std::sync::MutexGuard<'_, Checker> {
            self.checker.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn fail(&self, kind: &'static str, detail: String) {
            self.checker().fail(kind, detail);
        }

        fn start(&mut self, m: usize) {
            let watch = Arc::clone(&self.watch);
            self.ms[m].start(&watch);
            self.up[m].store(true, Ordering::Relaxed);
            // A new process: its sessions are new.
            self.sessions.retain(|k, _| k.0 != m);
            self.paths.forget(m);
        }

        fn stop(&mut self, m: usize, clean: bool) {
            self.up[m].store(false, Ordering::Relaxed);
            if let Some(l) = self.ms[m].stop(clean) {
                self.to_replay.push(l);
            }
        }

        /// The flows: two each way on every pair (IPv4 and IPv6), and the outsider's to
        /// each member; a flow ends after 2 to 10 minutes and another takes its place.
        fn keep_flows(&mut self, now: u64) {
            let mut c = self.checker.lock().unwrap_or_else(PoisonError::into_inner);
            let mut live: Vec<(usize, usize, bool)> = Vec::new();
            let mut ending = Vec::new();
            for (id, f) in &c.flows {
                if f.stopped.is_none() {
                    live.push((f.def.src, f.def.dst, f.def.v6));
                    // Each flow's own end, made from its id and the run's seed.
                    let life = 120_000 + mix(self.rng.0, u64::from(*id)) % 480_000;
                    if now >= f.started + life {
                        ending.push(*id);
                    }
                }
            }
            for id in ending {
                if let Some(f) = c.flows.get_mut(&id) {
                    f.stopped = Some(now);
                }
            }
            // Flows that ended over 2 minutes ago are forgotten: a packet of one would
            // be late by that much.
            c.flows
                .retain(|_, f| f.stopped.is_none_or(|s| now < s + 120_000));
            let mut wanted: Vec<(usize, usize, bool)> = directions()
                .into_iter()
                .flat_map(|(a, b)| [(a, b, false), (a, b, true)])
                .collect();
            wanted.extend(MEMBERS.iter().map(|m| (OUTSIDER, *m, false)));
            for w in wanted {
                let n = c
                    .flows
                    .values()
                    .filter(|f| f.stopped.is_none() && (f.def.src, f.def.dst, f.def.v6) == w)
                    .count();
                if n == 0 {
                    c.start_flow(w.0, w.1, w.2, now);
                }
            }
        }

        fn disturb(&mut self, pairs: &[usize], start: u64, end: u64) {
            for p in pairs {
                self.disturbed[*p].push((start, end));
            }
        }

        fn judge_reorders(&mut self, now: u64) {
            let mut c = self.checker.lock().unwrap_or_else(PoisonError::into_inner);
            let pending = std::mem::take(&mut c.pending);
            let mut unexplained: Vec<(u64, usize)> = Vec::new();
            let mut judged: Vec<(u64, usize, bool)> = Vec::new();
            for late in pending {
                if now < late.at + 1_500 {
                    c.pending.push(late);
                    continue;
                }
                let Late {
                    at,
                    pair,
                    id,
                    seq,
                    from,
                    highest,
                    highest_from,
                } = late;
                let explained = sampler::explained(&self.disturbed[pair], at);
                judged.push((at, pair, explained));
                if explained {
                    c.reorders_explained += 1;
                } else {
                    unexplained.push((at, pair));
                    c.fail(
                        "reorder",
                        format!(
                            "flow {id} (pair {}-{}): number {seq} after {highest}, at {at} ms, with no disturbance of the pair within {DISTURBED_MS} ms; written by lane {} (write {}) after lane {} (write {})",
                            from.0,
                            from.1,
                            highest_from.0,
                            highest_from.1,
                            NAMES[PAIRS[pair].0],
                            NAMES[PAIRS[pair].1]
                        ),
                    );
                }
            }
            drop(c);
            // (b): the pair's path events in the 5 s before each reorder judged,
            // once a second a pair, so that the next unexplained one explains itself.
            for (at, pair, explained) in judged {
                if self.path_events_last == Some((pair, at / 1_000)) || self.path_event_lines >= 400
                {
                    continue;
                }
                self.path_events_last = Some((pair, at / 1_000));
                self.path_event_lines += 1;
                println!(
                    "PATHEVENTS before the reorder at {at} ms, pair {}-{} ({}): {:?}",
                    NAMES[PAIRS[pair].0],
                    NAMES[PAIRS[pair].1],
                    if explained {
                        "explained"
                    } else {
                        "UNEXPLAINED"
                    },
                    self.paths.events_before(pair, at)
                );
            }
            unexplained.dedup();
            for (at, pair) in unexplained {
                self.diag(at, pair, now);
            }
            // Intervals that can explain nothing any more.
            for d in &mut self.disturbed {
                d.retain(|(_, e)| e.saturating_add(DISTURBED_MS + 60_000) > now);
            }
        }

        /// One turn: every periodic check that is due, then 10 ms.
        fn pump(&mut self) {
            let now = now_ms();
            if now >= self.last_100 + 100 {
                self.last_100 = now;
                self.check_keys(now);
                self.watch_paths(now);
                self.sample_trouble(now);
                self.judge_reorders(now);
                self.check_judging(now);
            }
            if now >= self.last_1s + 1_000 {
                self.last_1s = now;
                self.keep_flows(now);
                self.check_progress(now);
                self.check_admission();
                self.check_lease(now);
                self.check_removal(now);
                self.heartbeat_timeline(now);
                self.sample_direct(now);
            }
            if now >= self.last_5s + 5_000 {
                self.last_5s = now;
                self.sample_memory();
                self.alloc_window(now);
            }
            if now >= self.last_10s + 10_000 {
                self.last_10s = now;
                self.check_tables();
            }
            if now >= self.last_report + 300_000 {
                self.last_report = now;
                let c = self.checker();
                println!(
                    "AT {} s: events {}, delivered {}, failures {}",
                    self.run_start.elapsed().as_secs(),
                    self.done.len(),
                    c.delivered,
                    c.failed.values().sum::<u64>()
                );
                drop(c);
                self.footprint_line();
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        fn pump_for(&mut self, ms: u64) {
            let end = now_ms() + ms;
            while now_ms() < end {
                self.pump();
            }
        }

        /// Turns until `f` holds or `ms` pass; whether it held.
        fn pump_until(&mut self, ms: u64, mut f: impl FnMut(&mut World) -> bool) -> bool {
            let end = now_ms() + ms;
            loop {
                if f(self) {
                    return true;
                }
                if now_ms() >= end {
                    return false;
                }
                self.pump();
            }
        }

        // ---------------------------------------------------------------------------------
        // Recovery.

        fn begin_judging(&mut self, n: usize, ev: Ev, at: u64) {
            let mut c = self.checker.lock().unwrap_or_else(PoisonError::into_inner);
            let marks = c.flows.iter().map(|(id, f)| (*id, f.next_seq)).collect();
            c.judging = Some(Judging {
                at,
                marks,
                recovered: vec![None; 6],
            });
            drop(c);
            self.judging_ev = Some((n, ev, at));
            self.slow_marks = 0;
            let pairs = ev.pairs();
            self.disturb(&pairs, at, u64::MAX);
        }

        fn check_judging(&mut self, now: u64) {
            let Some((n, ev, at)) = self.judging_ev else {
                return;
            };
            let mut c = self.checker.lock().unwrap_or_else(PoisonError::into_inner);
            let j = c.judging.as_ref().expect("judging");
            let all = j.recovered.iter().all(Option::is_some);
            if !all && now < at + RECOVERY_MS {
                drop(c);
                if matches!(ev, Ev::HubRestart { .. })
                    && let Some(&mark) = SLOW_MARKS_MS.get(self.slow_marks)
                    && now >= at + mark
                {
                    self.slow_marks += 1;
                    self.slow(n, mark);
                }
                return;
            }
            let j = c.judging.take().expect("judging");
            let rec: Vec<Option<u64>> = j.recovered.iter().map(|r| r.map(|t| t - j.at)).collect();
            if !all {
                let late: Vec<String> = directions()
                    .iter()
                    .zip(&rec)
                    .filter(|(_, r)| r.is_none())
                    .map(|((a, b), _)| format!("{}->{}", NAMES[*a], NAMES[*b]))
                    .collect();
                c.fail(
                    "recovery",
                    format!(
                        "event {n} ({}) at {at} ms: no data within {RECOVERY_MS} ms on {}",
                        ev.describe(),
                        late.join(", ")
                    ),
                );
            }
            drop(c);
            self.judging_ev = None;
            // The disturbance ends now (a cut's at its restore, below).
            for d in self.disturbed.iter_mut() {
                for iv in d.iter_mut() {
                    if iv.0 == at && iv.1 == u64::MAX {
                        iv.1 = now;
                    }
                }
            }
            for p in ev.pairs() {
                self.quiet_from[p] = self.quiet_from[p].max(now);
            }
            let line: Vec<String> = directions()
                .iter()
                .zip(&rec)
                .map(|((a, b), r)| {
                    format!(
                        "{}->{} {}",
                        &NAMES[*a][..1],
                        &NAMES[*b][..1],
                        r.map_or("-".into(), |t| format!("{t}"))
                    )
                })
                .collect();
            println!(
                "EVENT {n} at {at} ms: {}: recovery (ms) {}",
                ev.describe(),
                line.join(", ")
            );
            self.done.push(Done { n, ev, at, rec });
        }

        /// A hub restart not yet recovered from `mark` ms after it (job 34, the slow hub
        /// restart): each member's sessions with the hubs and its paths to the others.
        fn slow(&self, n: usize, mark: u64) {
            let mut line = format!("SLOW event {n} +{mark} ms:");
            for m in MEMBERS {
                let Some(live) = self.ms[m].live() else {
                    line.push_str(&format!(" {} down;", NAMES[m]));
                    continue;
                };
                let peers = live.observer.peers();
                let hubs: Vec<String> = [HUB1, HUB2]
                    .iter()
                    .map(|h| {
                        let p = peers.iter().find(|p| p.id == self.ms[*h].id);
                        format!(
                            "{} {:?}{}",
                            NAMES[*h],
                            p.and_then(|p| p.session),
                            if p.is_some_and(|p| p.previous) {
                                "+prev"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                let now = now_ms();
                let to_hubs: Vec<String> = [HUB1, HUB2]
                    .iter()
                    .flat_map(|h| live.observer.paths_of(&self.ms[*h].id, now))
                    .map(|v| format!("{:?}", v.state))
                    .collect();
                line.push_str(&format!(
                    " {}: hubs [{}] paths to hubs {to_hubs:?}",
                    NAMES[m],
                    hubs.join(", ")
                ));
                for j in MEMBERS {
                    if j == m {
                        continue;
                    }
                    let paths: Vec<String> = live
                        .observer
                        .paths_of(&self.ms[j].id, now)
                        .iter()
                        .map(|v| {
                            format!(
                                "{}{}:{:?}{}",
                                if matches!(v.via, k5net_path::Via::Direct { .. }) {
                                    "d"
                                } else {
                                    "r"
                                },
                                v.lane,
                                v.state,
                                if v.demoted { ":DEMOTED" } else { "" }
                            )
                        })
                        .collect();
                    line.push_str(&format!(" to {} {paths:?}", NAMES[j]));
                }
                line.push(';');
            }
            println!("{line}");
        }

        fn wait_judged(&mut self) {
            while self.judging_ev.is_some() {
                self.pump();
            }
        }

        // ---------------------------------------------------------------------------------
        // The periodic checks.

        fn check_keys(&mut self, now: u64) {
            for m in roster_machines() {
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                for j in roster_machines() {
                    if j == m {
                        continue;
                    }
                    let look = live.observer.key_look(&self.ms[j].id);
                    if let Some(lanes) = &look.erase_at {
                        if lanes.iter().any(|(_, at)| at.is_some()) {
                            self.prev_keys_seen += 1;
                        }
                        let over: Vec<(u8, u64)> = lanes
                            .iter()
                            .filter_map(|(l, at)| {
                                at.filter(|at| now > at + ERASE_SLACK_MS)
                                    .map(|at| (*l, now - at))
                            })
                            .collect();
                        if !over.is_empty() {
                            self.fail(
                                "key-erasure",
                                format!(
                                    "{} toward {}: a previous lane key held past its erase instant (lane, ms past it): {over:?}",
                                    NAMES[m], NAMES[j]
                                ),
                            );
                        }
                    }
                    let held = self.sessions.entry((m, j)).or_default();
                    let mut next = Vec::new();
                    for (_, index, _) in &look.sessions {
                        let first = match held.iter().find(|s| s.0 == *index) {
                            Some(s) => s.1,
                            None => {
                                self.sessions_seen += 1;
                                now
                            }
                        };
                        next.push((*index, first));
                    }
                    *held = next;
                    let old: Vec<(u32, u64)> = held
                        .iter()
                        .filter(|s| now > s.1 + REJECT_AFTER_MS + 200)
                        .copied()
                        .collect();
                    for (index, first) in old {
                        self.fail(
                            "key-erasure",
                            format!(
                                "{} toward {}: session {index} alive {} ms after it was first seen (REJECT_AFTER {REJECT_AFTER_MS})",
                                NAMES[m],
                                NAMES[j],
                                now - first
                            ),
                        );
                    }
                }
            }
        }

        fn watch_paths(&mut self, now: u64) {
            for m in MEMBERS {
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                for pv in live.observer.peers() {
                    let Some(j) = MEMBERS.iter().copied().find(|x| self.ms[*x].id == pv.id) else {
                        continue;
                    };
                    // The lanes the pair's normal session agreed: the smaller
                    // of the two machines' configured lanes. A change moves the flows of
                    // a lane to another K5P lane, its socket and the far side's lane
                    // thread; only a change of a machine's configuration may make one,
                    // and that is a disturbance of the pair.
                    if matches!(pv.session, Some(Kind::Normal)) {
                        let expected = self.ms[m].lanes.min(self.ms[j].lanes);
                        let was = self.lanes.insert((m, j), pv.lanes);
                        if was != Some(pv.lanes) {
                            if let Some(was) = was {
                                self.lane_changes_seen += 1;
                                self.lane_changes.push_back((now, m, j, was, pv.lanes));
                                if self.lane_changes.len() > 200 {
                                    self.lane_changes.pop_front();
                                }
                                if self.lane_changes_seen <= 400 {
                                    println!(
                                        "LANES at {now} ms: {}->{} {was} -> {}",
                                        NAMES[m], NAMES[j], pv.lanes
                                    );
                                }
                            }
                            if pv.lanes != expected {
                                self.fail(
                                    "lanes",
                                    format!(
                                        "{}->{}: the normal session agreed {} lanes, where the machines' configured lanes give {expected} (before: {was:?})",
                                        NAMES[m], NAMES[j], pv.lanes
                                    ),
                                );
                            } else if was.is_some() {
                                let p = pair_of(m, j);
                                self.disturbed[p].push((now.saturating_sub(SEEN_LATE_MS), now));
                            }
                        }
                    }
                    // The path in use and the pair table, for the sampler: the kind of
                    // the path in use, each lane's own path, a failover copy.
                    let table: Vec<Seen> = live
                        .observer
                        .paths_of(&pv.id, now)
                        .into_iter()
                        .filter(|v| v.table == k5net_path::Table::Pair)
                        .map(|v| Seen {
                            lane: v.lane,
                            via: v.via,
                            state: v.state,
                            demoted: v.demoted,
                        })
                        .collect();
                    let in_use = pv.current.and_then(|c| {
                        live.observer
                            .paths_of(&pv.id, now)
                            .into_iter()
                            .find(|v| v.id == c)
                            .map(|v| Seen {
                                lane: v.lane,
                                via: v.via,
                                state: v.state,
                                demoted: v.demoted,
                            })
                    });
                    let p = pair_of(m, j);
                    let look = Look {
                        from: m,
                        to: j,
                        pair: p,
                        in_use,
                        paths: &table,
                    };
                    for d in self.paths.look(now, &look, &NAMES) {
                        self.disturbed[p].push(d);
                    }
                }
            }
        }

        fn trouble_of(s: &Stats) -> [u64; 10] {
            [
                s.duplicated,
                s.held,
                s.held_for_path,
                s.held_behind,
                s.held_flushed,
                s.hold_dropped,
                s.target_changes,
                s.relayed_out,
                s.send_failed,
                s.probes_out,
            ]
        }

        /// Each member's trouble counters now, kept for 3 s.
        fn sample_trouble(&mut self, now: u64) {
            for m in MEMBERS {
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                let mut st = live.observer.stats();
                for s in live.lane_snaps() {
                    st = st.plus(s.stats);
                }
                let q = &mut self.trouble[m];
                q.push_back((now, Self::trouble_of(&st)));
                while q.front().is_some_and(|(t, _)| now > t + 3_000) {
                    q.pop_front();
                }
            }
        }

        /// A reorder no disturbance explains: what both machines' counters did over the
        /// 3 s before (a change since the first sample of that window), and their paths to
        /// each other now. At most 40 such lines a run.
        fn diag(&mut self, at: u64, pair: usize, now: u64) {
            if self.diag_lines >= 40 {
                return;
            }
            self.diag_lines += 1;
            const NAMES_T: [&str; 10] = [
                "duplicated",
                "held",
                "held_for_path",
                "held_behind",
                "held_flushed",
                "hold_dropped",
                "target_changes",
                "relayed_out",
                "send_failed",
                "probes_out",
            ];
            let (a, b) = PAIRS[pair];
            let mut line = format!(
                "DIAG reorder at {at} ms, {} ms ago, pair {}-{}:",
                now - at,
                NAMES[a],
                NAMES[b]
            );
            for (m, j) in [(a, b), (b, a)] {
                let q = &self.trouble[m];
                if let (Some(first), Some(last)) = (q.front(), q.back()) {
                    let moved: Vec<String> = (0..10)
                        .filter(|k| last.1[*k] != first.1[*k])
                        .map(|k| format!("{} +{}", NAMES_T[k], last.1[k] - first.1[k]))
                        .collect();
                    line.push_str(&format!(
                        " {} over {} ms: [{}];",
                        NAMES[m],
                        last.0 - first.0,
                        moved.join(", ")
                    ));
                }
                if let Some(live) = self.ms[m].live() {
                    let id = self.ms[j].id;
                    let paths: Vec<String> = live
                        .observer
                        .paths_of(&id, now)
                        .iter()
                        .map(|v| {
                            format!(
                                "{}{}:{:?}:rank{}:srtt{:?}:alive{:?}{}",
                                if matches!(v.via, k5net_path::Via::Direct { .. }) {
                                    "d"
                                } else {
                                    "r"
                                },
                                v.lane,
                                v.state,
                                v.rank,
                                v.srtt_ms,
                                v.alive_at.map(|t| now.saturating_sub(t)),
                                if v.demoted { ":DEMOTED" } else { "" }
                            )
                        })
                        .collect();
                    line.push_str(&format!(" paths {}->{} {paths:?};", NAMES[m], NAMES[j]));
                }
            }
            line.push_str(&format!(
                " path events from 5 s before: {:?}",
                self.paths.events_before(pair, at)
            ));
            let lanes: Vec<String> = self
                .lane_changes
                .iter()
                .filter(|(t, m, j, _, _)| {
                    *t + 6_000 >= at && ((*m, *j) == (a, b) || (*m, *j) == (b, a))
                })
                .map(|(t, m, j, x, y)| {
                    format!("{t} {}->{} {x}->{y}", &NAMES[*m][..1], &NAMES[*j][..1])
                })
                .collect();
            line.push_str(&format!(" lane changes from 6 s before: {lanes:?}"));
            println!("{line}");
        }

        /// Whether `m` sends its data to `j` on a direct path now.
        fn on_direct(&self, m: usize, j: usize, now: u64) -> Option<bool> {
            let live = self.ms[m].live()?;
            let id = self.ms[j].id;
            let cur = live
                .observer
                .peers()
                .into_iter()
                .find(|p| p.id == id)?
                .current?;
            let v = live
                .observer
                .paths_of(&id, now)
                .into_iter()
                .find(|v| v.id == cur)?;
            Some(matches!(v.via, k5net_path::Via::Direct { .. }))
        }

        fn sample_direct(&mut self, now: u64) {
            for (p, (a, b)) in PAIRS.iter().enumerate() {
                if let Some(d) = self.on_direct(*a, *b, now) {
                    if d {
                        self.direct_samples[p].0 += 1;
                    } else {
                        self.direct_samples[p].1 += 1;
                    }
                    if d && !DIRECT[p] {
                        self.fail(
                            "corruption",
                            format!(
                                "the relayed-only pair {}-{} is on a direct path: the soak's paths are not what it says",
                                NAMES[*a], NAMES[*b]
                            ),
                        );
                    }
                }
            }
        }

        fn check_progress(&mut self, now: u64) {
            let mut c = self.checker.lock().unwrap_or_else(PoisonError::into_inner);
            let mut late = Vec::new();
            for f in c.flows.values_mut() {
                if f.stopped.is_some() || f.def.src == OUTSIDER {
                    continue;
                }
                let (src, dst) = (&self.ms[f.def.src], &self.ms[f.def.dst]);
                if !src.running() || !dst.running() {
                    continue;
                }
                let pair = pair_of(f.def.src, f.def.dst);
                if self.disturbed[pair].iter().any(|(_, e)| *e == u64::MAX) {
                    continue;
                }
                let from = f
                    .started
                    .max(self.quiet_from[pair])
                    .max(f.last_rx.unwrap_or(0))
                    .max(f.stall_reported)
                    .max(self.pause_end)
                    .max(src.started)
                    .max(dst.started);
                if now > from + PROGRESS_MS {
                    late.push(format!(
                        "flow {} ({}->{} {}) delivered nothing for {} ms",
                        f.def.id,
                        NAMES[f.def.src],
                        NAMES[f.def.dst],
                        if f.def.v6 { "IPv6" } else { "IPv4" },
                        now - from
                    ));
                    f.stall_reported = now;
                }
            }
            for l in late {
                c.fail("progress", l);
            }
        }

        fn check_admission(&mut self) {
            let outside: Vec<String> = std::mem::take(
                &mut *self
                    .watch
                    .outside
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            );
            for o in outside {
                self.fail("admission", o);
            }
            let changes = std::mem::take(
                &mut self
                    .watch
                    .leases
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .1,
            );
            for c in changes {
                println!("{c}");
            }
            let outsider = self.ms[OUTSIDER].id;
            for m in roster_machines() {
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                let mut stale = 0;
                let mut stale_now = BTreeSet::new();
                for pv in live.observer.peers() {
                    // `peers()` lists every slot but the free ones: one whose peer the
                    // loop no longer holds (`has_peer`, its id map) waits to be freed,
                    // and is no peer it holds.
                    if !live.observer.has_peer(&pv.id) {
                        stale += 1;
                        stale_now.insert(pv.id);
                        let now = now_ms();
                        let first = *self.stale_since.entry((m, pv.id)).or_insert(now);
                        if now > first + SLOT_FREE_MS && self.stale_reported.insert((m, pv.id)) {
                            self.fail(
                                "slots",
                                format!(
                                    "{}'s data loop still lists the slot of {}, which it no longer holds, {} ms after it was first seen so: slots {:?}",
                                    NAMES[m],
                                    short(&pv.id),
                                    now - first,
                                    live.observer.slots()
                                ),
                            );
                        }
                        continue;
                    }
                    let listed = self
                        .watch
                        .roster
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains(&pv.id);
                    if !listed {
                        let now = now_ms();
                        let e = self.held_outside.entry((m, pv.id)).or_insert((now, now));
                        e.1 = now;
                        let look = live.observer.key_look(&pv.id);
                        // A join principal (K5P §4.9; control §9.2): a joiner on a join
                        // session under an invite, which the hub admits though it is no
                        // member, and the hub as the joiner holds it for the join. It is
                        // allowed for as long as a join session can live (it is never
                        // rekeyed, so REJECT_AFTER from its start, K5P §5) and no longer.
                        if look.sessions.iter().any(|(_, _, k)| *k == Kind::Join) {
                            self.principals.entry(pv.id).or_insert(now);
                        }
                        if let Some(first) = self.principals.get(&pv.id).copied() {
                            if now <= first + REJECT_AFTER_MS + PRINCIPAL_SLACK_MS {
                                continue;
                            }
                            if !self.principal_reported.insert((m, pv.id)) {
                                continue;
                            }
                            self.fail(
                                "admission",
                                format!(
                                    "{}'s data loop holds the join principal {} {} ms after it was first seen on a join session (a join session lives at most REJECT_AFTER {REJECT_AFTER_MS} ms): session {:?}, lane sessions {:?}",
                                    NAMES[m],
                                    short(&pv.id),
                                    now - first,
                                    pv.session,
                                    look.sessions
                                ),
                            );
                            continue;
                        }
                        self.fail(
                            "admission",
                            format!(
                                "{}'s data loop holds {}, not in the roster: session {:?}, current {:?}, lane sessions {:?}",
                                NAMES[m],
                                short(&pv.id),
                                pv.session,
                                pv.current,
                                look.sessions
                            ),
                        );
                    }
                }
                self.stale_since
                    .retain(|(mm, id), _| *mm != m || stale_now.contains(id));
                let e = self.stale_slots.entry(m).or_insert(0);
                *e = (*e).max(stale);
                if live.observer.has_peer(&outsider) {
                    self.fail(
                        "admission",
                        format!("{}'s data loop has the outsider", NAMES[m]),
                    );
                }
                let look = live.observer.key_look(&outsider);
                if !look.sessions.is_empty() {
                    self.fail(
                        "admission",
                        format!(
                            "{} has a session with the outsider: {:?}",
                            NAMES[m], look.sessions
                        ),
                    );
                }
            }
        }

        fn sample_memory(&mut self) {
            let t = self.run_start.elapsed().as_secs_f64();
            let recorded: usize = self
                .ms
                .iter()
                .filter_map(|m| m.life.as_ref())
                .chain(self.to_replay.iter())
                .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner).bytes())
                .sum();
            let live = LIVE.load(Ordering::Relaxed).saturating_sub(recorded as u64);
            plant_leak(PLANT_LEAK_KIB.load(Ordering::Relaxed));
            let foot = footprint();
            let big = large_resident();
            let res = rss();
            self.heap.push((t, live));
            self.foot.push((t, foot));
            self.foot_small.push((t, foot.saturating_sub(big)));
            self.rss.push((t, res));
            if MEMORY_TRACE.load(Ordering::Relaxed) {
                println!(
                    "MEMSAMPLE {t:.0} s: footprint {:.1} MiB (less the large blocks' resident pages {:.1} MiB), resident {:.1} MiB, live heap {:.1} MiB (blocks of 128 KiB or more {:.1} MiB, {:.1} MiB of it resident; replay record {:.1} MiB); {}; {}",
                    mib(foot),
                    mib(foot.saturating_sub(big)),
                    mib(res),
                    mib(LIVE.load(Ordering::Relaxed)),
                    mib(LIVE_LARGE.load(Ordering::Relaxed)),
                    mib(big),
                    mib(recorded as u64),
                    malloc_held(),
                    smaps_anon()
                );
            }
        }

        /// Where the footprint goes (job 34): the daemons' live heap, its blocks of
        /// [`LARGE`] or more, the replay record (this program's), the threads, and on Linux
        /// the anonymous memory by kind of mapping (`smaps_anon`).
        fn footprint_line(&self) {
            let recorded: usize = self
                .ms
                .iter()
                .filter_map(|m| m.life.as_ref())
                .chain(self.to_replay.iter())
                .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner).bytes())
                .sum();
            println!(
                "FOOTPRINT at {} s: footprint {:.1} MiB; live heap {:.1} MiB (blocks of 128 KiB or more {:.1} MiB), of it the replay record {:.1} MiB; {}",
                self.run_start.elapsed().as_secs(),
                mib(footprint()),
                mib(LIVE.load(Ordering::Relaxed)),
                mib(LIVE_LARGE.load(Ordering::Relaxed)),
                mib(recorded as u64),
                smaps_anon()
            );
        }

        fn check_tables(&mut self) {
            for (m, name_m) in NAMES.iter().enumerate() {
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                let z = live.observer.path_sizes();
                for snap in live.lane_snaps() {
                    for (name, v, cap) in table_caps(&snap.tables, &z, MACHINES, LANES) {
                        let e = self.tables_max.entry(name).or_insert((0, cap));
                        e.0 = e.0.max(v);
                        if v > cap {
                            self.fail(
                                "memory",
                                format!(
                                    "{} lane {}: table {name} holds {v}, over its cap {cap}",
                                    name_m, snap.lane
                                ),
                            );
                        }
                    }
                }
            }
        }

        /// Every lane's and the machine's counters of every running daemon, added.
        fn stats_now(&self) -> Stats {
            let mut st = Stats::default();
            for m in &self.ms {
                if let Some(live) = m.live() {
                    st = st.plus(live.observer.stats());
                    for s in live.lane_snaps() {
                        st = st.plus(s.stats);
                    }
                }
            }
            st
        }

        fn quiet(&self, now: u64) -> bool {
            self.judging_ev.is_none()
                && !self.paused.load(Ordering::Relaxed)
                && self
                    .ms
                    .iter()
                    .all(|m| m.running() && now > m.started + 30_000)
                && self
                    .disturbed
                    .iter()
                    .flatten()
                    .all(|(_, e)| *e != u64::MAX && now > e + 10_000)
        }

        fn alloc_window(&mut self, now: u64) {
            let key = |s: &Stats| -> [u64; 11] {
                [
                    s.probes_in,
                    s.probes_out,
                    s.held,
                    s.control_waited,
                    s.established,
                    s.fragments,
                    s.duplicated,
                    s.icmp_sent,
                    s.net_changes,
                    s.send_failed,
                    s.hold_dropped,
                ]
            };
            if !self.quiet(now) {
                self.win = None;
                return;
            }
            let st = self.stats_now();
            let packets = st.sealed + st.opened;
            let allocs = LANE_ALLOCS.load(Ordering::Relaxed);
            if let Some((t0, a0, p0, k0)) = self.win
                && now >= t0 + ALLOC_WINDOW_MS
            {
                let (da, dp) = (allocs - a0, packets.saturating_sub(p0));
                let off = key(&st) != k0;
                self.alloc_windows.0 += 1;
                self.alloc_totals.0 += da;
                self.alloc_totals.1 += dp;
                let span = (now - t0).max(1);
                self.alloc_ms += span;
                let per_s = da as f64 * 1000.0 / span as f64;
                self.alloc_rate_worst = self.alloc_rate_worst.max(per_s);
                let per_packet = RATE.load(Ordering::Relaxed) >= ALLOC_PER_PACKET_RATE;
                if !per_packet && per_s > ALLOC_WORST_PER_S {
                    self.fail(
                        "allocation",
                        format!(
                            "{da} blocks on the lane threads over {span} ms ({per_s:.1} a second; below {ALLOC_PER_PACKET_RATE} packets a second a flow the bound is {ALLOC_WORST_PER_S} a second in any window)"
                        ),
                    );
                }
                if da == 0 {
                    self.alloc_windows.1 += 1;
                } else if off {
                    self.alloc_windows.2 += 1;
                } else {
                    self.alloc_windows.3 += 1;
                    if self.alloc_windows.3 <= 5 {
                        println!(
                            "NOTE allocation at {now} ms: {da} blocks on lane threads over {} ms and {dp} packets with nothing off the steady path counted (timers only)",
                            now - t0
                        );
                    }
                }
                if dp >= 1_000 {
                    let ratio = da as f64 / dp as f64;
                    self.alloc_worst = self.alloc_worst.max(ratio);
                    if per_packet && da * 10 > dp {
                        self.fail(
                            "allocation",
                            format!(
                                "{da} blocks on the lane threads for {dp} packets over {} ms ({ratio:.3} a packet; the bound is 0.1)",
                                now - t0
                            ),
                        );
                    }
                }
            }
            if self.win.is_none_or(|w| now >= w.0 + ALLOC_WINDOW_MS) {
                self.win = Some((now, allocs, packets, key(&st)));
            }
        }

        // ---------------------------------------------------------------------------------
        // Spin.

        fn idle_check(&mut self) {
            self.paused.store(true, Ordering::Relaxed);
            self.pump_for(3_000);
            let window = Duration::from_secs(3);
            let lane_cpu = |w: &World| -> Vec<(String, u64)> {
                w.ms.iter()
                    .filter_map(|m| m.live().map(|l| (m.m, l)))
                    .flat_map(|(m, l)| {
                        l.lane_snaps()
                            .into_iter()
                            .map(move |s| (format!("{} lane {}", NAMES[m], s.lane), s.cpu_ns))
                    })
                    .collect()
            };
            let t0 = Instant::now();
            let lanes0 = lane_cpu(self);
            let threads0 = cpu_by_thread();
            let own0 = own_cpu_us();
            let proc0 = process_cpu_us();
            let main_cpu0 = thread_cpu_us();
            self.pump_for(window.as_millis() as u64);
            let secs = t0.elapsed().as_secs_f64();
            let lanes1 = lane_cpu(self);
            let threads1 = cpu_by_thread();
            let own1 = own_cpu_us();
            let proc1 = process_cpu_us();
            let main_cpu1 = thread_cpu_us();
            self.paused.store(false, Ordering::Relaxed);
            self.pause_end = now_ms();
            let mut worst = (0.0f64, String::new());
            for (name, ns) in &lanes1 {
                if let Some((_, was)) = lanes0.iter().find(|x| &x.0 == name) {
                    let pct = (ns.saturating_sub(*was)) as f64 / 1e9 / secs * 100.0;
                    if pct > worst.0 {
                        worst = (pct, format!("{name} (its own clock)"));
                    }
                }
            }
            let limit = if cfg!(target_os = "linux") { 5.0 } else { 10.0 };
            let pid = format!("/{}", std::process::id());
            if cfg!(target_os = "linux") {
                for (name, ms) in &threads1 {
                    if name.starts_with("soak-") || name.ends_with(&pid) {
                        continue;
                    }
                    let was = threads0.iter().find(|b| &b.0 == name).map_or(0.0, |b| b.1);
                    let pct = (ms - was) / (secs * 1000.0) * 100.0;
                    if pct > worst.0 {
                        worst = (pct, name.clone());
                    }
                }
            } else {
                // The process, less this program's own threads (the main thread's taken
                // apart).
                let daemons = (proc1 - proc0)
                    .saturating_sub(own1 - own0)
                    .saturating_sub(main_cpu1 - main_cpu0);
                let pct = daemons as f64 / 1e6 / secs * 100.0;
                if pct > worst.0 {
                    worst = (pct, "the process less this program's threads".into());
                }
            }
            let note = format!(
                "at {} s: busiest {} {:.1}% of a core over {secs:.1} s with no data (limit {limit}%)",
                self.run_start.elapsed().as_secs(),
                worst.1,
                worst.0
            );
            println!("IDLE {note}");
            if worst.0 > limit {
                self.fail("spin", note.clone());
            }
            self.idle_notes.push(note);
            self.last_idle = Instant::now();
        }

        // ---------------------------------------------------------------------------------
        // Settling and the events.

        /// Every direction delivered in the last 3 s, and every member and the signer have
        /// a normal session with both hubs.
        fn settled(&self, now: u64) -> bool {
            let c = self.checker();
            let data = directions().iter().all(|(a, b)| {
                c.flows.values().any(|f| {
                    f.def.src == *a && f.def.dst == *b && f.last_rx.is_some_and(|t| now < t + 3_000)
                })
            });
            drop(c);
            data && [ALPHA, BRAVO, CHARLIE, SIGNER].iter().all(|m| {
                self.ms[*m].live().is_some_and(|l| {
                    let peers = l.observer.peers();
                    [HUB1, HUB2].iter().all(|h| {
                        peers
                            .iter()
                            .any(|p| p.id == self.ms[*h].id && p.session == Some(Kind::Normal))
                    })
                })
            })
        }

        fn replay_queued(&mut self) {
            for l in std::mem::take(&mut self.to_replay) {
                let life = l.lock().unwrap_or_else(PoisonError::into_inner);
                match replay(&life) {
                    Ok(n) => {
                        self.replayed_lives += 1;
                        self.replayed_inputs += n as u64;
                        if life.past > 0 {
                            self.replay_capped += 1;
                        }
                    }
                    Err(why) => {
                        drop(life);
                        self.fail("replay", why);
                    }
                }
            }
        }

        // ---------------------------------------------------------------------------------
        // The network's changes during the soak, by its tools (`tests/network.rs` checks
        // each tool's refusals; here they run against the traffic and the invariants).

        fn desk_file(&self, f: &str) -> String {
            self.desk.join(f).display().to_string()
        }

        /// What a step changed, with when: a `NETWORK` line now and in the report.
        fn note_change(&mut self, line: String) {
            println!("NETWORK {line}");
            self.changes.push(line);
        }

        /// Until `f` holds, the soak going on meanwhile; a failure names `what`.
        fn must_until(&mut self, what: &str, ms: u64, f: impl FnMut(&mut World) -> bool) {
            if !self.pump_until(ms, f) {
                let status: Vec<String> = [ALPHA, HUB1, HUB2, SIGNER, DELTA, ECHO]
                    .iter()
                    .map(|m| format!("{}: {}", NAMES[*m], self.ms[*m].node_status()))
                    .collect();
                panic!("{what}: not within {ms} ms\n{}", status.join("\n"));
            }
        }

        /// An approval by the key-file approver (`k5net approve`), on the admin's
        /// machine: shown first (nothing signed), then confirmed by the entry id it
        /// showed; then sent with `k5net publish 23`, and the admin's saved roster at
        /// `epoch`. Returns what it showed.
        fn approve(&mut self, what: &[&str], tokens: &[&String], out: &str, epoch: u64) -> String {
            let mut words: Vec<&str> = vec!["approve"];
            words.extend_from_slice(what);
            for t in tokens {
                words.extend_from_slice(&["--token", t.as_str()]);
            }
            let shown = must("approve (shown)", self.ms[ALPHA].tool(&words));
            assert!(shown.contains("nothing was signed"), "{shown}");
            let entry = after(&shown, "\nentry ").to_string();
            words.extend_from_slice(&["--confirm", &entry, "--out", out]);
            must("approve (confirmed)", self.ms[ALPHA].tool(&words));
            let submit = format!("{out}.submit");
            must(
                "publish 23",
                self.ms[ALPHA].ctl(&["publish", "23", &submit]),
            );
            self.must_until(&format!("the admin saved epoch {epoch}"), 60_000, |w| {
                w.ms[ALPHA].saved_epoch() == Some(epoch)
            });
            shown
        }

        /// A machine joins as `k5net` does it (control §9): the issuer's tool on the
        /// admin's machine, the signer's co-signature at its console, the invite issued
        /// to both hubs, `k5net join <line-file>` on the new machine, the two CHECK
        /// CODEs compared, the yes, the add entry approved by both tokens and published.
        /// It ends when the joiner says it is a member and the admin saved `epoch`.
        fn join(&mut self, j: usize, epoch: u64) {
            let t0 = now_ms();
            let name = NAMES[j];
            let (conf, t1, t2) = (
                self.desk_file("network.conf"),
                self.desk_file("t1"),
                self.desk_file("t2"),
            );
            let (request, invite, code, line, add) = (
                self.desk_file(&format!("{name}.invite-request")),
                self.desk_file(&format!("{name}.invite")),
                self.desk_file(&format!("{name}.code")),
                self.desk_file(&format!("{name}.join-line")),
                self.desk_file(&format!("{name}.add")),
            );
            let (v4, v6) = (self.ms[j].v4.to_string(), self.ms[j].v6.to_string());
            let desk = self.desk.display().to_string();
            let out = must(
                "add",
                self.ms[ALPHA].tool(&[
                    "add",
                    name,
                    "--token",
                    &t1,
                    "--network",
                    &conf,
                    "--role",
                    "server",
                    "--v4",
                    &v4,
                    "--v6",
                    &v6,
                    "--out",
                    &desk,
                ]),
            );
            let invite_id = after(&out, "\ninvite ").to_string();
            // The signer's console reads and writes inside its own state directory (the
            // service's sandbox hides /home and /tmp): the request is carried there and
            // the co-signed invite carried back, as an operator does.
            let sdesk = self.ms[SIGNER].dir.join("desk");
            std::fs::create_dir_all(&sdesk).expect("the signer's desk");
            let (s_request, s_invite) = (
                sdesk.join(format!("{name}.invite-request")),
                sdesk.join(format!("{name}.invite")),
            );
            std::fs::copy(&request, &s_request).expect("the request carried");
            must(
                "cosign-invite",
                self.ms[SIGNER].ctl(&[
                    "cosign-invite",
                    &s_request.display().to_string(),
                    &s_invite.display().to_string(),
                ]),
            );
            std::fs::copy(&s_invite, &invite).expect("the invite carried");
            let out = must(
                "invite issue",
                self.ms[ALPHA].ctl(&["invite", "issue", &invite, &code]),
            );
            assert!(out.contains("sent to 2 hub(s)"), "{out}");
            let (ha, hb) = (
                hex::encode(&self.ms[HUB1].id[..4]),
                hex::encode(&self.ms[HUB2].id[..4]),
            );
            self.must_until("both hubs hold the invite", 30_000, |w| {
                let s = w.ms[ALPHA].node_status();
                s.contains(&format!("{ha} code 0")) && s.contains(&format!("{hb} code 0"))
            });
            let shown = Arc::new(Mutex::new(Vec::new()));
            let joining = {
                let args = vec![
                    "--socket".to_string(),
                    self.ms[j].socket().display().to_string(),
                    "join".to_string(),
                    line,
                ];
                let o = Arc::clone(&shown);
                std::thread::Builder::new()
                    .name(format!("soak-join-{name}"))
                    .spawn(move || {
                        let mut w = Shared(Arc::clone(&o));
                        let mut err = Shared(Arc::clone(&o));
                        k5net_ctl::cli::run(&args, &mut w, &mut err)
                    })
                    .expect("the join's thread")
            };
            let said = |s: &Arc<Mutex<Vec<u8>>>| {
                String::from_utf8_lossy(&s.lock().unwrap_or_else(PoisonError::into_inner))
                    .into_owned()
            };
            let mut codes = (None, None);
            self.must_until("both screens show a CHECK CODE", 60_000, |w| {
                codes = (code_in(&said(&shown)), code_in(&w.ms[ALPHA].node_status()));
                codes.0.is_some() && codes.1.is_some()
            });
            assert_eq!(codes.0, codes.1, "the two CHECK CODEs");
            must(
                "invite decide",
                self.ms[ALPHA].ctl(&["invite", "decide", &invite_id, "yes", &add]),
            );
            let approved = self.desk_file(&format!("{name}.approved"));
            // The joiner is the roster's from the add entry on.
            self.watch
                .roster
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(self.ms[j].id);
            let shown_add = self.approve(&[add.as_str()], &[&t1, &t2], &approved, epoch);
            assert!(
                shown_add.contains(&format!("ADDS member {name} (server) at {v4}")),
                "{shown_add}"
            );
            self.must_until(&format!("`k5net join` on {name} ends"), 150_000, |_| {
                joining.is_finished()
            });
            let code = joining.join().expect("the join's thread");
            let text = said(&shown);
            assert_eq!(code, 0, "{name}: k5net join: {text}");
            assert!(text.contains("joined: this machine is a member"), "{text}");
            let now = now_ms();
            self.joined.push((j, now));
            self.note_change(format!(
                "{name} joined at {now} ms (epoch {epoch}), {} ms from `k5net add` to member",
                now - t0
            ));
        }

        /// The changes: two machines join (delta and echo), the leases of the role server
        /// change, and echo is removed; each through the key-file approver and published
        /// by the admin's daemon. Epochs 1 to 4.
        fn network_changes(&mut self) {
            let t0 = now_ms();
            self.join(DELTA, 1);
            self.join(ECHO, 2);
            let (t1, t2) = (self.desk_file("t1"), self.desk_file("t2"));
            let out = self.desk_file("leases.approved");
            let shown = self.approve(&["leases", "server=43200"], &[&t1, &t2], &out, 3);
            assert!(
                shown.contains("SETS leases: server 86400 s → 43200 s"),
                "{shown}"
            );
            self.note_change(format!(
                "the leases of the role server 86400 s -> 43200 s at {} ms (epoch 3)",
                now_ms()
            ));
            let out = self.desk_file("remove.approved");
            self.watch
                .removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((self.ms[ECHO].id, 4));
            let shown = self.approve(&["remove", "echo"], &[&t1], &out, 4);
            assert!(shown.contains("REMOVES echo (server"), "{shown}");
            self.removal = Some((ECHO, 4));
            self.note_change(format!("echo removed at {} ms (epoch 4)", now_ms()));
            self.must_until(
                "every running machine of the roster holds epoch 4",
                60_000,
                |w| {
                    roster_machines()
                        .iter()
                        .filter(|m| **m != ECHO && w.ms[**m].running())
                        .all(|m| w.life_of(*m).1 >= Some(4))
                },
            );
            self.note_change(format!(
                "every machine holds epoch 4 at {} ms; the changes took {} ms",
                now_ms(),
                now_ms() - t0
            ));
        }

        /// A machine's node, after its last input: (its lease, its head epoch, its
        /// counts).
        fn life_of(&self, m: usize) -> (Option<bool>, Option<u64>, Counts) {
            self.ms[m]
                .life
                .as_ref()
                .map_or((None, None, Counts::default()), |l| {
                    let l = l.lock().unwrap_or_else(PoisonError::into_inner);
                    (l.lease, l.epoch, l.counts)
                })
        }

        /// Each change of the signer's heartbeats signed and of each member's accepted
        /// and refused, as `HEARTBEATS` lines: when the network's leases began.
        fn heartbeat_timeline(&mut self, now: u64) {
            let mut line = Vec::new();
            let mut time = None;
            for m in [SIGNER, ALPHA, BRAVO, CHARLIE, DELTA, ECHO] {
                let (lease, epoch, c) = self.life_of(m);
                if m == SIGNER {
                    let signer = self.ms[m]
                        .life
                        .as_ref()
                        .and_then(|l| l.lock().unwrap_or_else(PoisonError::into_inner).signer);
                    line.push(format!("signer caught up {:?}", signer.map(|(_, c)| c)));
                    time = signer.map(|(t, _)| t);
                }
                line.push(format!(
                    "{} signed {} accepted {} refused {} rearms {} lease {lease:?} epoch {epoch:?}",
                    NAMES[m],
                    c.heartbeats_signed,
                    c.heartbeats_accepted,
                    c.heartbeats_refused,
                    c.rearms
                ));
            }
            let text = line.join("; ");
            if text != self.beats_said {
                println!("HEARTBEATS at {now} ms (signer time {time:?}): {text}");
                self.beats_said = text;
            }
        }

        /// The lease invariant: once the network settled, every member's own node says
        /// its lease holds (the signer's heartbeats reach it, or a re-arm stands for
        /// them), from [`LEASE_GRACE_MS`] after its daemon started; a joined member from
        /// [`JOINED_LEASE_GRACE_MS`] after its join ended. The removed member is not
        /// judged.
        fn check_lease(&mut self, now: u64) {
            let Some(from) = self.lease_from else {
                return;
            };
            let mut judged: Vec<(usize, u64)> = MEMBERS.iter().map(|m| (*m, from)).collect();
            for (j, at) in &self.joined {
                if self.removal.is_none_or(|(r, _)| r != *j) {
                    judged.push((*j, at + JOINED_LEASE_GRACE_MS - LEASE_GRACE_MS));
                }
            }
            for (m, since) in judged {
                if !self.ms[m].running() || now < since.max(self.ms[m].started) + LEASE_GRACE_MS {
                    continue;
                }
                self.lease_checks += 1;
                let (lease, epoch, counts) = self.life_of(m);
                if lease != Some(true) && self.lease_reported.insert((m, self.ms[m].starts)) {
                    self.fail(
                        "lease",
                        format!(
                            "{}'s node says its lease does not hold ({lease:?}) {} ms after its start (epoch {epoch:?}; heartbeats accepted {}, refused {}, re-arms {})",
                            NAMES[m],
                            now - self.ms[m].started,
                            counts.heartbeats_accepted,
                            counts.heartbeats_refused,
                            counts.rearms
                        ),
                    );
                }
            }
        }

        /// The removal invariant: from [`REMOVAL_MS`] after a machine first holds the
        /// removal's epoch, no data loop of it holds the removed member, and no lane has
        /// a session with it.
        fn check_removal(&mut self, now: u64) {
            let Some((r, epoch)) = self.removal else {
                return;
            };
            let rid = self.ms[r].id;
            for m in roster_machines() {
                if m == r || !self.ms[m].running() {
                    continue;
                }
                if self.removal_seen[m].is_none() && self.life_of(m).1 >= Some(epoch) {
                    self.removal_seen[m] = Some(now);
                }
                let Some(seen) = self.removal_seen[m] else {
                    continue;
                };
                if now < seen + REMOVAL_MS {
                    continue;
                }
                let Some(live) = self.ms[m].live() else {
                    continue;
                };
                self.removal_checks += 1;
                let held = live.observer.has_peer(&rid);
                let sessions = live.observer.key_look(&rid).sessions;
                if held || !sessions.is_empty() {
                    self.fail(
                        "removal",
                        format!(
                            "{} still holds {} (removed at epoch {epoch}) {} ms after it held that epoch: in its data loop {held}, sessions {:?}",
                            NAMES[m],
                            NAMES[r],
                            now - seen,
                            sessions
                        ),
                    );
                }
            }
        }

        /// At the end, before the machines stop: every member that joined during the
        /// soak (and was not removed) ends with a valid lease, has accepted the signer's
        /// heartbeats, and is admitted by every member of entry 0; the removal was judged.
        fn end_checks(&mut self) {
            for m in roster_machines() {
                if let Some(live) = self.ms[m].live() {
                    let line = format!("{} at the end: {:?}", NAMES[m], live.observer.slots());
                    self.slots_at_end.push(line);
                }
            }
            for (j, _) in self.joined.clone() {
                if self.removal.is_some_and(|(r, _)| r == j) {
                    continue;
                }
                let (lease, epoch, counts) = self.life_of(j);
                println!(
                    "JOINED {} ends: lease holds {lease:?}, epoch {epoch:?}, heartbeats accepted {}",
                    NAMES[j], counts.heartbeats_accepted
                );
                if lease != Some(true) || counts.heartbeats_accepted == 0 {
                    self.fail(
                        "lease",
                        format!(
                            "{}, which joined during the soak, ends without a valid lease ({lease:?}; heartbeats accepted {})",
                            NAMES[j], counts.heartbeats_accepted
                        ),
                    );
                }
                let id = self.ms[j].id;
                let admitted: Vec<(usize, Option<(bool, bool)>)> = {
                    let l = self
                        .watch
                        .leases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    MEMBERS
                        .iter()
                        .map(|m| (*m, l.0.get(&(NAMES[*m], id)).copied()))
                        .collect()
                };
                for (m, a) in admitted {
                    if !a.is_some_and(|(d, r)| d || r) {
                        self.fail(
                            "lease",
                            format!(
                                "{}'s node does not let data go to {} at the end: {a:?}",
                                NAMES[m], NAMES[j]
                            ),
                        );
                    }
                }
            }
            if self.removal.is_some() && self.removal_checks == 0 {
                self.fail(
                    "removal",
                    "a member was removed and no machine was ever judged after it".into(),
                );
            }
        }

        fn run_event(&mut self, n: usize, ev: Ev) {
            match ev {
                // A restart is judged from the instant the machine is down: a packet sent
                // before that may still arrive and must not count as a recovery.
                Ev::MemberRestart { m, clean } => {
                    self.stop(m, clean);
                    self.begin_judging(n, ev, now_ms());
                    self.start(m);
                    self.wait_judged();
                }
                Ev::HubRestart { h, clean } => {
                    self.stop(h, clean);
                    self.begin_judging(n, ev, now_ms());
                    self.start(h);
                    self.wait_judged();
                }
                // The signer silent: its daemon stopped (clean), and started again from
                // its disk (its signer time and record), as a signer host that was off.
                Ev::SignerSilent { secs } => {
                    let at = now_ms();
                    self.begin_judging(n, ev, at);
                    self.stop(SIGNER, true);
                    self.pump_for(secs * 1000);
                    self.start(SIGNER);
                    self.wait_judged();
                }
                Ev::RestartWhileSilent { m, clean, after } => {
                    self.stop(SIGNER, true);
                    // What was signed is delivered before the restart.
                    self.pump_for(3_000);
                    self.stop(m, clean);
                    self.begin_judging(n, ev, now_ms());
                    self.start(m);
                    self.wait_judged();
                    let counts = self.ms[m]
                        .life
                        .as_ref()
                        .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner).counts)
                        .unwrap_or_default();
                    println!(
                        "EVENT {n}: {}'s new life while the signer was silent: re-arms {}, heartbeats accepted {}",
                        NAMES[m], counts.rearms, counts.heartbeats_accepted
                    );
                    self.pump_for(after * 1000);
                    self.start(SIGNER);
                }
                Ev::Cut { pair, secs } => {
                    let k = PAIRS
                        .iter()
                        .enumerate()
                        .filter(|(p, _)| DIRECT[*p])
                        .position(|(p, _)| p == pair)
                        .expect("a direct pair");
                    let at = now_ms();
                    self.begin_judging(n, ev, at);
                    self.cuts[k].store(true, Ordering::Relaxed);
                    self.pump_for(secs * 1000);
                    self.cuts[k].store(false, Ordering::Relaxed);
                    let back = now_ms();
                    self.disturb(&[pair], at, back);
                    self.wait_judged();
                }
            }
        }
    }

    // -------------------------------------------------------------------------------------
    // Memory and threads (as the soak reads them).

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

    /// What the C allocator holds (glibc's `mallinfo2`, summed over every arena): the
    /// bytes it has from the system in its arenas, the bytes in blocks of their own
    /// mapping, the bytes in use and the bytes free that it keeps; elsewhere nothing.
    fn malloc_held() -> String {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            /// glibc's `struct mallinfo2` (`malloc.h`, glibc 2.33 and later).
            #[repr(C)]
            struct MallInfo2 {
                arena: usize,
                ordblks: usize,
                smblks: usize,
                hblks: usize,
                hblkhd: usize,
                usmblks: usize,
                fsmblks: usize,
                uordblks: usize,
                fordblks: usize,
                keepcost: usize,
            }
            unsafe extern "C" {
                fn mallinfo2() -> MallInfo2;
            }
            // SAFETY: `mallinfo2` takes nothing and returns the struct by value; it only
            // locks and reads each arena.
            let m = unsafe { mallinfo2() };
            format!(
                "malloc: arenas from the system {:.1} MiB, own mappings {:.1} MiB ({}), in use {:.1} MiB, free kept {:.1} MiB ({} free blocks), top kept {:.1} MiB",
                mib(m.arena as u64),
                mib(m.hblkhd as u64),
                m.hblks,
                mib(m.uordblks as u64),
                mib(m.fordblks as u64),
                m.ordblks,
                mib(m.keepcost as u64)
            )
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        {
            String::from("(malloc counts on Linux with glibc only)")
        }
    }

    /// The process's anonymous memory by kind of mapping (Linux, `/proc/self/smaps`): the
    /// main heap (`[heap]`), the allocator's thread arenas (a writable mapping with its
    /// reserved, inaccessible rest just above it), thread stacks (a writable mapping with
    /// a guard page just below it), the other mappings (large blocks), and the threads.
    /// Socket buffers are the kernel's and are in none of it.
    fn smaps_anon() -> String {
        #[cfg(target_os = "linux")]
        {
            let s = std::fs::read_to_string("/proc/self/smaps").expect("/proc/self/smaps");
            // (start, end, perms, name, Anonymous kB)
            let mut maps: Vec<(u64, u64, String, String, u64)> = Vec::new();
            for line in s.lines() {
                let mut f = line.split_whitespace();
                let first = f.next().unwrap_or("");
                if let Some((a, b)) = first.split_once('-')
                    && let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16))
                {
                    let perms = f.next().unwrap_or("").to_string();
                    let name = f.nth(3).unwrap_or("").to_string();
                    maps.push((a, b, perms, name, 0));
                } else if let Some(v) = line.strip_prefix("Anonymous:")
                    && let Some(m) = maps.last_mut()
                {
                    m.4 = v.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
                }
            }
            let mut by: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
            for (i, (a, b, perms, name, kb)) in maps.iter().enumerate() {
                if *kb == 0 {
                    continue;
                }
                let none_at = |j: Option<usize>, at: u64, below: bool| {
                    j.and_then(|j| maps.get(j)).is_some_and(|m| {
                        m.2.starts_with("---")
                            && m.3.is_empty()
                            && if below { m.1 == at } else { m.0 == at }
                    })
                };
                let kind = if name == "[heap]" {
                    "main heap"
                } else if name == "[stack]" {
                    "main stack"
                } else if name.starts_with('[') {
                    "named"
                } else if !name.is_empty() {
                    "file-backed"
                } else if !perms.starts_with("rw") {
                    "other"
                } else if none_at(i.checked_sub(1), *a, true)
                    && maps[i - 1].1 - maps[i - 1].0 <= 64 * 1024
                {
                    "thread stacks"
                } else if none_at(Some(i + 1), *b, false) {
                    "arenas"
                } else {
                    "other mappings"
                };
                let e = by.entry(kind).or_insert((0, 0));
                e.0 += kb * 1024;
                e.1 += 1;
            }
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let threads = status
                .lines()
                .find_map(|l| l.strip_prefix("Threads:"))
                .map_or("?", str::trim)
                .to_string();
            let parts: Vec<String> = by
                .iter()
                .map(|(k, (b, n))| format!("{k} {:.1} MiB ({n})", mib(*b)))
                .collect();
            format!(
                "anonymous by mapping: {}; threads {threads}",
                parts.join(", ")
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            String::from("(mappings on Linux only)")
        }
    }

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

    /// The process's CPU time in microseconds (macOS; 0 elsewhere, where each thread is
    /// read on its own).
    fn process_cpu_us() -> u64 {
        #[cfg(target_os = "macos")]
        {
            k5net_io::macos::task_usage().map_or(0, |u| u.1.as_micros() as u64)
        }
        #[cfg(not(target_os = "macos"))]
        {
            0
        }
    }

    /// The CPU time of each thread of the process in milliseconds, by name and id (Linux;
    /// empty elsewhere).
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
                let ticks: f64 =
                    f[11].parse::<f64>().unwrap_or(0.0) + f[12].parse::<f64>().unwrap_or(0.0);
                v.push((format!("{name}/{tid}"), ticks * 10.0));
            }
            v
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    /// Caps on each table, for one machine of `peers` peers and `lanes` lanes (the soak's,
    /// with room for the hubs' reports).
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
            ("pm_hub_reports", z.hub_reports, 4 * 2 * lanes),
            ("policy_flows", t.policy_flows, 8_192 * peers),
            ("policy_frags", t.policy_frags, 256 * peers),
        ]
    }

    /// The slope after the first tenth (MiB an hour), the growth from the second
    /// quarter's mean to the last quarter's (MiB), and the most (the soak's).
    fn verdict(s: &[(f64, u64)]) -> (f64, f64, u64) {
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
            sxy / sxx * 3600.0 / 1_048_576.0
        } else {
            0.0
        };
        let q = s.len() / 4;
        let mean =
            |v: &[(f64, u64)]| v.iter().map(|x| x.1 as f64).sum::<f64>() / v.len().max(1) as f64;
        let growth = (mean(&s[3 * q..]) - mean(&s[q..2 * q])) / 1_048_576.0;
        (slope, growth, max)
    }

    fn mib(b: u64) -> f64 {
        b as f64 / 1_048_576.0
    }

    // -------------------------------------------------------------------------------------
    // The run.

    pub fn main() {
        own_mappings();
        let o = Opts::parse();
        if let Some(n) = o.print_schedule {
            let mut s = Schedule::new(o.seed);
            println!("SCHEDULE seed {}: the first {n} events", o.seed);
            for i in 1..=n {
                let (gap, ev) = s.next();
                println!("  {i}: after {gap} s quiet: {}", ev.describe());
            }
            return;
        }
        println!(
            "SOAK-STACK seed {} for {} s: two hubs, three members (alpha-bravo and bravo-charlie direct, alpha-charlie relayed only), the signer (the daemon's signer role), a machine outside the roster, two machines that join (one is removed); {LANES} lanes each; {} packets a second a flow; {}",
            o.seed,
            o.seconds,
            RATE.load(Ordering::Relaxed),
            std::env::consts::OS
        );
        let budget = Duration::from_secs(o.seconds);
        let mut w = World::new(o.seed);
        for m in [
            HUB1, HUB2, SIGNER, ALPHA, BRAVO, CHARLIE, OUTSIDER, DELTA, ECHO,
        ] {
            w.start(m);
        }
        // Settled: data both ways on every pair, both direct pairs on a direct path, and
        // every machine with a normal session with both hubs.
        let t = now_ms();
        let ok = w.pump_until(240_000, |w| {
            let now = now_ms();
            w.settled(now)
                && w.on_direct(ALPHA, BRAVO, now) == Some(true)
                && w.on_direct(BRAVO, ALPHA, now) == Some(true)
                && w.on_direct(BRAVO, CHARLIE, now) == Some(true)
                && w.on_direct(CHARLIE, BRAVO, now) == Some(true)
        });
        if !ok {
            let now = now_ms();
            println!(
                "SETUP not settled within 240 s: settled {} direct a->b {:?} b->a {:?} b->c {:?} c->b {:?}",
                w.settled(now),
                w.on_direct(ALPHA, BRAVO, now),
                w.on_direct(BRAVO, ALPHA, now),
                w.on_direct(BRAVO, CHARLIE, now),
                w.on_direct(CHARLIE, BRAVO, now)
            );
            for m in MEMBERS {
                if let Some(l) = w.ms[m].live() {
                    for p in l.observer.peers() {
                        println!(
                            "SETUP {} -> {}: session {:?} current {:?} paths {:?}",
                            NAMES[m],
                            short(&p.id),
                            p.session,
                            p.current,
                            l.observer
                                .paths_of(&p.id, now)
                                .iter()
                                .map(|v| format!("{:?}/{:?}/{:?}", v.table, v.via, v.state))
                                .collect::<Vec<_>>()
                        );
                    }
                }
            }
            println!(
                "SOAK-STACK FAILED seed {}: the network never settled",
                o.seed
            );
            std::process::exit(1);
        }
        println!("SETTLED in {} ms", now_ms() - t);
        // From here every member's lease is judged; the network changes while the
        // traffic runs (its time is taken from the first event's quiet gap).
        let t = now_ms();
        w.lease_from = Some(t);
        w.network_changes();
        let mut credit = now_ms() - t;
        let mem_start = (LIVE.load(Ordering::Relaxed), footprint(), rss());
        w.footprint_line();
        w.idle_check();
        let mut sched = Schedule::new(o.seed);
        let mut n = 0;
        while w.run_start.elapsed() < budget {
            let (gap, ev) = sched.next();
            w.replay_queued();
            // Too near the end for the gap, a settling and this event: the rest is quiet.
            let left = budget.saturating_sub(w.run_start.elapsed());
            if left + Duration::from_millis(credit) < Duration::from_secs(gap + 20) + ev.most() {
                w.pump_for(left.as_millis() as u64);
                break;
            }
            w.pump_for((gap * 1000).saturating_sub(credit));
            credit = 0;
            if w.last_idle.elapsed() >= IDLE_EVERY {
                w.idle_check();
                w.pump_for(5_000);
            }
            let now = now_ms();
            if !w.pump_until(120_000, |w| w.settled(now_ms())) {
                let note = format!(
                    "before event {}: not settled within 120 s of {now} ms",
                    n + 1
                );
                println!("NOTE {note}");
                w.notes.push(note);
            }
            // An event is started only if it can end within the run (a slow settling may
            // have used its time).
            if w.run_start.elapsed() + ev.most() >= budget {
                break;
            }
            n += 1;
            w.run_event(n, ev);
        }
        w.pump_for(5_000);
        w.end_checks();
        // The end: every machine down (clean), every life replayed.
        let end_ms = now_ms();
        let heap_end = LIVE.load(Ordering::Relaxed);
        let (foot_end, rss_end) = (footprint(), rss());
        w.footprint_line();
        let heartbeats: Vec<String> = [SIGNER, ALPHA, BRAVO, CHARLIE, DELTA]
            .iter()
            .map(|m| {
                let c = w.life_of(*m).2;
                if *m == SIGNER {
                    format!("signer signed {} (this life)", c.heartbeats_signed)
                } else {
                    format!("{} accepted {}", NAMES[*m], c.heartbeats_accepted)
                }
            })
            .collect();
        for m in [
            OUTSIDER, ECHO, DELTA, ALPHA, BRAVO, CHARLIE, SIGNER, HUB1, HUB2,
        ] {
            w.stop(m, true);
        }
        w.replay_queued();
        w.check_admission();
        w.stop.store(true, Ordering::Relaxed);
        for t in std::mem::take(&mut w.threads) {
            t.join().expect("a soak thread");
        }
        // The memory.
        let (hslope, hgrowth, hmax) = verdict(&w.heap);
        let (fslope, fgrowth, fmax) = verdict(&w.foot);
        let (sslope, sgrowth, smax) = verdict(&w.foot_small);
        let (rslope, rgrowth, rmax) = verdict(&w.rss);
        if w.heap.len() >= 8 && hgrowth > 4.0 {
            w.fail(
                "memory",
                format!("the daemons' live heap grew {hgrowth:.1} MiB from the second quarter to the last (tolerance 4 MiB); slope {hslope:.2} MiB/h"),
            );
        }
        if w.foot_small.len() >= 8 && sgrowth > 16.0 {
            w.fail(
                "memory",
                format!("the physical footprint less the large blocks' resident pages grew {sgrowth:.1} MiB from the second quarter to the last (tolerance 16 MiB); slope {sslope:.2} MiB/h (the whole footprint: {fgrowth:.1} MiB, {fslope:.2} MiB/h)"),
            );
        }
        // Allocation below the per-packet rate: the mean over every quiet window.
        if RATE.load(Ordering::Relaxed) < ALLOC_PER_PACKET_RATE && w.alloc_ms > 0 {
            let mean = w.alloc_totals.0 as f64 * 1000.0 / w.alloc_ms as f64;
            if mean > ALLOC_MEAN_PER_S {
                w.fail(
                    "allocation",
                    format!(
                        "{mean:.1} blocks a second on the lane threads over the quiet windows' {:.1} s (below {ALLOC_PER_PACKET_RATE} packets a second a flow the bound is a mean of {ALLOC_MEAN_PER_S})",
                        w.alloc_ms as f64 / 1000.0
                    ),
                );
            }
        }
        // The report.
        let mut c = w.checker();
        println!(
            "RUN seed {} {}: {:.0} s of wall, {} events, {} ms of the daemons' clock at the end",
            o.seed,
            std::env::consts::OS,
            w.run_start.elapsed().as_secs_f64(),
            w.done.len(),
            end_ms
        );
        let mut kinds: BTreeMap<&'static str, (u64, u64, usize, String)> = BTreeMap::new();
        for d in &w.done {
            let worst = d
                .rec
                .iter()
                .map(|r| r.unwrap_or(u64::MAX))
                .max()
                .unwrap_or(0);
            let e = kinds.entry(d.ev.kind()).or_insert((0, 0, 0, String::new()));
            e.0 += 1;
            if worst >= e.1 {
                e.1 = worst;
                e.2 = d.n;
                e.3 = format!("{} at {} ms", d.ev.describe(), d.at);
            }
        }
        for (k, (count, worst, n, what)) in &kinds {
            println!(
                "WORST {k}: {count} events, the slowest pair back in {} (event {n}: {what})",
                if *worst == u64::MAX {
                    "NEVER (within the bound)".to_string()
                } else {
                    format!("{worst} ms")
                }
            );
        }
        println!(
            "TRAFFIC handed to the interfaces {}, delivered {} (checked byte for byte), writes the stand-in interfaces refused (full) {}, duplicates {}, reorders explained by a disturbance {}, too old to tell {}, out of order only as the stand-in kernel drained them (judged as written) {}, ICMP {}; path changes seen {}; the direct pairs' forwarders carried {} and dropped {}",
            c.handed,
            c.delivered,
            REFUSED.load(Ordering::Relaxed),
            c.duplicates,
            c.reorders_explained,
            c.too_old,
            c.drained_out_of_order,
            c.icmp,
            w.paths.kind_changes + w.paths.via_changes,
            w.carried.load(Ordering::Relaxed),
            w.fwd_dropped.load(Ordering::Relaxed)
        );
        for (p, (a, b)) in PAIRS.iter().enumerate() {
            let (d, r) = w.direct_samples[p];
            println!(
                "PATHS {}->{} ({}): sampled each second on a direct path {d} times, relayed {r} times",
                NAMES[*a],
                NAMES[*b],
                if DIRECT[p] {
                    "direct pair"
                } else {
                    "relayed only"
                }
            );
        }
        println!(
            "LANES changes of a pair's agreed lanes seen {} (each printed, up to 400)",
            w.lane_changes_seen
        );
        println!(
            "PATHS changes of a lane's path that kept its kind (relayed to relayed, direct to direct) seen {}; failover copies begun {}",
            w.paths.via_changes, w.paths.copies
        );
        println!(
            "ADMISSION admits seen {}; the outsider's packets delivered {}",
            w.watch.admits.load(Ordering::Relaxed),
            c.outsider_delivered
        );
        println!(
            "POLICY packets to port {REFUSED_PORT} (no rule) handed {}, delivered {}; ICMP written to the interfaces {}, of them \"administratively prohibited\" {}",
            c.refused_handed, c.refused_delivered, c.icmp, c.prohibited
        );
        // The senders' checks ran: each refusal's sender is told (at most 10 a second a
        // peer, §3.2).
        let (handed, told) = (c.refused_handed, c.prohibited);
        if handed > 0 && told == 0 {
            c.fail(
                "policy",
                format!(
                    "{handed} refused packets handed and no sender told of one: the checks did not run"
                ),
            );
        }
        println!(
            "REPLAY lives {} replayed, {} inputs, the same effects; {} lives longer than {REPLAY_MAX} inputs (replayed for their first {REPLAY_MAX})",
            w.replayed_lives, w.replayed_inputs, w.replay_capped
        );
        println!(
            "KEYS sessions seen {}, looks that found a previous lane key held {}",
            w.sessions_seen, w.prev_keys_seen
        );
        for line in &w.changes {
            println!("NETWORK {line}");
        }
        let stale: Vec<String> = w
            .stale_slots
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(m, n)| format!("{} {n}", NAMES[*m]))
            .collect();
        println!(
            "SLOTS of peers a data loop no longer holds, waiting to be freed (most seen at once): {}",
            if stale.is_empty() {
                "none".to_string()
            } else {
                stale.join(", ")
            }
        );
        for line in &w.slots_at_end {
            println!("SLOTS {line}");
        }
        for ((m, peer), (first, last)) in &w.held_outside {
            println!(
                "HELD-OUTSIDE {}'s data loop held {} from {first} ms to {last} ms",
                NAMES[*m],
                short(peer)
            );
        }
        println!(
            "LEASE checks {} (each member's own node, every second once settled); heartbeats: {}",
            w.lease_checks,
            heartbeats.join(", ")
        );
        println!(
            "REMOVAL checks {} (each machine, every second from {REMOVAL_MS} ms after it held the removal)",
            w.removal_checks
        );
        let starts: Vec<String> =
            w.ms.iter()
                .map(|m| format!("{} {}", NAMES[m.m], m.starts))
                .collect();
        println!("STARTS {}", starts.join(", "));
        println!(
            "ALLOC windows {} (none {}, with something off the steady path {}, with timers only {}); {} blocks for {} packets ({:.0} blocks a second); the worst window {:.4} a packet",
            w.alloc_windows.0,
            w.alloc_windows.1,
            w.alloc_windows.2,
            w.alloc_windows.3,
            w.alloc_totals.0,
            w.alloc_totals.1,
            w.alloc_totals.0 as f64 / (w.alloc_windows.0.max(1) * ALLOC_WINDOW_MS) as f64 * 1000.0,
            w.alloc_worst
        );
        println!(
            "ALLOC blocks a second on the lane threads, over the quiet windows' {:.1} s: mean {:.1}, the worst window {:.1} (judged {})",
            w.alloc_ms as f64 / 1000.0,
            w.alloc_totals.0 as f64 * 1000.0 / w.alloc_ms.max(1) as f64,
            w.alloc_rate_worst,
            if RATE.load(Ordering::Relaxed) >= ALLOC_PER_PACKET_RATE {
                "per packet: at most 0.1 a packet in every window of 1,000 packets or more"
                    .to_string()
            } else {
                format!(
                    "per second: the worst window at most {ALLOC_WORST_PER_S}, the mean at most {ALLOC_MEAN_PER_S}"
                )
            }
        );
        for note in &w.idle_notes {
            println!("IDLE {note}");
        }
        if let Some(t) = TRACES.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let mut v: Vec<(String, u64)> = t.into_iter().collect();
            v.sort_by_key(|x| std::cmp::Reverse(x.1));
            for (k, n) in v.iter().take(20) {
                println!("ALLOCSITE {n}: {k}");
            }
        }
        println!(
            "MEMORY at the start (settled): live heap {:.1} MiB, footprint {:.1} MiB, resident {:.1} MiB; at the end: live heap {:.1} MiB, footprint {:.1} MiB, resident {:.1} MiB",
            mib(mem_start.0),
            mib(mem_start.1),
            mib(mem_start.2),
            mib(heap_end),
            mib(foot_end),
            mib(rss_end)
        );
        println!(
            "MEMORY samples {}: the daemons' live heap (less the replay record) max {:.1} MiB, slope {hslope:.2} MiB/h, growth {hgrowth:.2} MiB; footprint max {:.1} MiB, slope {fslope:.2} MiB/h, growth {fgrowth:.2} MiB; resident (report only) max {:.1} MiB, slope {rslope:.2} MiB/h, growth {rgrowth:.2} MiB",
            w.heap.len(),
            mib(hmax),
            mib(fmax),
            mib(rmax)
        );
        let curve: Vec<String> = w
            .foot
            .iter()
            .map(|(t, b)| format!("{t:.0}:{:.1}", mib(*b)))
            .collect();
        println!("MEMORY footprint curve (s:MiB) {}", curve.join(" "));
        println!(
            "MEMORY footprint less the large blocks' resident pages: max {:.1} MiB, slope {sslope:.2} MiB/h, growth {sgrowth:.2} MiB",
            mib(smax)
        );
        let tl: Vec<String> = w
            .tables_max
            .iter()
            .map(|(k, (v, cap))| format!("{k} {v}/{cap}"))
            .collect();
        println!("TABLES (max/cap) {}", tl.join(" "));
        for note in &w.notes {
            println!("NOTE {note}");
        }
        for k in KINDS {
            let n = c.failed.get(k).copied().unwrap_or(0);
            println!(
                "INVARIANT {k}: {}",
                if n == 0 {
                    "held".to_string()
                } else {
                    format!("FAILED {n} times")
                }
            );
        }
        let failed = !c.failures.is_empty();
        if let Some(f) = c.failures.first() {
            println!("FIRST FAILURE {} at {} ms: {}", f.kind, f.at, f.detail);
        }
        drop(c);
        for m in &w.ms {
            let _ = std::fs::remove_dir_all(&m.dir);
        }
        if failed {
            println!("SOAK-STACK FAILED seed {}", o.seed);
            std::process::exit(1);
        }
        println!("SOAK-STACK PASSED seed {}", o.seed);
    }
}

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    stack::main();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    println!("the whole-stack soak runs on Linux and macOS only");
}
