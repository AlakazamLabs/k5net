//! Targets 42 and 43: the receive path under floods, **with state kept across inputs**.
//!
//! Every other target starts each input from fresh state, so no table ever fills and
//! nothing is ever seen to stay behind. These two keep one long-lived receiver per
//! thread and feed it every input the driver makes, one after another:
//!
//! - `rx_stack` (42, everywhere): machine B's whole K5P receive stack, the endpoint with
//!   the real gate (what the daemon runs under its lock for every datagram the lane
//!   handles leave), and an honest member A that makes handshakes and sends IP to it;
//! - `rx_daemon` (43, Linux and macOS): machine B as a real `k5-net` data loop, fed
//!   received batches, its timers run by its own `poll`, and an honest member A (a K5P
//!   endpoint on a loopback socket of its own, B's peer with a stored pair key) that
//!   makes handshakes and sends IP to it through B's real socket. The flood's sources
//!   are all in 127.0.0.0/8 (65,536 /24s): whatever B answers goes to loopback and
//!   nowhere else.
//!
//! An input is a script of records (`world::record`): floods of INIT fragments with a
//! right `fmac` (from a new prefix each time, from 17 sources of one /24 as the review's
//! leak needed, from one source, from many /64s of one /48, or whole INITs cut up), floods
//! of INITs with right MACs (with or without `mac2`, from one source or many), raw
//! datagrams, time passing (a little, or past every table's time), and A's handshakes
//! and IP packets.
//!
//! Besides the driver's oracles, after every input:
//! - **the tables' bounds:** the seen-set at most 65,536 digests, and its indexes three
//!   places a digest; reassembly at most 4,096 entries, its indexes four places an entry;
//!   the gate's queue of times at most `LOAD_RATE + 1`, each level of the source budget
//!   at most 65,536 buckets, the filter at most 64 entries (B knows one principal);
//! - **memory:** what this thread holds beyond what it held once B was made is at most
//!   [`LIVE_BOUND`];
//! - **retention:** after time passes beyond every table's time and B's timer runs, every
//!   table and index is empty and the memory held is at most [`RETAIN_BOUND`] (maps keep
//!   their capacity; nothing else may stay);
//! - **CPU with full tables:** in each flood record, a second receiver that stays
//!   near-empty (every datagram it gets comes from one source, so it holds at most that
//!   source's 256 digests, 4 reassembly entries and one bucket a level) gets datagrams
//!   of the same kind interleaved with the flood: one for every [`BASE_EVERY`] the full
//!   receiver takes, before or after it in turn. The 25th percentile of the full
//!   receiver's CPU time a datagram is at most 6 times the near-empty receiver's 25th
//!   percentile, plus 10 µs. Interleaved samples see the same host at the same moment,
//!   so a loaded host inflates both sides; a low percentile is what the code costs when
//!   the host lets it run, and a table scan (the review measured hundreds of times an
//!   empty table's cost once the seen-set is full of prefixes) raises every sample, the
//!   low ones too. Only datagrams that did no public-key work and drew no reply are
//!   sampled, on both sides: a reply costs a seal and, in the data loop, a send through
//!   a real socket (the kernel's CPU), whatever the tables hold. An INIT is compared
//!   with INITs and a fragment with fragments. The INIT path's tables, the source
//!   budget's levels, are what an INIT with a valid `mac2` dropped at step 4 exercises.
//!
//! Each failure names its oracle (`oracle=tables`, `memory`, `retention`, `cpu`,
//! `replies` or `panic`) and the value that broke it; the driver prints it on its result
//! line.
//!
//! **Reproducing a run.** The state is the thread's, so one input alone does not replay
//! a failure (`--replay` runs it on fresh state). The driver's inputs are a function of
//! its seed: `--seed S --threads T` makes the same inputs in the same order on each
//! thread, so a run that failed after N inputs fails again after N inputs, except for
//! the CPU oracle, which measures time.

use std::cell::RefCell;
use std::time::Duration;

use k5p::endpoint::{Endpoint, IpOut, Output};
use k5p::exchange::{KeyStore, StoredKey};
use k5p::fragments::{ENTRIES_TOTAL, SEEN_MS, SEEN_TOTAL};
use k5p::gate::{FILTER_PER_PRINCIPAL, LOAD_RATE_DEFAULT, RealGate, SOURCE_BUCKETS};
use k5p::responder::Source;
use k5p::session::{Kind, Slot};
use k5p::wire::{Class, FragmentOf, INIT_LEN, TAG_LEN, build_fragment};
use k5p_crypto::{Provider, Zeroizing};

use crate::driver::thread_cpu;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};
use crate::world::{
    Counting, P, endpoint, fix_fmac, fix_mac1, fix_mac2, member, next_record, record, source, who,
};
use crate::{Target, alloc};

/// The most this thread may hold beyond what it held once B was made: the tables full
/// (65,536 digests in four indexes, 4,096 entries of up to 1.4 KB in five, four levels
/// of 65,536 buckets in two, and the maps' doubled capacities), with room to spare.
pub const LIVE_BOUND: isize = 256 << 20;
/// The most it may hold once every table has been emptied by time: the hash maps keep
/// the capacity they grew to; every entry, node and slice is gone.
pub const RETAIN_BOUND: isize = 96 << 20;
/// How many times the near-empty receiver's 25th percentile a full receiver's may be.
const CPU_TIMES: u32 = 6;
/// And the absolute slack on top of that.
const CPU_SLACK: Duration = Duration::from_micros(10);
/// The near-empty receiver gets one datagram (in the data loop, one batch of
/// [`BASE_CHUNK`]) for every this many the full receiver gets.
const BASE_EVERY: usize = 4;
/// The fewest samples on each side for a record to be judged: datagrams for the stack.
const CPU_MIN: usize = 16;

const FRAGS: u8 = 0;
const INITS: u8 = 1;
const TIME: u8 = 2;
const RAW: u8 = 3;
const HONEST: u8 = 4;
/// The work one input may ask for, in fragments (an INIT counts as [`INIT_WORK`]):
/// beyond it the rest of the script is not run, so that no input is slow for its
/// length alone.
///
/// Sized for the slowest place the targets run: `cargo test`'s unoptimized build, where
/// the seeds run under the driver's 2 s limit of CPU time. There one fragment through
/// the stack cost about 0.3 ms on the slowest node measured (4,084 fragments in 1.23 to
/// 1.33 s, so 1,536 and a quarter again cost about 0.6 s: under a third
/// of the limit, and the
/// seeds test holds every flood seed to half of it. The CPU oracle's near-empty receiver
/// takes a quarter as many again, which 1,536 leaves room for (2,048 was the figure
/// before it).
const WORK: usize = 1_536;
/// What one INIT counts for in [`WORK`]: one may go on to X25519.
const INIT_WORK: usize = 16;
const WITH_MAC2: u8 = 0x08;
const FIX_MAC1: u8 = 0x10;
const FIX_FMAC: u8 = 0x20;

/// Where a flood's datagrams come from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    /// IPv6 /48s of 2001:2::/32 and IPv4 of 198.18.0.0/15: for the stack, which sends
    /// nothing anywhere.
    Wide,
    /// 127.0.0.0/8 only: for the data loop, whose answers go out on a real socket.
    Loopback,
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[a, b, c, d]);
    Source { addr, port }
}

fn v6(prefix48: u16, subnet: u16, port: u16) -> Source {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[0x20, 0x01, 0x00, 0x02]);
    addr[4..6].copy_from_slice(&prefix48.to_be_bytes());
    addr[6..8].copy_from_slice(&subnet.to_be_bytes());
    addr[15] = 1;
    Source { addr, port }
}

/// The source of the `k`th datagram of a fragment flood in `mode`.
fn fragment_source(family: Family, mode: u8, k: u32) -> Source {
    let port = 4000 + (k % 7) as u16;
    let [k0, k1, k2, _] = k.to_le_bytes();
    match (family, mode) {
        // A prefix no fragment came from before, round the 65,536, then again.
        (Family::Wide, 0) => v6(k as u16, (k >> 16) as u16, port),
        (Family::Loopback, 0) => v4(127, k1, k0, 2 + k2 % 250, port),
        // 17 sources of one /24: each under its cap, the prefix cap forgetting.
        (Family::Wide, 1) => v4(198, 18, 200, 1 + (k % 17) as u8, port),
        (Family::Loopback, 1) => v4(127, 255, 1, 1 + (k % 17) as u8, port),
        // One source: its own cap of 256.
        (Family::Wide, 2) => v4(198, 18, 201, 1, port),
        (Family::Loopback, 2) => v4(127, 255, 2, 1, port),
        // Many /64s of one /48, or many addresses of one /24.
        (Family::Wide, _) => v6(0xFFFE, k as u16, port),
        (Family::Loopback, _) => v4(127, 255, 3, 1 + (k % 250) as u8, port),
    }
}

/// The source of the `k`th INIT of a flood: one address, or many /24s.
fn init_source(family: Family, spread: bool, k: u32) -> Source {
    let [k0, k1, _, _] = k.to_le_bytes();
    match (family, spread) {
        (Family::Wide, false) => v4(198, 19, 255, 1, 4000),
        (Family::Wide, true) => v4(198, 19, k0 % 250, 1 + k1 % 250, 4000),
        (Family::Loopback, false) => v4(127, 255, 4, 1, 4000),
        (Family::Loopback, true) => v4(127, 254, k0, 1 + k1 % 250, 4000),
    }
}

/// What makes flood datagrams: counters that keep every one different.
struct Flood {
    family: Family,
    /// The next source number.
    k: u32,
    /// The next message number (fragments' `msg_id`, INITs' `E_i`).
    m: u32,
    /// A stranger's real INIT to B, without `mac2`.
    init: Vec<u8>,
    /// B's static public key.
    s_r: [u8; 32],
}

impl Flood {
    fn new(family: Family, s_r: [u8; 32]) -> Self {
        Flood {
            family,
            k: 0,
            m: 0,
            init: stranger_init(),
            s_r,
        }
    }

    /// `n` INIT fragments with a right `fmac`, `total` a message, in `mode`. Mode 4 cuts
    /// whole INITs (with `mac2`) into all their pieces, so they are joined.
    fn fragments(&mut self, n: usize, mode: u8, total: u8) -> Vec<(Vec<u8>, Source)> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            self.m = self.m.wrapping_add(1);
            if mode == 4 {
                let src = init_source(self.family, true, self.k);
                self.k = self.k.wrapping_add(1);
                let whole = self.init_from(&src, true);
                for index in 0..total {
                    let mut f = build_fragment(FragmentOf::Init, total, index, self.m, 0, &whole)
                        .expect("a fragment");
                    fix_fmac(&mut f, &src);
                    out.push((f, src));
                }
                continue;
            }
            let src = fragment_source(self.family, mode, self.k);
            self.k = self.k.wrapping_add(1);
            let mut message = [0x3Cu8; INIT_LEN];
            message[..4].copy_from_slice(&self.m.to_le_bytes());
            let mut f = build_fragment(FragmentOf::Init, total, 0, self.m, self.m, &message)
                .expect("a fragment");
            fix_fmac(&mut f, &src);
            out.push((f, src));
        }
        out.truncate(n);
        out
    }

    /// The stranger's INIT with a new `E_i` and right MACs for `src`.
    fn init_from(&mut self, src: &Source, with_mac2: bool) -> Vec<u8> {
        self.m = self.m.wrapping_add(1);
        let mut pkt = self.init.clone();
        pkt[12..16].copy_from_slice(&self.m.to_le_bytes());
        fix_mac1(&mut pkt, &self.s_r);
        if with_mac2 {
            fix_mac2(&mut pkt, src);
        } else {
            pkt[INIT_LEN - TAG_LEN..].fill(0);
        }
        pkt
    }

    /// `n` INITs with right MACs, each a new `E_i`.
    fn inits(&mut self, n: usize, spread: bool, with_mac2: bool) -> Vec<(Vec<u8>, Source)> {
        (0..n)
            .map(|_| {
                let src = init_source(self.family, spread, self.k);
                self.k = self.k.wrapping_add(1);
                (self.init_from(&src, with_mac2), src)
            })
            .collect()
    }
}

/// A real INIT to B from a machine B doesn't know.
fn stranger_init() -> Vec<u8> {
    let wb = who(false);
    let wc = crate::world::Who {
        peer_id: [0x63; 16],
        secret: [0x03; 32],
        kem_seed: [0x08; 64],
    };
    let mut ec = Counting::new(0xC0);
    let mut c = endpoint(&wc, false, RealGate::new(), &mut ec);
    c.set_member(member(&wb), KeyStore::default());
    let mut out = Output::default();
    c.connect(&P, &wb.peer_id, 0, &mut ec, &mut out)
        .expect("the stranger starts");
    out.send[0].bytes.clone()
}

fn stored() -> KeyStore {
    KeyStore::new(
        Some(StoredKey::loaded(&P, Zeroizing::new([0x55; 32]))),
        None,
    )
}

/// What the tables of B's endpoint hold, checked against their bounds.
fn check_tables(b: &Endpoint<RealGate>, what: &str) -> bool {
    let t = b.receive_tables();
    assert!(t.seen <= SEEN_TOTAL, "oracle=tables {what}: {t:?}");
    assert!(
        t.seen_queued <= 3 * t.seen,
        "oracle=tables {what}: seen-set indexes {t:?}"
    );
    assert!(t.entries <= ENTRIES_TOTAL, "oracle=tables {what}: {t:?}");
    assert!(
        t.entries_queued <= 4 * t.entries,
        "oracle=tables {what}: reassembly indexes {t:?}"
    );
    let g = b.gate();
    assert!(
        g.passed_len() <= LOAD_RATE_DEFAULT as usize + 1,
        "oracle=tables {what}: the load rule's queue holds {}",
        g.passed_len()
    );
    let buckets = g.source().buckets();
    assert!(
        buckets.iter().all(|n| *n <= SOURCE_BUCKETS),
        "oracle=tables {what}: {buckets:?}"
    );
    assert!(
        g.filter_len() <= FILTER_PER_PRINCIPAL,
        "oracle=tables {what}: filter {}",
        g.filter_len()
    );
    if t.seen == SEEN_TOTAL || t.entries == ENTRIES_TOTAL {
        hit(Reached::FloodFull);
    }
    t.seen + t.entries + g.filter_len() + buckets.iter().sum::<usize>() > 0
}

/// After time has passed beyond every table's time and the timer ran: nothing is left.
/// No table names a deadline (K5P §10: what is only read when next used is not a
/// timer), but a timer always exists (the rotation
/// of `bk` and `rk`, every 120 s), and its tick lets go of whatever is past its time,
/// so the data loop's own pass empties them as the stack's tick does. `ticked`: the
/// endpoint's tick certainly ran at this instant, so the load rule's queue of times
/// (bounded by the code; any tick drops what is a second old) is empty too.
fn check_emptied(b: &Endpoint<RealGate>, base_live: isize, held_any: bool, ticked: bool) {
    let t = b.receive_tables();
    let g = b.gate();
    assert_eq!(
        (t.seen, t.seen_queued, t.entries, t.entries_queued),
        (0, 0, 0, 0),
        "oracle=retention after every table's time: {t:?}"
    );
    assert_eq!(
        g.source().buckets(),
        [0; 4],
        "oracle=retention after every bucket refilled"
    );
    assert_eq!(g.filter_len(), 0, "oracle=retention after 240 seconds");
    if ticked {
        assert_eq!(g.passed_len(), 0, "oracle=retention after a second");
    }
    let live = alloc::live() - base_live;
    assert!(
        live <= RETAIN_BOUND,
        "oracle=retention {live} bytes held after every table emptied (bound {RETAIN_BOUND})"
    );
    if held_any {
        hit(Reached::FloodExpired);
    }
}

/// The kinds of flood record the CPU oracle tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    Fragments,
    Inits,
}

/// The 25th percentile of some CPU times.
fn p25(v: &mut [Duration]) -> Duration {
    v.sort_unstable();
    v[v.len() / 4]
}

/// The CPU oracle for one flood record: the full receiver's samples against the
/// near-empty receiver's, interleaved with them. `min`: the fewest samples on each side
/// for the record to be judged.
fn check_cpu(full: &mut [Duration], base: &mut [Duration], kind: Record, min: usize) {
    if full.len() < min || base.len() < min {
        return;
    }
    let (f, b) = (p25(full), p25(base));
    let bound = b * CPU_TIMES + CPU_SLACK;
    assert!(
        f <= bound,
        "oracle=cpu {kind:?}: {f:?} of CPU a datagram on full tables (25th percentile of {}), the bound is {bound:?}: {CPU_TIMES} times {b:?} (25th percentile of {} on a near-empty receiver, interleaved) and {CPU_SLACK:?}",
        full.len(),
        base.len()
    );
}

/// The near-empty receiver's datagrams: of one kind, from one source each kind.
fn baseline(flood: &mut Flood, kind: Record, n: usize) -> Vec<(Vec<u8>, Source)> {
    match kind {
        Record::Fragments => flood.fragments(n, 2, 2),
        Record::Inits => flood.inits(n, false, true),
    }
}

/// How much time a TIME record lets pass: a few milliseconds, a few seconds, or past
/// every table's time (`true`).
fn time_step(b: &[u8]) -> (u64, bool) {
    let b0 = b.first().copied().unwrap_or(0);
    let b1 = b.get(1).copied().unwrap_or(0);
    match b0 {
        0..200 => (u64::from(b0) * 5, false),
        200..250 => (u64::from(b0 - 200) * 1_000, false),
        _ => (SEEN_MS + 1_000 + u64::from(b1) * 1_000, true),
    }
}

// ---------------------------------------------------------- 42: the receive stack

struct Stack {
    b: Endpoint<RealGate>,
    eb: Counting,
    a: Endpoint<RealGate>,
    ea: Counting,
    flood: Flood,
    now: u64,
    base_live: isize,
    /// The near-empty receiver the CPU oracle compares with, and its datagrams.
    base: Endpoint<RealGate>,
    ebase: Counting,
    base_flood: Flood,
}

/// One datagram into the stack: its CPU, whether it counts for the CPU oracle (no
/// public-key work, no reply), and how many replies it drew.
fn stack_in(
    b: &mut Endpoint<RealGate>,
    eb: &mut Counting,
    d: &[u8],
    src: Source,
    now: u64,
) -> (Duration, bool, usize) {
    let opened = b.gate().counters().opened;
    let start = thread_cpu();
    let out = b.datagram_in(&P, d, src, now, eb);
    let cpu = thread_cpu() - start;
    let counts = b.gate().counters().opened == opened && out.send.is_empty();
    (cpu, counts, out.send.len())
}

impl Stack {
    fn new() -> Stack {
        let (wa, wb) = (who(true), who(false));
        let mut ebase = Counting::new(0xB1);
        let base = endpoint(&wb, false, RealGate::new(), &mut ebase);
        let base_flood = Flood::new(Family::Wide, P.dh_public(&wb.secret));
        let mut eb = Counting::new(0xB0);
        let mut ea = Counting::new(0xA0);
        let mut b = endpoint(&wb, false, RealGate::new(), &mut eb);
        let mut a = endpoint(&wa, false, RealGate::new(), &mut ea);
        b.set_member(member(&wa), stored());
        a.set_member(member(&wb), stored());
        let flood = Flood::new(Family::Wide, P.dh_public(&wb.secret));
        Stack {
            b,
            eb,
            a,
            ea,
            flood,
            now: 1_000,
            base_live: alloc::live(),
            base,
            ebase,
            base_flood,
        }
    }

    /// One datagram into the near-empty receiver, sampled if it counts.
    fn base_in(&mut self, kind: Record, samples: &mut Vec<Duration>) {
        let (d, src) = baseline(&mut self.base_flood, kind, 1)
            .pop()
            .expect("a datagram");
        let (cpu, counts, _) = stack_in(&mut self.base, &mut self.ebase, &d, src, self.now);
        if counts {
            samples.push(cpu);
        }
    }

    /// B takes a flood, with the near-empty receiver's datagrams interleaved; the CPU
    /// of each datagram that did no public-key work and drew no reply is a sample.
    fn flood_in(&mut self, batch: Vec<(Vec<u8>, Source)>, kind: Record) {
        let (mut full, mut base) = (Vec::new(), Vec::new());
        for (i, (d, src)) in batch.into_iter().enumerate() {
            let turn = i.is_multiple_of(BASE_EVERY);
            let before = (i / BASE_EVERY).is_multiple_of(2);
            if turn && before {
                self.base_in(kind, &mut base);
            }
            let (cpu, counts, replies) = stack_in(&mut self.b, &mut self.eb, &d, src, self.now);
            if counts {
                full.push(cpu);
            }
            assert!(replies <= 4, "oracle=replies {kind:?}: {replies} replies");
            if turn && !before {
                self.base_in(kind, &mut base);
            }
        }
        check_cpu(&mut full, &mut base, kind, CPU_MIN);
    }

    /// A and B trade what they send until both are quiet (at most 16 rounds), at one
    /// instant. A's datagrams come from `source(0)`, B's from `source(1)`.
    fn pump(&mut self, mut to_b: Vec<Vec<u8>>) -> usize {
        let wa = who(true);
        let mut delivered = 0;
        for _ in 0..16 {
            let mut to_a = Vec::new();
            for d in to_b.drain(..) {
                let o = self
                    .b
                    .datagram_in(&P, &d, source(0), self.now, &mut self.eb);
                delivered += o.ip.iter().filter(|ip| ip.peer == wa.peer_id).count();
                to_a.extend(o.send.into_iter().map(|d| d.bytes));
            }
            if to_a.is_empty() {
                break;
            }
            for d in to_a {
                let o = self
                    .a
                    .datagram_in(&P, &d, source(1), self.now, &mut self.ea);
                to_b.extend(o.send.into_iter().map(|d| d.bytes));
            }
        }
        delivered
    }

    fn honest(&mut self, what: u8) {
        let wb = who(false);
        let up = matches!(
            self.a.session(&wb.peer_id, Slot::Current),
            Some((_, Kind::Normal))
        );
        let mut out = Output::default();
        if !up {
            let _ = self
                .a
                .connect(&P, &wb.peer_id, self.now, &mut self.ea, &mut out);
            let _ = self.pump(out.send.drain(..).map(|d| d.bytes).collect());
            return;
        }
        hit(Reached::FloodHonest);
        let packet = [0x45u8 ^ what; 64];
        let ip = IpOut {
            class: Class::Ip,
            lane: 0,
            packet: &packet,
        };
        if self
            .a
            .send_ip(&P, &wb.peer_id, &ip, self.now, &mut self.ea, &mut out)
            .is_ok()
            && self.pump(out.send.drain(..).map(|d| d.bytes).collect()) > 0
        {
            hit(Reached::FloodHonestIp);
        }
    }

    fn time(&mut self, step: u64, past_all: bool) {
        let held = check_tables(&self.b, "before the time step");
        self.now += step;
        let _ = self.b.tick(&P, self.now, &mut self.eb);
        let _ = self.a.tick(&P, self.now, &mut self.ea);
        if past_all {
            check_emptied(&self.b, self.base_live, held, true);
        }
    }
}

thread_local! {
    static STACK: RefCell<Option<Stack>> = const { RefCell::new(None) };
}

fn rx_stack(d: &[u8]) {
    STACK.with(|cell| {
        let mut cell = cell.borrow_mut();
        let s = cell.get_or_insert_with(Stack::new);
        let mut rest = d;
        let mut work = WORK;
        while let Some((flags, bytes)) = next_record(&mut rest, 1500) {
            let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
            match flags & 0x07 {
                FRAGS => {
                    let n = (1 + usize::from(b(0)) * 4).min(work);
                    work -= n;
                    let batch = s.flood.fragments(n, b(1) % 5, 2 + b(2) % 3);
                    s.flood_in(batch, Record::Fragments);
                }
                INITS => {
                    let n = (1 + usize::from(b(0))).min(work / INIT_WORK);
                    work -= n * INIT_WORK;
                    let batch = s.flood.inits(n, b(1) & 1 == 1, flags & WITH_MAC2 != 0);
                    s.flood_in(batch, Record::Inits);
                }
                TIME => {
                    let (step, past_all) = time_step(bytes);
                    s.time(step, past_all);
                }
                RAW => {
                    let src = source(b(0));
                    let mut pkt = bytes.get(1..).unwrap_or(&[]).to_vec();
                    if flags & FIX_MAC1 != 0 {
                        fix_mac1(&mut pkt, &s.flood.s_r);
                    }
                    if flags & WITH_MAC2 != 0 {
                        fix_mac2(&mut pkt, &src);
                    }
                    if flags & FIX_FMAC != 0 {
                        fix_fmac(&mut pkt, &src);
                    }
                    let _ = s.b.datagram_in(&P, &pkt, src, s.now, &mut s.eb);
                }
                HONEST => s.honest(b(0)),
                _ => {}
            }
            check_tables(&s.b, "after a record");
            let live = alloc::live() - s.base_live;
            assert!(
                live <= LIVE_BOUND,
                "oracle=memory {live} bytes held (bound {LIVE_BOUND})"
            );
        }
    });
}

/// The seeds: the review's patterns. The first only lets a moment pass: the input that
/// makes the receivers (the full one, and the near-empty one the CPU oracle compares
/// with) asks for nothing else. The next 43 fill the seen-set from 65,536 prefixes and
/// the reassembly table (1,530 fragments each, about the most work one input may ask); the next floods it full; the others are the 17-source leak, the INIT floods,
/// raw datagrams, the honest peer's handshake and IP under a flood, and time passing
/// beyond every table's time. Run in order on one thread they build on each other, as
/// every input of a run does.
fn flood_seeds() -> Vec<Vec<u8>> {
    let frags = |count: u8, mode: u8, total: u8| record(FRAGS, &[count, mode, total]);
    let mut seeds = vec![record(TIME, &[1])];
    for _ in 0..43 {
        let mut fill = frags(255, 0, 0);
        fill.extend(frags(127, 0, 0));
        seeds.push(fill);
    }
    let mut full = frags(64, 0, 1);
    full.extend(frags(64, 1, 2));
    full.extend(frags(16, 4, 0));
    seeds.push(full);
    let mut leak = Vec::new();
    for count in [255, 127] {
        leak.extend(frags(count, 1, 0));
        leak.extend(record(TIME, &[100]));
    }
    seeds.push(leak);
    let mut inits = record(INITS | WITH_MAC2, &[22, 0]);
    inits.extend(record(INITS, &[22, 1]));
    inits.extend(record(INITS, &[22, 0]));
    inits.extend(record(INITS | WITH_MAC2, &[22, 1]));
    seeds.push(inits);
    let mut honest = record(HONEST, &[0]);
    honest.extend(record(INITS, &[95, 0]));
    honest.extend(record(HONEST, &[0]));
    honest.extend(record(HONEST, &[1]));
    honest.extend(record(HONEST, &[2]));
    seeds.push(honest);
    let mut raw = record(RAW | FIX_MAC1 | WITH_MAC2, &[0]);
    raw.extend(record(RAW | FIX_FMAC, &[1, 0x05, 0x01, 0x01, 0x12]));
    seeds.push(raw);
    // Everything forgotten, and the flood again.
    let mut later = record(TIME, &[255, 0]);
    later.extend(frags(255, 3, 2));
    later.extend(record(TIME, &[255, 9]));
    seeds.push(later);
    seeds
}

const FLOOD_SHAPE: Shape = Shape {
    fields: &[(0, 1), (3, 1), (4, 1), (5, 1)],
    lengths: &[3, 6, 12, 1403],
    max_len: 4_096,
};

// ------------------------------------------------------------ 43: the data loop

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod daemon {
    use std::io::{self, IoSlice};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::time::Instant;

    use k5net_daemon::Peer;
    use k5net_daemon::dataplane::{Dataplane, Settings, source_of};
    use k5net_daemon::keyfile::NodeKey;
    use k5net_daemon::node::run::Plane;
    use k5net_daemon::node::{Party, PolicyMember, Rule};
    use k5net_io::{PacketSink, PacketSource};

    use super::*;
    use crate::targets::dataplane::{A_INNER4, A_INNER6, B_INNER4, B_INNER6, PAIR_KEY, inner};

    /// A TUN that hands over nothing and drops what is written.
    #[derive(Default)]
    pub struct Null;

    impl PacketSource for Null {
        fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl PacketSink for Null {
        fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            Ok(parts.iter().map(|p| p.len()).sum())
        }
    }

    /// The data loop's samples are batches: [`CHUNK`] datagrams on the full loop, and
    /// with each, before or after it in turn, [`BASE_CHUNK`] on the near-empty one (a
    /// quarter as many, as the stack's [`BASE_EVERY`]); a sample is a batch's CPU a
    /// datagram.
    const CHUNK: usize = 16;
    /// The near-empty loop's batch.
    const BASE_CHUNK: usize = 4;
    /// The fewest samples on each side for a record to be judged, in batches.
    const CPU_MIN_BATCHES: usize = 6;

    pub struct Daemon {
        b: Dataplane<Null, Counting>,
        /// The honest member: a K5P endpoint on a loopback socket of its own, B's peer
        /// with a pair key both hold, so its first session is normal.
        a: Endpoint<RealGate>,
        ea: Counting,
        a_sock: UdpSocket,
        a_addr: SocketAddr,
        buf: Vec<u8>,
        /// IP packets A has sealed to B.
        serial: u32,
        flood: Flood,
        now: u64,
        base_live: isize,
        /// The near-empty data loop the CPU oracle compares with, and its datagrams.
        base: Dataplane<Null, Counting>,
        base_flood: Flood,
    }

    fn addr(s: &Source) -> SocketAddr {
        let a = Ipv4Addr::new(s.addr[12], s.addr[13], s.addr[14], s.addr[15]);
        SocketAddr::new(IpAddr::V4(a), s.port)
    }

    fn data_loop() -> Dataplane<Null, Counting> {
        let wb = who(false);
        let key = NodeKey {
            peer_id: wb.peer_id,
            static_secret: Zeroizing::new(wb.secret),
            kem_seed: Zeroizing::new(wb.kem_seed),
            pairs: Default::default(),
            hints: Default::default(),
            next: None,
            version: 3,
        };
        let lo = ["127.0.0.1:0".parse().expect("an address")];
        Dataplane::new(
            &key,
            Settings::new(crate::world::NETWORK, k5net_io::GroConfig::ALL),
            Null,
            &lo,
            vec![],
            Counting::new(0xB0),
            0,
        )
        .expect("the data loop")
    }

    /// What B's endpoint has handed the loop to send to strangers so far: RESPs, cookie
    /// replies and RESP fragments.
    fn replies(b: &Dataplane<Null, Counting>) -> u64 {
        let s = b.stats();
        s.out_resp + s.out_cookie_reply + s.out_fragments
    }

    /// Hands a loop one batch (in as many receive batches as its buffers need): its CPU
    /// a datagram, if no INIT in it went on to public-key work and nothing was
    /// answered.
    fn give(
        b: &mut Dataplane<Null, Counting>,
        chunk: &[(Vec<u8>, Source)],
        now: u64,
    ) -> Option<Duration> {
        let list: Vec<(&[u8], SocketAddr)> = chunk.iter().map(|(d, s)| (&d[..], addr(s))).collect();
        let opened = b.endpoint().gate().counters().opened;
        let answered = replies(b);
        let start = thread_cpu();
        // The receive batch holds what its buffers hold (fewer whole INITs than
        // fragments): what it didn't take goes in the next batch.
        let mut at = 0;
        while at < list.len() {
            let taken = b.receive_datagrams(&list[at..], now);
            assert!(taken > 0, "the receive batch takes a datagram");
            at += taken;
        }
        let cpu = thread_cpu() - start;
        let counts = b.endpoint().gate().counters().opened == opened && replies(b) == answered;
        (counts && !chunk.is_empty()).then(|| cpu / chunk.len() as u32)
    }

    impl Daemon {
        pub fn new() -> Daemon {
            let (wa, wb) = (who(true), who(false));
            let mut b = data_loop();
            let base = data_loop();
            let a_sock = UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
            a_sock.set_nonblocking(true).expect("non-blocking");
            let a_addr = a_sock.local_addr().expect("its address");
            let stored =
                || KeyStore::new(Some(StoredKey::loaded(&P, Zeroizing::new(PAIR_KEY))), None);
            let mut ea = Counting::new(0xA0);
            let mut a = endpoint(&wa, false, RealGate::new(), &mut ea);
            a.set_member(member(&wb), stored());
            let peer = Peer {
                id: wa.peer_id,
                static_key: P.dh_public(&wa.secret),
                kem_key: Box::new(P.kem_keygen(&wa.kem_seed).ek),
                endpoint: a_addr,
                also: Vec::new(),
                inner: vec![IpAddr::from(A_INNER4), IpAddr::from(A_INNER6)],
                path_size: 1472,
            };
            b.add_peer_with_keys(peer, stored(), 0)
                .expect("A as a peer");
            // Any member to any member, as the dataplane target gives them: a release
            // build refuses every packet before the rules come.
            let rules = [Rule {
                from: Party::Any,
                to: Party::Any,
                proto: 0,
                port_lo: 0,
                port_hi: 65535,
            }];
            let members = [
                PolicyMember {
                    peer: wa.peer_id,
                    name: [0; 32],
                    role: 2,
                    v4: A_INNER4,
                    v6: A_INNER6,
                    suspended: false,
                },
                PolicyMember {
                    peer: wb.peer_id,
                    name: [0; 32],
                    role: 2,
                    v4: B_INNER4,
                    v6: B_INNER6,
                    suspended: false,
                },
            ];
            b.observer().policy(&rules, &members, 0);
            let flood = Flood::new(Family::Loopback, P.dh_public(&wb.secret));
            let base_flood = Flood::new(Family::Loopback, P.dh_public(&wb.secret));
            Daemon {
                b,
                a,
                ea,
                a_sock,
                a_addr,
                buf: vec![0u8; 65_536],
                serial: 0,
                flood,
                now: 1_000,
                base_live: alloc::live(),
                base,
                base_flood,
            }
        }

        fn base_in(&mut self, kind: Record, samples: &mut Vec<Duration>) {
            let chunk = baseline(&mut self.base_flood, kind, BASE_CHUNK);
            if let Some(cpu) = give(&mut self.base, &chunk, self.now) {
                samples.push(cpu);
            }
        }

        /// B takes a flood in batches, the near-empty loop's interleaved.
        fn flood_in(&mut self, batch: Vec<(Vec<u8>, Source)>, kind: Record) {
            let (mut full, mut base) = (Vec::new(), Vec::new());
            for (i, chunk) in batch.chunks(CHUNK).enumerate() {
                let before = i.is_multiple_of(2);
                if before {
                    self.base_in(kind, &mut base);
                }
                if let Some(cpu) = give(&mut self.b, chunk, self.now) {
                    full.push(cpu);
                }
                if !before {
                    self.base_in(kind, &mut base);
                }
            }
            check_cpu(&mut full, &mut base, kind, CPU_MIN_BATCHES);
        }

        /// Datagrams B's socket has sent.
        fn b_sent(&self) -> u64 {
            self.b.udp_stats().0.map_or(0, |s| s.sent)
        }

        /// Hands B what A sent, as a received batch from A's socket, and A what B
        /// sent it in answer, until both are quiet (at most 16 rounds). B's datagrams
        /// in answer are waited for (at most 5 s): loopback hands them over at once on
        /// Linux, a moment later on macOS. What B sent A at another time (a keepalive at
        /// a time step) is taken with them. Returns the IP packets B wrote.
        fn pump(&mut self, mut to_b: Vec<Vec<u8>>) -> u64 {
            let written = self.b.stats().written;
            for _ in 0..16 {
                if to_b.is_empty() {
                    break;
                }
                let sent = self.b_sent();
                let batch: Vec<(&[u8], SocketAddr)> =
                    to_b.iter().map(|d| (&d[..], self.a_addr)).collect();
                let mut at = 0;
                while at < batch.len() {
                    let taken = self.b.receive_datagrams(&batch[at..], self.now);
                    assert!(taken > 0, "the receive batch takes a datagram");
                    at += taken;
                }
                let want = self.b_sent() - sent;
                to_b.clear();
                let (mut got, deadline) = (0, Instant::now() + Duration::from_secs(5));
                loop {
                    let (n, from) = match self.a_sock.recv_from(&mut self.buf) {
                        Ok(r) => r,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if got >= want {
                                break;
                            }
                            assert!(Instant::now() < deadline, "B's datagrams never reached A");
                            std::thread::yield_now();
                            continue;
                        }
                        Err(e) => panic!("A's socket: {e}"),
                    };
                    got += 1;
                    let out = self.a.datagram_in(
                        &P,
                        &self.buf[..n],
                        source_of(from),
                        self.now,
                        &mut self.ea,
                    );
                    to_b.extend(out.send.into_iter().map(|d| d.bytes));
                }
            }
            self.b.stats().written - written
        }

        /// The honest member, under whatever flood came before: a handshake if A has no
        /// normal session with B, else an IP packet from its own inner address.
        fn honest(&mut self, what: u8) {
            let wb = who(false);
            let up = matches!(
                self.a.session(&wb.peer_id, Slot::Current),
                Some((_, Kind::Normal))
            );
            let mut out = Output::default();
            if !up {
                let _ = self
                    .a
                    .connect(&P, &wb.peer_id, self.now, &mut self.ea, &mut out);
                let _ = self.pump(out.send.drain(..).map(|d| d.bytes).collect());
                return;
            }
            hit(Reached::FloodHonest);
            self.serial += 1;
            let packet = inner(false, what & 1 == 1, true, 0, self.serial, &[what; 64]);
            let ip = IpOut {
                class: Class::Ip,
                lane: 0,
                packet: &packet,
            };
            if self
                .a
                .send_ip(&P, &wb.peer_id, &ip, self.now, &mut self.ea, &mut out)
                .is_ok()
                && self.pump(out.send.drain(..).map(|d| d.bytes).collect()) > 0
            {
                hit(Reached::FloodHonestIp);
            }
        }

        fn time(&mut self, step: u64, past_all: bool) {
            let held = check_tables(&self.b.endpoint(), "before the time step");
            self.now += step;
            // The loop's own pass runs its timers, the endpoint's tick among them when
            // one is due; a second pass at the same instant finds nothing more due.
            for _ in 0..2 {
                let _ = self.b.poll(self.now).expect("a pass of the loop");
            }
            let _ = self.a.tick(&P, self.now, &mut self.ea);
            if past_all {
                // A step past every table's time is past the rotation of `bk` and `rk`
                // too (every 120 s), so the endpoint's tick certainly ran.
                check_emptied(&self.b.endpoint(), self.base_live, held, true);
            }
        }
    }

    thread_local! {
        static DAEMON: RefCell<Option<Daemon>> = const { RefCell::new(None) };
    }

    pub fn rx_daemon(d: &[u8]) {
        DAEMON.with(|cell| {
            let mut cell = cell.borrow_mut();
            let s = cell.get_or_insert_with(Daemon::new);
            let mut rest = d;
            let mut work = WORK;
            while let Some((flags, bytes)) = next_record(&mut rest, 1500) {
                let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
                match flags & 0x07 {
                    FRAGS => {
                        let n = (1 + usize::from(b(0)) * 4).min(work);
                        work -= n;
                        let batch = s.flood.fragments(n, b(1) % 5, 2 + b(2) % 3);
                        s.flood_in(batch, Record::Fragments);
                    }
                    INITS => {
                        let n = (1 + usize::from(b(0))).min(work / INIT_WORK);
                        work -= n * INIT_WORK;
                        let batch = s.flood.inits(n, b(1) & 1 == 1, flags & WITH_MAC2 != 0);
                        s.flood_in(batch, Record::Inits);
                    }
                    TIME => {
                        let (step, past_all) = time_step(bytes);
                        s.time(step, past_all);
                    }
                    RAW => {
                        let src = fragment_source(Family::Loopback, 2, u32::from(b(0)));
                        let mut pkt = bytes.get(1..).unwrap_or(&[]).to_vec();
                        if flags & FIX_MAC1 != 0 {
                            fix_mac1(&mut pkt, &s.flood.s_r);
                        }
                        if flags & WITH_MAC2 != 0 {
                            fix_mac2(&mut pkt, &src);
                        }
                        if flags & FIX_FMAC != 0 {
                            fix_fmac(&mut pkt, &src);
                        }
                        let _ = s.b.receive_datagrams(&[(&pkt, addr(&src))], s.now);
                    }
                    HONEST => s.honest(b(0)),
                    _ => {}
                }
                check_tables(&s.b.endpoint(), "after a record");
                assert_eq!(
                    s.b.stats().rx_panics,
                    0,
                    "oracle=panic a receive batch panicked"
                );
                let live = alloc::live() - s.base_live;
                assert!(
                    live <= LIVE_BOUND,
                    "oracle=memory {live} bytes held (bound {LIVE_BOUND})"
                );
            }
        });
    }
}

/// Targets 42 and 43.
pub fn targets() -> Vec<Target> {
    #[allow(unused_mut)]
    let mut all = vec![Target {
        name: "rx_stack",
        what: "k5-p: one long-lived receiver fed floods across inputs; tables within their bounds, emptied by time, memory bounded, CPU with full tables bounded; an honest peer served",
        run: rx_stack,
        seeds: flood_seeds,
        shape: FLOOD_SHAPE,
        max_alloc: 128 * 1024 * 1024,
    }];
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    all.push(Target {
        name: "rx_daemon",
        what: "k5-net: one long-lived data loop fed flood batches across inputs; the same bounds, its timers run by its own pass",
        run: daemon::rx_daemon,
        seeds: flood_seeds,
        shape: FLOOD_SHAPE,
        max_alloc: 256 * 1024 * 1024,
    });
    all
}
