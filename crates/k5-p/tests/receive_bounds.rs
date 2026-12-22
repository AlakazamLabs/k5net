//! The receive path's memory and CPU bounds before authentication: each test runs the
//! attacker's pattern from the internal review of the receive path and asserts a bound.
//!
//! - The seen-set (§4.8 step 3) keeps nothing of a digest it forgot or let expire, under
//!   2,000,000 fragments from sources kept under the per-source cap.
//! - The gate's queue of step-4 times holds at most `LOAD_RATE + 1`, under a stream of
//!   INITs with a valid `mac2`, whatever else arrives.
//! - An insert into a full seen-set, and an add to a full reassembly table, costs at most
//!   [`FULL_TO_EMPTY`] times what it costs when the table is empty.
//! - The endpoint's timers empty the fragment tables and free full source buckets with
//!   no datagram arriving.
//! - Step 5 does two X25519 operations, not three.
//! - Under a flood from one responder key with full tables, an honest peer's handshake
//!   and transport complete within a stated bound of the same run without the flood.
//! - The choice of what is forgotten is the specification's: the tables agree, insert by
//!   insert, with the implementation they replace, kept below as the reference.
//!
//! Times are wall times on whatever machine runs the tests, so every timing bound is a
//! ratio of two runs on that machine, each the least of three repetitions.

use std::collections::{HashMap, VecDeque};
use std::hint::black_box;
use std::time::{Duration, Instant};

use k5p::endpoint::{Config, Endpoint, Entropy, Identity, IpOut, Member, Output};
use k5p::exchange::{ExchangeRandom, KeyStore, StoredKey};
use k5p::fragments::*;
use k5p::gate::*;
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::{self, Secret};
use k5p::responder::{Before, Gate, InitFacts, ResponderRandom, Source};
use k5p::session::{Kind, Slot};
use k5p::wire::{
    Class, FragmentOf, INIT_LEN, TAG_LEN, build_cookie_request, build_fragment,
    set_cookie_request_mac1,
};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
/// Every machine's cookie key: its entropy gives the same one at every rotation, so a
/// cookie made here stays good for the whole test.
const RK: [u8; 32] = [0x13; 32];
const PAIR_KEY: [u8; 32] = [0x55; 32];

/// How much more an insert into a full table may cost than one into an empty table.
/// A table of 65,536 entries kept in hash maps and balanced trees costs a few more
/// steps and cache misses a lookup (a tree of 65,536 keys is at most 17 levels deep);
/// a scan of the whole table, what the review measured, costs hundreds of times more
/// (65,536 entries for the seen-set, 4,096 three times over for reassembly). 20 lies
/// between the two with room for a busy machine on either side.
const FULL_TO_EMPTY: f64 = 20.0;

// ---------------------------------------------------------------------------- helpers

fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[a, b, c, d]);
    addr
}

/// `2001:2:<prefix48>:<subnet>::<host>`: a /48 for each `prefix48`.
fn v6(prefix48: u16, subnet: u16, host: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[0x20, 0x01, 0x00, 0x02]);
    addr[4..6].copy_from_slice(&prefix48.to_be_bytes());
    addr[6..8].copy_from_slice(&subnet.to_be_bytes());
    addr[15] = host;
    addr
}

fn at(addr: [u8; 16], port: u16) -> Source {
    Source { addr, port }
}

fn digest(n: u32) -> [u8; 16] {
    let mut d = [0xD1u8; 16];
    d[..4].copy_from_slice(&n.to_le_bytes());
    d
}

fn least_of_three(mut f: impl FnMut() -> Duration) -> Duration {
    (0..3).map(|_| f()).min().expect("three runs")
}

/// A small deterministic generator (xorshift64*), so a failure replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Entropy that never runs out and never repeats, with the same cookie key at every
/// rotation.
struct Fixed {
    n: u32,
    salt: u8,
}

impl Fixed {
    fn new(salt: u8) -> Self {
        Fixed { n: 0, salt }
    }

    fn bytes<const N: usize>(&mut self, tag: u8) -> [u8; N] {
        self.n += 1;
        let mut out = [tag ^ self.salt; N];
        out[4..8].copy_from_slice(&self.n.to_le_bytes());
        out
    }
}

impl Entropy for Fixed {
    fn init(&mut self) -> InitRandom {
        let e_i = Zeroizing::new(self.bytes(0xE1));
        let kem_seed = Zeroizing::new(self.bytes(0xE2));
        InitRandom {
            sender_index: 0x1000_0000 + (u32::from(self.salt) << 16) + self.n,
            e_i,
            kem_seed,
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let e_r = Zeroizing::new(self.bytes(0xE3));
        let kem_randomness = Zeroizing::new(self.bytes(0xE4));
        ResponderRandom {
            resp: RespRandom {
                sender_index: 0x2000_0000 + (u32::from(self.salt) << 16) + self.n,
                e_r,
                kem_randomness,
            },
            cookie_nonce: self.bytes(0xE5),
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let xid = self.bytes(0xE6);
        ExchangeRandom {
            xid,
            kem_randomness: Zeroizing::new(self.bytes(0xE7)),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new(RK))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

struct Who {
    peer_id: [u8; 16],
    secret: [u8; 32],
    kem_seed: [u8; 64],
}

/// Machine `n`: 0 is the responder B, 1 the honest peer A, 2 a stranger C.
fn who(n: u8) -> Who {
    Who {
        peer_id: [0x70 + n; 16],
        secret: [0x02 + n; 32],
        kem_seed: [0x07 + n; 64],
    }
}

fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
}

fn machine(w: &Who, entropy: &mut Fixed) -> Endpoint<RealGate> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub: false,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), RealGate::new(), entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

fn stored() -> KeyStore {
    KeyStore::new(Some(StoredKey::loaded(&P, Zeroizing::new(PAIR_KEY))), None)
}

fn mac(key: &[u8], bytes: &[u8]) -> [u8; TAG_LEN] {
    P.mac(key, &[bytes]).expect("a MAC key of a valid length")
}

fn cookie(src: &Source) -> [u8; 16] {
    keys::cookie(&P, &RK, &src.addr, src.port).expect("a cookie")
}

/// Puts a right `mac1` (for the responder whose static key is `s_r`) on an INIT, and a
/// right `mac2` for `src` if `with_mac2`, else zeros.
fn fix_init(pkt: &mut [u8], s_r: &[u8; 32], src: &Source, with_mac2: bool) {
    let m1 = mac(&keys::mac1_key(&P, s_r), &pkt[..INIT_LEN - 2 * TAG_LEN]);
    pkt[INIT_LEN - 2 * TAG_LEN..INIT_LEN - TAG_LEN].copy_from_slice(&m1);
    let m2 = if with_mac2 {
        mac(&cookie(src), &pkt[..INIT_LEN - TAG_LEN])
    } else {
        [0; TAG_LEN]
    };
    pkt[INIT_LEN - TAG_LEN..].copy_from_slice(&m2);
}

/// A real INIT from machine C (a stranger to B) to B, without `mac2`.
fn stranger_init() -> Vec<u8> {
    let (wb, wc) = (who(0), who(2));
    let mut ec = Fixed::new(0xC0);
    let mut c = machine(&wc, &mut ec);
    c.set_member(member(&wb), KeyStore::default());
    let mut out = Output::default();
    c.connect(&P, &wb.peer_id, 0, &mut ec, &mut out)
        .expect("C starts a handshake");
    let init = out.send[0].bytes.clone();
    assert_eq!(init.len(), INIT_LEN);
    init
}

/// `init` with its `E_i` made unique by `n`, and its MACs put right again: it passes
/// steps 1 to 4 and fails at step 5, where it can't be opened.
fn forged(init: &[u8], n: u32, s_r: &[u8; 32], src: &Source, with_mac2: bool) -> Vec<u8> {
    let mut pkt = init.to_vec();
    pkt[12..16].copy_from_slice(&n.to_le_bytes());
    pkt[16] ^= 0x5A;
    fix_init(&mut pkt, s_r, src, with_mac2);
    pkt
}

/// Fragment `index` of `total` of a 1400-byte message, with the right `fmac` for `src`.
fn fragment(
    message: &[u8],
    total: u8,
    index: u8,
    frag_id: u32,
    msg_id: u32,
    src: &Source,
) -> Vec<u8> {
    let mut f = build_fragment(FragmentOf::Init, total, index, frag_id, msg_id, message)
        .expect("a fragment");
    let covered = f.len() - TAG_LEN;
    let m = mac(&cookie(src), &f[..covered]);
    f[covered..].copy_from_slice(&m);
    f
}

// ------------------------------------------------------------ 1: seen-set retention

/// A fault found in review: 17 sources in one /24, each kept under the per-source cap of 256
/// by the prefix cap of 4,096, add one fragment each in turn, 2,000,000 in all. Every
/// digest the set forgets or lets expire must leave every structure: what it holds is
/// at most three places for each digest it remembers (its expiry and its source's and
/// its prefix's order), during the flood and after expiry.
#[test]
fn the_seen_set_keeps_nothing_it_forgot_under_2_000_000_fragments() {
    const INSERTS: u32 = 2_000_000;
    let mut seen = SeenSet::new();
    let sources: Vec<[u8; 16]> = (1..=17).map(|h| v4(198, 18, 0, h)).collect();
    for n in 0..INSERTS {
        // 200 seconds in all: nothing reaches 240 seconds during the flood.
        let now = u64::from(n) / 10;
        assert!(seen.insert(digest(n), &sources[(n % 17) as usize], now));
        if (n + 1) % 250_000 == 0 {
            let (live, queued) = (seen.len(), seen.queued());
            println!("seen-set: inserts={} live={live} queued={queued}", n + 1);
            assert!(live <= SEEN_PER_PREFIX, "the prefix cap holds");
            assert!(
                seen.count_for_source(&sources[0]) <= SEEN_PER_SOURCE,
                "each source is under its cap"
            );
            assert!(
                queued <= 3 * live,
                "inserts={} live={live} queued={queued}: forgotten digests are still queued",
                n + 1
            );
        }
    }
    // 240 seconds after the last one, a fragment from elsewhere: everything else expired.
    let end = u64::from(INSERTS) / 10 + SEEN_MS;
    assert!(seen.insert(digest(INSERTS), &v4(198, 18, 1, 1), end));
    let (live, queued) = (seen.len(), seen.queued());
    println!("seen-set after expiry: live={live} queued={queued}");
    assert_eq!(live, 1, "only the last digest is remembered");
    assert!(
        queued <= 3,
        "after expiry: live={live} queued={queued}: expired digests are still queued"
    );
}

// ------------------------------------------------------ 2: the gate's queue of times

fn init_facts(src: Source, n: u64, mac2_ok: bool) -> InitFacts {
    let mut e_i = [0xE1u8; 32];
    e_i[..8].copy_from_slice(&n.to_le_bytes());
    let mut digest = [0xD9u8; 16];
    digest[..8].copy_from_slice(&n.to_le_bytes());
    InitFacts {
        source: src,
        e_i,
        digest,
        mac2_ok,
    }
}

/// A gap found in review: a stream of INITs with a valid `mac2`, one a millisecond for ten
/// minutes from 200 sources in 200 /24s, each within its budgets, so every one passes
/// step 4. The queue of times the load rule counts holds at most `LOAD_RATE + 1`,
/// whatever arrives or doesn't. And the load rule still sees more than `LOAD_RATE` in
/// a second: INITs without `mac2` at the end pass until it does, then get a cookie.
#[test]
fn the_gate_keeps_at_most_load_rate_plus_one_times_under_a_mac2_stream() {
    const MS: u64 = 600_000;
    let mut g = RealGate::new();
    let bound = LOAD_RATE_DEFAULT as usize + 1;
    for ms in 0..MS {
        let s = (ms % 200) as u8;
        let src = at(v4(198, 18, s, 1), 4000);
        assert_eq!(
            g.before(&init_facts(src, ms, true), ms),
            Before::Open { repeat: false },
            "INIT {ms} is within every budget"
        );
        if (ms + 1) % 100_000 == 0 {
            println!("gate: passed={} passed_len={}", ms + 1, g.passed_len());
            assert!(
                g.passed_len() <= bound,
                "after {} INITs: passed_len={} (bound {bound})",
                ms + 1,
                g.passed_len()
            );
        }
    }
    // About 1,000 passed in the last second. INITs without mac2 at one instant pass
    // until more than LOAD_RATE have passed in the second before it; the next is under
    // load and gets a cookie reply. With the queue cut to LOAD_RATE + 1 the rule still
    // sees it.
    let src = at(v4(198, 19, 0, 1), 4000);
    let mut passed = 0;
    let mut answer = Before::Drop;
    for n in 0..10 {
        answer = g.before(&init_facts(src, MS + n, false), MS);
        if answer != (Before::Open { repeat: false }) {
            break;
        }
        passed += 1;
    }
    println!("gate: INITs without mac2 that passed before the load rule: {passed}");
    assert_eq!(answer, Before::CookieReply, "under load");
    assert!((1..=2).contains(&passed), "{passed} passed first");
    assert!(g.passed_len() <= bound);
}

// ------------------------------------------------- 3: the cost of a full table

/// Inserts `n` digests, each from an address of its own spread over 512 /24s.
fn time_seen_inserts(seen: &mut SeenSet, base: u32, n: u32, now: u64) -> Duration {
    let start = Instant::now();
    for i in 0..n {
        let addr = v4(
            198,
            18 + ((i / 256) % 2) as u8,
            (i % 256) as u8,
            1 + (i / 512) as u8,
        );
        black_box(seen.insert(digest(base + i), &addr, now));
    }
    start.elapsed()
}

/// A gap found in review, in the seen-set: full with one digest from each of 65,536 /48s, so that
/// finding the prefix that holds the most is a choice among 65,536. An insert then
/// forgets one digest and remembers one; it costs at most [`FULL_TO_EMPTY`] times an
/// insert into an empty set.
#[test]
fn a_full_seen_set_costs_at_most_a_bounded_multiple_of_an_empty_one_per_insert() {
    const N: u32 = 2_000;
    let empty = least_of_three(|| time_seen_inserts(&mut SeenSet::new(), 0, N, 0));
    let mut full = SeenSet::new();
    for p in 0..SEEN_TOTAL as u32 {
        assert!(full.insert(digest(1_000_000 + p), &v6(p as u16, 0, 1), 0));
    }
    assert_eq!(full.len(), SEEN_TOTAL);
    let mut base = 0;
    let full_t = least_of_three(|| {
        base += N;
        time_seen_inserts(&mut full, base, N, 0)
    });
    assert_eq!(
        full.len(),
        SEEN_TOTAL,
        "still full: one forgotten for each remembered"
    );
    let ratio = full_t.as_secs_f64() / empty.as_secs_f64();
    println!(
        "seen-set per insert: empty={:?} full={:?} ratio={ratio:.1} (bound {FULL_TO_EMPTY})",
        empty / N,
        full_t / N
    );
    assert!(
        ratio <= FULL_TO_EMPTY,
        "a full seen-set costs {ratio:.1} times an empty one per insert"
    );
}

/// Adds `n` fragments, each opening an entry of its own, from 4 addresses in each of
/// the 256 /24s of 198.19.0.0/16: at one instant, or (`spaced`) each a second after the
/// one before, so that each finds the one before it expired and the table never holds
/// more than one.
fn time_reassembly_adds(r: &mut Reassembly, base: u32, n: u32, spaced: bool) -> Duration {
    let data = [0x5Au8; 700];
    let start = Instant::now();
    for i in 0..n {
        let addr = v4(198, 19, (i % 256) as u8, 1 + ((i / 256) % 4) as u8);
        let key = EntryKey {
            addr,
            port: 4000,
            frag_id: base + i,
            msg_id: 0,
        };
        let now = if spaced { u64::from(i) * ENTRY_MS } else { 0 };
        black_box(r.add(key, 2, 0, &data, now));
    }
    start.elapsed()
}

/// A gap found in review, in reassembly: full with 4,096 entries (16 in each of 256 /24s), all
/// within their second. Each new entry erases one; an add costs at most
/// [`FULL_TO_EMPTY`] times an add to a table that holds at most one entry (each add
/// there erases one too: the one before it, expired).
#[test]
fn a_full_reassembly_table_costs_at_most_a_bounded_multiple_of_an_empty_one_per_add() {
    const N: u32 = 2_000;
    let empty = least_of_three(|| time_reassembly_adds(&mut Reassembly::new(), 0, N, true));
    let mut full = Reassembly::new();
    let data = [0xA5u8; 700];
    for i in 0..ENTRIES_TOTAL as u32 {
        let key = EntryKey {
            addr: v4(198, 18, (i / 16) as u8, 1 + (i % 4) as u8),
            port: 4000,
            frag_id: 1_000_000 + i,
            msg_id: 0,
        };
        assert!(full.add(key, 2, 0, &data, 0).is_none());
    }
    assert_eq!(full.len(), ENTRIES_TOTAL);
    let mut base = 0;
    let full_t = least_of_three(|| {
        base += N;
        time_reassembly_adds(&mut full, base, N, false)
    });
    assert_eq!(
        full.len(),
        ENTRIES_TOTAL,
        "still full: one erased for each made"
    );
    let ratio = full_t.as_secs_f64() / empty.as_secs_f64();
    println!(
        "reassembly per add: empty={:?} full={:?} ratio={ratio:.1} (bound {FULL_TO_EMPTY})",
        empty / N,
        full_t / N
    );
    assert!(
        ratio <= FULL_TO_EMPTY,
        "a full reassembly table costs {ratio:.1} times an empty one per add"
    );
}

// --------------------------------------------- 4 and 5: the endpoint's timers

/// One INIT fragment from a stranger's address: an entry in the reassembly table and a
/// digest in the seen-set. Nothing more arrives. The tables name no deadline (K5P §10:
/// only timers do): the endpoint's next deadline stays the
/// rotation of `bk` and `rk`, and its tick then lets go of what is past its time. The
/// entry (one second) goes at the rotation at 120 s; the digest (240 seconds from 5 s)
/// is still there at 240 s and goes at 360 s.
#[test]
fn the_endpoint_s_timers_empty_the_fragment_tables_with_nothing_arriving() {
    let wb = who(0);
    let mut eb = Fixed::new(0xB0);
    let mut b = machine(&wb, &mut eb);
    let src = at(v4(198, 18, 9, 9), 4000);
    let f = fragment(&[0x11; INIT_LEN], 2, 0, 7, 0, &src);
    let t0 = 5_000;
    let _ = b.datagram_in(&P, &f, src, t0, &mut eb);
    let t = b.receive_tables();
    assert_eq!((t.entries, t.seen), (1, 1), "the fragment was taken: {t:?}");
    assert_eq!(
        b.next_deadline(),
        Some(120_000),
        "the fragment named no deadline: the first rotation is next"
    );
    let _ = b.tick(&P, 120_000, &mut eb);
    let t = b.receive_tables();
    println!("after the rotation at 120 s: {t:?}");
    assert!(t0 + ENTRY_MS <= 120_000);
    assert_eq!(t.entries, 0, "the entry is let go at the tick: {t:?}");
    assert_eq!(t.entries_queued, 0, "{t:?}");
    assert_eq!(t.seen, 1, "the digest stays its 240 seconds");
    assert_eq!(b.next_deadline(), Some(240_000), "the next rotation");
    let _ = b.tick(&P, 240_000, &mut eb);
    assert!(240_000 < t0 + SEEN_MS);
    assert_eq!(b.receive_tables().seen, 1, "not yet 240 seconds old");
    assert_eq!(b.next_deadline(), Some(360_000), "the next rotation");
    let _ = b.tick(&P, 360_000, &mut eb);
    let t = b.receive_tables();
    println!("after the rotation at 360 s: {t:?}");
    assert_eq!(
        (t.seen, t.seen_queued),
        (0, 0),
        "the seen-set is empty: {t:?}"
    );
    assert_eq!(
        b.next_deadline(),
        Some(480_000),
        "nothing is left but the next rotation"
    );
}

/// 256 INITs with a valid `mac2` from 256 addresses in 256 /24s, one a millisecond,
/// make a bucket at each level they pay; nothing else arrives. The gate names no
/// deadline to the endpoint (K5P §10: only timers do), so
/// the next deadline stays the first rotation of `bk` and `rk`, at 120 s, a real timer.
/// The endpoint is ticked there, as the data loop ticks it, and every bucket, full again
/// long before (20 deep, 10 a second; the top level, 1,000 deep, in 256 ms), is
/// forgotten at that tick (§4.6: "a bucket is forgotten the moment it is full again": a
/// full bucket is the same as none, and the tick lets it go).
#[test]
fn full_source_buckets_are_forgotten_at_the_endpoint_s_tick() {
    let wb = who(0);
    let mut eb = Fixed::new(0xB0);
    let mut b = machine(&wb, &mut eb);
    let s_r = P.dh_public(&wb.secret);
    let init = stranger_init();
    let before = b.next_deadline();
    assert_eq!(before, Some(120_000), "the first rotation");
    for i in 0..256u32 {
        let src = at(v4(198, 18, i as u8, 1), 4000);
        let pkt = forged(&init, i, &s_r, &src, true);
        let _ = b.datagram_in(&P, &pkt, src, u64::from(i), &mut eb);
        assert_eq!(b.next_deadline(), before, "INIT {i} named a deadline");
    }
    let held = b.gate().source().buckets();
    println!("buckets at the last INIT: {held:?}");
    assert_eq!(held[0], 1, "the top level's bucket is drained");
    assert!(
        held[3] > 101,
        "no tick came, so more than the last 100 ms's addresses hold a bucket: {held:?}"
    );
    let _ = b.tick(&P, 120_000, &mut eb);
    let left = b.gate().source().buckets();
    println!("buckets after the tick at the rotation: {left:?}");
    assert_eq!(left, [0, 0, 0, 0], "full buckets are forgotten");
    assert_eq!(
        b.next_deadline(),
        Some(240_000),
        "nothing is left but the next rotation"
    );
}

/// K5P §10, the endpoint's deadlines are its timers: a
/// flood from 3,000 sources, of INITs with and without `mac2`, INIT fragments and
/// cookie requests, leaves `next_deadline()` what it was before the flood, at every
/// datagram: what arrives sets no time the caller wakes at. The tables it filled are
/// let go at the tick at that deadline, a real timer (the rotation at 120 s).
#[test]
fn a_flood_of_every_pre_auth_kind_names_no_deadline() {
    let wb = who(0);
    let mut eb = Fixed::new(0xB0);
    let mut b = machine(&wb, &mut eb);
    let s_r = P.dh_public(&wb.secret);
    let init = stranger_init();
    let before = b.next_deadline();
    assert_eq!(before, Some(120_000), "the first rotation");
    let mac1_key = keys::mac1_key(&P, &s_r);
    let (mut inits, mut frags, mut requests) = (0u32, 0u32, 0u32);
    for i in 0..3_000u32 {
        let src = at(v6(0x2001, (i / 256) as u16, i as u8), 4000 + (i % 7) as u16);
        let now = u64::from(i / 10);
        let pkt = match i % 4 {
            0 | 1 => {
                inits += 1;
                forged(&init, i, &s_r, &src, i % 4 == 0)
            }
            2 => {
                frags += 1;
                fragment(&[0x11; INIT_LEN], 2, 0, i, 0, &src)
            }
            _ => {
                requests += 1;
                let mut req = build_cookie_request(i);
                let m1 = mac(&mac1_key, &req[..48]);
                set_cookie_request_mac1(&mut req, &m1);
                req.to_vec()
            }
        };
        let _ = b.datagram_in(&P, &pkt, src, now, &mut eb);
        assert_eq!(
            b.next_deadline(),
            before,
            "datagram {i} (kind {}) named a deadline",
            i % 4
        );
    }
    let t = b.receive_tables();
    let held = b.gate().source().buckets();
    println!(
        "after {inits} INITs, {frags} fragments and {requests} cookie requests: {t:?}, buckets {held:?}"
    );
    assert!(
        t.entries > 0 && t.seen > 0,
        "the fragments were taken: {t:?}"
    );
    assert!(
        held.iter().any(|n| *n > 0),
        "the INITs made buckets: {held:?}"
    );
    let _ = b.tick(&P, 120_000, &mut eb);
    let t = b.receive_tables();
    println!("after the tick at the rotation: {t:?}");
    assert_eq!(t.entries, 0, "every entry is past its second: {t:?}");
    assert_eq!(b.gate().source().buckets(), [0, 0, 0, 0]);
    assert_eq!(b.next_deadline(), Some(240_000), "the next rotation");
}

// ------------------------------------------------------- 5: X25519 at step 5

/// A provider that counts its X25519 operations.
struct Counted {
    dh: std::cell::Cell<u32>,
}

impl Provider for Counted {
    fn hash(&self, parts: &[&[u8]]) -> [u8; 32] {
        P.hash(parts)
    }
    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
        P.hkdf_extract(salt, ikm)
    }
    fn hkdf_expand(
        &self,
        prk: &[u8; 32],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), k5p_crypto::CryptoError> {
        P.hkdf_expand(prk, info, out)
    }
    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        P.hmac(key, parts)
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; 16], k5p_crypto::CryptoError> {
        P.mac(key, parts)
    }
    fn aead_seal(
        &self,
        alg: k5p_crypto::AeadAlg,
        key: &[u8; 32],
        nonce: &[u8; k5p_crypto::NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        P.aead_seal(alg, key, nonce, aad, buf)
    }
    fn aead_open(
        &self,
        alg: k5p_crypto::AeadAlg,
        key: &[u8; 32],
        nonce: &[u8; k5p_crypto::NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), k5p_crypto::CryptoError> {
        P.aead_open(alg, key, nonce, aad, buf, tag)
    }
    fn xaead_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; k5p_crypto::XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        P.xaead_seal(key, nonce, aad, buf)
    }
    fn xaead_open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; k5p_crypto::XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), k5p_crypto::CryptoError> {
        P.xaead_open(key, nonce, aad, buf, tag)
    }
    fn dh_public(&self, sk: &[u8; 32]) -> [u8; 32] {
        self.dh.set(self.dh.get() + 1);
        P.dh_public(sk)
    }
    fn dh(
        &self,
        sk: &[u8; 32],
        pk: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, k5p_crypto::CryptoError> {
        self.dh.set(self.dh.get() + 1);
        P.dh(sk, pk)
    }
    fn kem_keygen(&self, seed: &[u8; k5p_crypto::KEM_KEYGEN_SEED_LEN]) -> k5p_crypto::KemKeyPair {
        P.kem_keygen(seed)
    }
    fn kem_encaps(
        &self,
        ek: &[u8; k5p_crypto::KEM_EK_LEN],
        randomness: &[u8; k5p_crypto::KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; k5p_crypto::KEM_CT_LEN], Zeroizing<[u8; 32]>), k5p_crypto::CryptoError> {
        P.kem_encaps(ek, randomness)
    }
    fn kem_decaps(
        &self,
        dk: &[u8; k5p_crypto::KEM_DK_LEN],
        ct: &[u8; k5p_crypto::KEM_CT_LEN],
    ) -> Zeroizing<[u8; 32]> {
        P.kem_decaps(dk, ct)
    }
}

/// A stranger's real INIT is opened in full at step 5 and dropped at step 6. Step 5 is
/// `DH(s_r, E_i)` and `DH(s_r, S_i)`: two X25519 operations, the responder's own public
/// key being known already (the review counted three).
#[test]
fn step_5_does_two_x25519_operations() {
    let wb = who(0);
    let mut eb = Fixed::new(0xB0);
    let mut b = machine(&wb, &mut eb);
    let counted = Counted {
        dh: std::cell::Cell::new(0),
    };
    let src = at(v4(198, 18, 3, 3), 4000);
    let out = b.datagram_in(&counted, &stranger_init(), src, 0, &mut eb);
    assert!(out.send.is_empty(), "a stranger gets nothing");
    assert_eq!(b.gate().counters().opened, 1, "it went on to step 5");
    println!("X25519 operations for one INIT: {}", counted.dh.get());
    assert_eq!(counted.dh.get(), 2, "X25519 operations at step 5");
}

// ------------------------------------------------------------- 6: fairness

/// What one run of the fairness scenario gave.
struct Fair {
    /// Round trips from A's first INIT to a normal session at both ends.
    rounds_to_session: usize,
    /// A's IP packets B delivered, of 100.
    delivered: usize,
    /// B's time for each round that carried something of A's: the flood's datagrams
    /// first, then A's (the flood's datagrams are made before the clock starts).
    rounds: Vec<Duration>,
}

fn median(v: &mut [Duration]) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// The three runs the fairness bound compares.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flood {
    /// No flood.
    Quiet,
    /// The flood, its fragments the same 48 each round: after the first round the
    /// seen-set drops them as replays, after their MACs. The same cryptography as
    /// [`Flood::Full`], and tables that never grow.
    Replayed,
    /// The flood, every fragment new, B's tables full from the start: 65,536 digests
    /// from 65,536 /48s and 4,096 entries.
    Full,
}

/// Machine B answers honest machine A while a sender who knows B's static key floods it.
///
/// One round is one millisecond and one round trip: B takes the flood's datagrams for
/// the round (one receive batch of 64: 48 INIT fragments, opening entries that never
/// complete; 8 INITs with a valid `mac2` and 8 without, from one address, each a new
/// `E_i`), then whatever A sent; then A takes what B sent back. The flood runs 300
/// rounds before A starts, enough for B to be under load (§4.6) when A's first INIT
/// arrives.
fn fairness(flood: Flood) -> Fair {
    let (wb, wa) = (who(0), who(1));
    let (mut eb, mut ea) = (Fixed::new(0xB0), Fixed::new(0xA0));
    let mut b = machine(&wb, &mut eb);
    let mut a = machine(&wa, &mut ea);
    b.set_member(member(&wa), stored());
    a.set_member(member(&wb), stored());
    let s_r = P.dh_public(&wb.secret);
    let a_src = at(v4(198, 18, 0, 1), 4000);
    let b_src = at(v4(198, 18, 0, 2), 4000);
    let init = stranger_init();
    let attacker = at(v4(198, 19, 255, 1), 4000);
    let message = [0x3Cu8; INIT_LEN];
    let mut next_prefix: u32 = 0;
    let mut n: u32 = 0;
    let mut now: u64 = 1_000;
    if flood == Flood::Full {
        for p in 0..SEEN_TOTAL as u32 {
            let src = at(v6(p as u16, 0, 1), 4000);
            let _ = b.datagram_in(&P, &fragment(&message, 2, 0, p, 0, &src), src, now, &mut eb);
        }
        next_prefix = SEEN_TOTAL as u32;
        let t = b.receive_tables();
        assert_eq!(
            (t.seen, t.entries),
            (SEEN_TOTAL, ENTRIES_TOTAL),
            "full: {t:?}"
        );
    }
    // The round's flood, made before B's clock starts.
    let mut make_flood = || -> Vec<(Vec<u8>, Source)> {
        let mut batch = Vec::new();
        if flood == Flood::Quiet {
            return batch;
        }
        for i in 0..48u32 {
            let p = if flood == Flood::Replayed {
                i
            } else {
                next_prefix += 1;
                next_prefix - 1
            };
            // A /48 of its own each time round the 65,536, then a new subnet in each.
            let src = at(v6(p as u16, (p >> 16) as u16, 1), 4000);
            batch.push((fragment(&message, 2, 0, p, 1, &src), src));
        }
        for with_mac2 in [true, false] {
            for _ in 0..8 {
                n += 1;
                batch.push((forged(&init, n, &s_r, &attacker, with_mac2), attacker));
            }
        }
        batch
    };
    let take = |b: &mut Endpoint<RealGate>, eb: &mut Fixed, batch: Vec<(Vec<u8>, Source)>, now| {
        for (d, src) in batch {
            let _ = b.datagram_in(&P, &d, src, now, eb);
        }
    };
    for _ in 0..300 {
        let batch = make_flood();
        take(&mut b, &mut eb, batch, now);
        let _ = b.tick(&P, now, &mut eb);
        now += 1;
    }
    let mut to_b: Vec<Vec<u8>> = Vec::new();
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, now, &mut ea, &mut out)
        .expect("A starts");
    to_b.extend(out.send.drain(..).map(|d| d.bytes));
    let mut fair = Fair {
        rounds_to_session: 0,
        delivered: 0,
        rounds: Vec::new(),
    };
    let mut sent = 0;
    let normal = |e: &Endpoint<RealGate>, peer: &[u8; 16]| {
        matches!(e.session(peer, Slot::Current), Some((_, Kind::Normal)))
    };
    for round in 1..=2_000usize {
        let batch = make_flood();
        let start = Instant::now();
        take(&mut b, &mut eb, batch, now);
        let mut to_a: Vec<Vec<u8>> = Vec::new();
        let carried = !to_b.is_empty();
        for d in to_b.drain(..) {
            let o = b.datagram_in(&P, &d, a_src, now, &mut eb);
            fair.delivered += o.ip.iter().filter(|ip| ip.peer == wa.peer_id).count();
            to_a.extend(o.send.into_iter().map(|d| d.bytes));
        }
        to_a.extend(b.tick(&P, now, &mut eb).send.into_iter().map(|d| d.bytes));
        if carried {
            fair.rounds.push(start.elapsed());
        }
        for d in to_a {
            let o = a.datagram_in(&P, &d, b_src, now, &mut ea);
            to_b.extend(o.send.into_iter().map(|d| d.bytes));
        }
        to_b.extend(a.tick(&P, now, &mut ea).send.into_iter().map(|d| d.bytes));
        let up = normal(&a, &wb.peer_id) && normal(&b, &wa.peer_id);
        if up && fair.rounds_to_session == 0 {
            fair.rounds_to_session = round;
        }
        if up && sent < 100 {
            let packet = [0x45u8; 64];
            let mut o = Output::default();
            a.send_ip(
                &P,
                &wb.peer_id,
                &IpOut {
                    class: Class::Ip,
                    lane: 0,
                    packet: &packet,
                },
                now,
                &mut ea,
                &mut o,
            )
            .expect("A sends on its session");
            to_b.extend(o.send.into_iter().map(|d| d.bytes));
            sent += 1;
        }
        if sent == 100 && to_b.is_empty() {
            break;
        }
        now += 1;
    }
    assert!(fair.rounds_to_session > 0, "no session in 2,000 rounds");
    fair
}

/// Fairness: an honest member's handshake and transport under a flood from a sender who
/// knows B's static key, the worst pattern found in review, B's fragment tables full.
///
/// Stated bounds, against the same run without the flood:
/// - **Handshake:** at most one more round trip. The flood keeps B under load, so A's
///   first INIT gets a cookie reply and A sends it again at once with `mac2` (§4.6);
///   nothing else may cost A a round trip.
/// - **Transport:** all 100 of A's IP packets are delivered, as without the flood.
/// - **Time:** each of A's datagrams waits behind one receive batch of 64 flood
///   datagrams. With B's tables full and every fragment new, that round costs at most
///   2.5 times the same round when the fragments are replays the seen-set drops after
///   their MACs: the same cryptography, and table work that never grows. So the tables
///   add at most 1.5 times the flood's own cryptography, however full they are. (A
///   scan of a full seen-set, as the review measured, adds ten times it and more.) The
///   round's time against the run without the flood is printed too: that is the price
///   of a batch of 64 datagrams, which no table can remove.
#[test]
fn an_honest_peer_is_served_within_bounds_under_a_flood_with_full_tables() {
    let mut quiet = fairness(Flood::Quiet);
    let mut replayed = fairness(Flood::Replayed);
    let mut full = fairness(Flood::Full);
    let (q, r, f) = (
        median(&mut quiet.rounds),
        median(&mut replayed.rounds),
        median(&mut full.rounds),
    );
    println!(
        "fairness: rounds to a session quiet={} replayed={} full={}; delivered quiet={} replayed={} full={}",
        quiet.rounds_to_session,
        replayed.rounds_to_session,
        full.rounds_to_session,
        quiet.delivered,
        replayed.delivered,
        full.delivered
    );
    println!(
        "fairness: median round with A's datagrams quiet={q:?} replayed={r:?} full={f:?}; full/replayed={:.2} full/quiet={:.1}",
        f.as_secs_f64() / r.as_secs_f64(),
        f.as_secs_f64() / q.as_secs_f64()
    );
    assert_eq!(
        quiet.delivered, 100,
        "without the flood every packet arrives"
    );
    for (what, run) in [("replayed", &replayed), ("full", &full)] {
        assert!(
            run.rounds_to_session <= quiet.rounds_to_session + 1,
            "{what}: a session after {} round trips, {} without the flood",
            run.rounds_to_session,
            quiet.rounds_to_session
        );
        assert_eq!(run.delivered, 100, "{what}: every packet arrives");
    }
    assert!(
        f.as_secs_f64() <= 2.5 * r.as_secs_f64(),
        "a flood round with full tables costs {:.2} times one whose fragments are replays",
        f.as_secs_f64() / r.as_secs_f64()
    );
}

// ------------------------------------- 7: what is forgotten is the specification's

/// The seen-set and the reassembly table as they were first written, kept as the
/// reference for the choice of what is forgotten and when: every rule of §4.8 that the
/// new tables implement with other structures, this one implements by scanning.
mod reference {
    use super::*;

    struct Seen {
        keys: AddressKeys,
        seq: u64,
    }

    #[derive(Default)]
    pub struct SeenSet {
        by_digest: HashMap<[u8; 16], Seen>,
        order: VecDeque<(u64, u64, [u8; 16])>,
        per_source: HashMap<[u8; 16], VecDeque<(u64, [u8; 16])>>,
        per_prefix: HashMap<[u8; 16], VecDeque<(u64, [u8; 16])>>,
        prefix_count: HashMap<[u8; 16], usize>,
        source_count: HashMap<[u8; 16], usize>,
        next_seq: u64,
    }

    impl SeenSet {
        pub fn len(&self) -> usize {
            self.by_digest.len()
        }

        pub fn contains(&self, d: &[u8; 16]) -> bool {
            self.by_digest.contains_key(d)
        }

        fn forget(&mut self, digest: &[u8; 16]) {
            if let Some(seen) = self.by_digest.remove(digest) {
                for (map, key) in [
                    (&mut self.source_count, seen.keys.source),
                    (&mut self.prefix_count, seen.keys.prefix),
                ] {
                    if let Some(n) = map.get_mut(&key) {
                        *n -= 1;
                        if *n == 0 {
                            map.remove(&key);
                        }
                    }
                }
            }
        }

        fn is_live(&self, seq: u64, digest: &[u8; 16]) -> bool {
            self.by_digest.get(digest).is_some_and(|s| s.seq == seq)
        }

        fn forget_oldest_in(&mut self, per_source: bool, key: [u8; 16]) {
            loop {
                let map = if per_source {
                    &mut self.per_source
                } else {
                    &mut self.per_prefix
                };
                let Some(queue) = map.get_mut(&key) else {
                    return;
                };
                let Some((seq, digest)) = queue.pop_front() else {
                    map.remove(&key);
                    return;
                };
                if queue.is_empty() {
                    map.remove(&key);
                }
                if self.is_live(seq, &digest) {
                    self.forget(&digest);
                    return;
                }
            }
        }

        fn expire(&mut self, now_ms: u64) {
            while let Some(&(at, seq, digest)) = self.order.front() {
                if now_ms.saturating_sub(at) < SEEN_MS && self.order.len() <= 4 * SEEN_TOTAL {
                    break;
                }
                self.order.pop_front();
                if now_ms.saturating_sub(at) >= SEEN_MS && self.is_live(seq, &digest) {
                    self.forget(&digest);
                }
            }
        }

        pub fn insert(&mut self, digest: [u8; 16], addr: &[u8; 16], now_ms: u64) -> bool {
            self.expire(now_ms);
            if self.by_digest.contains_key(&digest) {
                return false;
            }
            let keys = AddressKeys::of(addr);
            if self.source_count.get(&keys.source).copied().unwrap_or(0) >= SEEN_PER_SOURCE {
                self.forget_oldest_in(true, keys.source);
            }
            if self.prefix_count.get(&keys.prefix).copied().unwrap_or(0) >= SEEN_PER_PREFIX {
                self.forget_oldest_in(false, keys.prefix);
            }
            if self.by_digest.len() >= SEEN_TOTAL
                && let Some((&fullest, _)) = self.prefix_count.iter().max_by_key(|&(k, n)| (*n, *k))
            {
                self.forget_oldest_in(false, fullest);
            }
            let seq = self.next_seq;
            self.next_seq += 1;
            self.by_digest.insert(digest, Seen { keys, seq });
            self.order.push_back((now_ms, seq, digest));
            self.per_source
                .entry(keys.source)
                .or_default()
                .push_back((seq, digest));
            self.per_prefix
                .entry(keys.prefix)
                .or_default()
                .push_back((seq, digest));
            *self.source_count.entry(keys.source).or_insert(0) += 1;
            *self.prefix_count.entry(keys.prefix).or_insert(0) += 1;
            true
        }
    }

    struct Entry {
        total: u8,
        first_ms: u64,
        seq: u64,
        keys: AddressKeys,
        parts: [Option<Vec<u8>>; 4],
    }

    #[derive(Default)]
    pub struct Reassembly {
        entries: HashMap<EntryKey, Entry>,
        next_seq: u64,
    }

    impl Reassembly {
        pub fn len(&self) -> usize {
            self.entries.len()
        }

        pub fn contains(&self, k: &EntryKey) -> bool {
            self.entries.contains_key(k)
        }

        fn evict_oldest(&mut self, filter: impl Fn(&Entry) -> bool) {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, e)| filter(e))
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }

        pub fn add(
            &mut self,
            key: EntryKey,
            total: u8,
            index: u8,
            data: &[u8],
            now_ms: u64,
        ) -> Option<Vec<u8>> {
            if !(2..=4).contains(&total) || index >= total {
                return None;
            }
            self.entries
                .retain(|_, e| now_ms.saturating_sub(e.first_ms) < ENTRY_MS);
            if !self.entries.contains_key(&key) {
                let keys = AddressKeys::of(&key.addr);
                let count =
                    |f: &dyn Fn(&Entry) -> bool| self.entries.values().filter(|e| f(e)).count();
                if count(&|e| e.keys.source == keys.source) >= ENTRIES_PER_SOURCE {
                    self.evict_oldest(|e| e.keys.source == keys.source);
                }
                let count =
                    |f: &dyn Fn(&Entry) -> bool| self.entries.values().filter(|e| f(e)).count();
                if count(&|e| e.keys.prefix == keys.prefix) >= ENTRIES_PER_PREFIX {
                    self.evict_oldest(|e| e.keys.prefix == keys.prefix);
                }
                if self.entries.len() >= ENTRIES_TOTAL {
                    self.evict_oldest(|_| true);
                }
                let seq = self.next_seq;
                self.next_seq += 1;
                self.entries.insert(
                    key,
                    Entry {
                        total,
                        first_ms: now_ms,
                        seq,
                        keys,
                        parts: [None, None, None, None],
                    },
                );
            }
            let entry = self.entries.get_mut(&key)?;
            if entry.total != total {
                return None;
            }
            let slot = &mut entry.parts[usize::from(index)];
            if slot.is_none() {
                *slot = Some(data.to_vec());
            }
            let n = usize::from(total);
            if entry.parts[..n].iter().any(Option::is_none) {
                return None;
            }
            let entry = self.entries.remove(&key)?;
            let mut whole = Vec::new();
            for part in entry.parts.into_iter().take(n).flatten() {
                whole.extend_from_slice(&part);
            }
            Some(whole)
        }
    }
}

/// 120,000 digests from 1,000 sources in 40 prefixes (IPv4 and IPv6): first 90,000 with
/// little time passing, so that the per-source, per-prefix and total caps are all
/// reached and passed; then 30,000 with minutes passing now and then, so that digests
/// expire. The seen-set and the reference agree on every insert's answer and size,
/// and, at checkpoints, on exactly which digests are remembered.
#[test]
fn the_seen_set_forgets_exactly_what_the_reference_forgets() {
    let mut rng = Rng(0x5EE5_0001);
    let mut new = SeenSet::new();
    let mut old = reference::SeenSet::default();
    let addrs: Vec<[u8; 16]> = (0..1_000u32)
        .map(|i| {
            let p = (i % 40) as u8;
            if p < 20 {
                v4(198, 18, p, 1 + (i / 40) as u8)
            } else {
                v6(u16::from(p), (i / 40) as u16, 1)
            }
        })
        .collect();
    let mut given: Vec<[u8; 16]> = Vec::new();
    let mut now = 0u64;
    let mut most = 0;
    for n in 0..120_000u32 {
        if n < 90_000 {
            now += u64::from(rng.below(100) == 0);
        } else if rng.below(1_000) == 0 {
            now += rng.below(120_000);
        }
        // Skewed: a few addresses send a quarter (so the per-source cap is reached).
        let a = if rng.below(4) == 0 {
            rng.below(30)
        } else {
            rng.below(1_000)
        } as usize;
        // Now and then a digest seen before (a replay).
        let d = if !given.is_empty() && rng.below(20) == 0 {
            given[rng.below(given.len() as u64) as usize]
        } else {
            digest(n)
        };
        given.push(d);
        assert_eq!(
            new.insert(d, &addrs[a], now),
            old.insert(d, &addrs[a], now),
            "insert {n}"
        );
        assert_eq!(new.len(), old.len(), "size after insert {n}");
        most = most.max(new.len());
        if n % 10_000 == 9_999 {
            for d in &given {
                assert_eq!(new.contains(d), old.contains(d), "after insert {n}");
            }
            println!(
                "seen-set agrees after {} inserts, {} remembered",
                n + 1,
                new.len()
            );
        }
    }
    assert_eq!(most, SEEN_TOTAL, "the run reached the total");
    assert!(new.len() < SEEN_TOTAL, "and digests expired after");
}

/// 30,000 fragments from 2,048 addresses in 512 /24s, in bursts at one instant (so the
/// table fills to 4,096) and with time moving on (so entries expire): the table and the
/// reference agree on every add's answer and size and, at checkpoints, on exactly
/// which entries are held.
#[test]
fn the_reassembly_table_erases_exactly_what_the_reference_erases() {
    let mut rng = Rng(0x5EE5_0002);
    let mut new = Reassembly::new();
    let mut old = reference::Reassembly::default();
    let mut keys: Vec<EntryKey> = Vec::new();
    let mut now = 0u64;
    let mut most = 0;
    for n in 0..30_000u32 {
        if rng.below(12_000) == 0 {
            now += rng.below(1_500);
        }
        let a = rng.below(2_048) as u32;
        let addr = v4(
            198,
            18 + (a / 1024) as u8,
            ((a / 4) % 256) as u8,
            1 + (a % 4) as u8,
        );
        let key = if !keys.is_empty() && rng.below(4) == 0 {
            keys[rng.below(keys.len() as u64) as usize]
        } else {
            EntryKey {
                addr,
                port: 4000 + (rng.below(2) as u16),
                frag_id: rng.below(8) as u32,
                msg_id: n,
            }
        };
        keys.push(key);
        let total = 2 + rng.below(3) as u8;
        let index = rng.below(u64::from(total) + 1) as u8;
        let data = [n as u8; 9];
        assert_eq!(
            new.add(key, total, index, &data, now),
            old.add(key, total, index, &data, now),
            "add {n}"
        );
        assert_eq!(new.len(), old.len(), "size after add {n}");
        most = most.max(new.len());
        if n % 5_000 == 4_999 {
            for k in &keys {
                assert_eq!(new.contains(k), old.contains(k), "after add {n}");
            }
            println!("reassembly agrees after {} adds, {} held", n + 1, new.len());
        }
    }
    assert_eq!(most, ENTRIES_TOTAL, "the run reached the total");
}
