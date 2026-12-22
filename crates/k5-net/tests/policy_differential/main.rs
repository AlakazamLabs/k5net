//! Policy §7 and AB6: §3.1's form check as a differential target. The daemon's parser
//! (`k5net_daemon::policy::form::parse`) and the reference's (`tools/k5p-ref`,
//! `k5pref.policy.engine.Machine.form`, driven by `ref_form.py` beside this file) are
//! given the same inputs, and must agree on pass or drop and on the reason.
//!
//! The inputs: every packet of `vectors/policy/`, then mutations of them drawn from a
//! fixed seed (bytes flipped or set, the packet cut short or lengthened, the version,
//! header length, total or payload length, protocol and next header set at random, an
//! extension header put in), then random bytes; each judged at member B of §8's world on
//! its session with A, in and out. Each disagreement is printed with its bytes, and any
//! fails the test.
//!
//! **One order is not settled by the spec**: an outgoing packet
//! whose source is not this machine's AND whose destination is not the peer's fails step 2
//! both ways; the daemon names "bad source" (it checks the source first, as step 2 lists
//! it), the reference "bad destination" (it checks the peer's end first). For exactly
//! that case, with both addresses checked wrong from the packet's bytes here, the two
//! reasons are taken as one verdict, and counted and printed apart.
//!
//! Needs `python3` (the reference is Python): its absence fails the test, never skips it.

use std::io::Write;
use std::process::{Command, Stdio};

use k5net_daemon::policy::form::{self, Addrs, Dir, Drop};

/// How many mutated and random inputs, beside the files' own packets.
const MUTATED: usize = 20_000;
const RANDOM: usize = 2_000;

fn root() -> String {
    format!("{}/../..", env!("CARGO_MANIFEST_DIR"))
}

/// B's view of its session with A in §8's world.
const B_AT_A: Addrs = Addrs {
    peer_v4: [10, 0, 0, 90],
    peer_v6: [0x20, 0x01, 0, 2, 0, 0, 0, 0x0a, 0, 0, 0, 0, 0, 0, 0, 1],
    my_v4: [10, 0, 0, 10],
    my_v6: [0x20, 0x01, 0, 2, 0, 0, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 1],
};

/// The reference's reason for each of the daemon's drops: its exact text, or its start.
fn reference_reason(d: Drop) -> &'static [&'static str] {
    match d {
        Drop::Truncated => &["form: truncated header", "form: empty"],
        Drop::Version => &["form: version"],
        Drop::V4HeaderLength => &["form: IPv4 header length not 20"],
        Drop::V4TotalLength => &["form: total length"],
        Drop::V6PayloadLength => &["form: payload length"],
        Drop::BadSource => &["bad source"],
        Drop::BadDestination => &["bad destination"],
        Drop::RoutingHeader => &["form: a routing header"],
        Drop::TooManyHeaders => &["form: more than 8 extension headers"],
        Drop::HopByHopNotFirst => &["form: hop-by-hop not first"],
        Drop::TwoFragmentHeaders => &["form: two fragment headers"],
        Drop::HeaderTruncated => &["form: an extension header runs past the payload"],
        Drop::NotCarried => &["not a carried protocol"],
        Drop::FirstFragmentShort => &["form: a first fragment that does not hold the headers"],
        Drop::UpperShort => &["form: upper header too short"],
        Drop::IcmpType => &["form: ICMP type"],
    }
}

/// Whether an outgoing packet's source is not B's and its destination not A's (both of
/// step 2's checks fail), read from its bytes.
fn both_addresses_wrong(p: &[u8]) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => p[12..16] != B_AT_A.my_v4 && p[16..20] != B_AT_A.peer_v4,
        Some(6) if p.len() >= 40 => {
            p[8..16] != B_AT_A.my_v6[..8] && p[24..32] != B_AT_A.peer_v6[..8]
        }
        _ => false,
    }
}

fn agrees(ours: &Result<form::Packet, Drop>, theirs: &str) -> bool {
    match ours {
        Ok(_) => theirs == "pass",
        Err(d) => reference_reason(*d).iter().any(|r| theirs.starts_with(r)),
    }
}

/// A small fixed-seed generator (xorshift64*): the inputs are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// Every packet of `vectors/policy/`: the hex of each `"packet"` member.
fn file_packets() -> Vec<Vec<u8>> {
    let dir = format!("{}/vectors/policy", root());
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for path in names {
        let text = std::fs::read_to_string(&path).unwrap();
        for part in text.split("\"packet\": \"").skip(1) {
            let hexed = &part[..part.find('"').unwrap()];
            if let Some(b) = unhex(hexed) {
                out.push(b);
            }
        }
    }
    out
}

/// Hex to bytes; `None` for anything that is not an even run of hex digits.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// One mutation of `seed`.
fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut p = seed.to_vec();
    for _ in 0..1 + r.below(3) {
        let n = p.len().max(1);
        match r.below(9) {
            0 if !p.is_empty() => {
                let i = r.below(n);
                p[i] ^= 1 << r.below(8);
            }
            1 if !p.is_empty() => {
                let i = r.below(n);
                p[i] = r.byte();
            }
            2 => p.truncate(r.below(n + 1)),
            3 => p.extend((0..r.below(64)).map(|_| r.byte())),
            // The version and header length byte, the lengths, the protocol or next header.
            4 if !p.is_empty() => p[0] = r.byte(),
            5 if p.len() >= 6 => {
                let (i, v) = (2 + 2 * r.below(2), r.byte());
                p[i] = v;
            }
            6 if p.len() >= 10 => {
                let i = if p[0] >> 4 == 6 { 6 } else { 9 };
                p[i] = [0u8, 1, 4, 6, 17, 41, 43, 44, 47, 50, 58, 60, 132][r.below(13)];
            }
            // An extension header (IPv6) put in after the fixed header.
            7 if p.len() >= 40 && p[0] >> 4 == 6 => {
                let kind = [0u8, 43, 44, 60][r.below(4)];
                let ext = [p[6], 0, 0, 0, 0, 0, 0, 0];
                p[6] = kind;
                p.splice(40..40, ext);
                let plen = u16::from_be_bytes([p[4], p[5]]).wrapping_add(8);
                p[4..6].copy_from_slice(&plen.to_be_bytes());
            }
            _ => {}
        }
    }
    p
}

#[test]
fn the_daemons_form_check_and_the_references_agree() {
    let seeds = file_packets();
    assert!(seeds.len() >= 50, "the files' packets: {}", seeds.len());
    let mut r = Rng(0x6B35_6E65_7450_6F6C);
    let mut inputs: Vec<Vec<u8>> = seeds.clone();
    for _ in 0..MUTATED {
        let s = &seeds[r.below(seeds.len())];
        inputs.push(mutate(&mut r, s));
    }
    for _ in 0..RANDOM {
        let n = r.below(120);
        inputs.push((0..n).map(|_| r.byte()).collect());
    }
    let cases: Vec<(Dir, &Vec<u8>)> = inputs
        .iter()
        .flat_map(|p| [(Dir::In, p), (Dir::Out, p)])
        .collect();
    let mut child = Command::new("python3")
        .args(["-B", "crates/k5-net/tests/policy_differential/ref_form.py"])
        .current_dir(root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3, which runs the reference");
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut text = String::new();
        for (dir, p) in &cases {
            let d = if *dir == Dir::In { "in" } else { "out" };
            let h = if p.is_empty() {
                "00".to_string()
            } else {
                k5net_daemon::hex::encode(p)
            };
            text.push_str(&format!("{d} {h}\n"));
        }
        stdin.write_all(text.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "the reference's driver failed");
    let theirs: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(theirs.len(), cases.len(), "one answer for each input");
    let mut apart = Vec::new();
    let mut classes: std::collections::BTreeMap<String, usize> = Default::default();
    let (mut passed, mut dropped, mut unsettled) = (0, 0, 0);
    for ((dir, p), t) in cases.iter().zip(&theirs) {
        let input: &[u8] = if p.is_empty() { &[0] } else { p };
        let ours = form::parse(input, *dir, &B_AT_A);
        if ours.is_ok() {
            passed += 1;
        } else {
            dropped += 1;
        }
        let order = *dir == Dir::Out
            && matches!(ours, Err(Drop::BadSource))
            && t == "bad destination"
            && both_addresses_wrong(input);
        if order {
            unsettled += 1;
        } else if !agrees(&ours, t) {
            let d = ours.as_ref().map(|_| "pass").map_err(|d| d.name());
            *classes
                .entry(format!("{dir:?}: daemon {d:?}, reference {t:?}"))
                .or_default() += 1;
            apart.push(format!(
                "{dir:?} {}: daemon {:?}, reference {t:?}",
                k5net_daemon::hex::encode(input),
                ours.as_ref().map(|_| "pass").map_err(|d| d.name())
            ));
        }
    }
    println!(
        "DIFFERENTIAL {} inputs ({} of the files', {MUTATED} mutated, {RANDOM} random), both directions: {passed} passed, {dropped} dropped, {unsettled} in step 2's unsettled order, {} apart",
        inputs.len(),
        seeds.len(),
        apart.len()
    );
    for (class, n) in &classes {
        println!("APART {n} {class}");
    }
    assert!(passed > 100 && dropped > 100, "both verdicts are reached");
    assert!(
        apart.is_empty(),
        "{} disagreements; the first:\n{}",
        apart.len(),
        apart
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
