//! The real lane against the explicit-state checker (`model/checker/lane_check.py`).
//!
//! The checker explores every reachable state of one lane's key update at small bounds,
//! checks its properties on every transition, and writes walks that between them take
//! every transition once, each delivery with what the checker says the receiver then
//! is. This test puts the same events through a real [`SendLane`] and [`RecvLane`] and
//! compares, delivery by delivery: the outcome, the receiver's phase, whether it holds
//! a previous key, the highest counter accepted, the forward budget's tokens, and that
//! delivery's AEAD attempts and tag failures (§7; N26).
//!
//! The walks are generated, not committed. `scripts/check.sh` runs the checker and then
//! this test with `K5P_LANE_WALKS` naming the file. Without that variable the test
//! fails: it never passes by not running.
//!
//! It is compiled only with the `test-hooks` feature, like the gate's, so that a plain
//! `cargo test` (which has no walks file) does not start it.
#![cfg(feature = "test-hooks")]

use std::io::{BufRead, BufReader};

use k5p::keys::Secret;
use k5p::lane::{RecvDrop, RecvLane, SendLane};
use k5p::wire::{Class, Transport};
use k5p_crypto::{AeadAlg, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const ALG: AeadAlg = AeadAlg::ChaCha20Poly1305;

fn secret() -> Secret {
    Zeroizing::new([0x51; 32])
}

/// A packet the sender did not make: a well-formed transport packet with this phase
/// byte and counter, and 32 bytes after the header that no key sealed.
fn forged(phase: u8, counter: u64) -> Vec<u8> {
    let mut p = vec![0x06, 0x00, 0x01, phase, 0x0d, 0x0c, 0x0b, 0x0a];
    p.extend_from_slice(&counter.to_le_bytes());
    p.extend_from_slice(&[0xF0; 32]);
    p
}

#[test]
fn the_real_lane_agrees_with_the_checker_on_every_transition() {
    let path = std::env::var("K5P_LANE_WALKS").expect(
        "K5P_LANE_WALKS must name the walks file written by model/checker/lane_check.py --walks",
    );
    let file = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (mut walks, mut steps, mut deliveries, mut configs) = (0u64, 0u64, 0u64, 0u32);
    for (line_no, line) in BufReader::new(file).lines().enumerate() {
        let line = line.expect("a line");
        if line.starts_with("# config ") {
            configs += 1;
            continue;
        }
        walks += 1;
        let mut tx = SendLane::new(&P, ALG, 1, secret(), 0).expect("a lane");
        let mut rx = RecvLane::new(&P, ALG, secret(), 0).expect("a lane");
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let mut now = 0u64;
        for (at, token) in line.split(' ').enumerate() {
            steps += 1;
            let here = || format!("line {}, event {at}: {token}", line_no + 1);
            match token {
                // The sender is always asked at time 0, so only `advance` moves its phase.
                "S" => {
                    sent.push(
                        tx.seal(&P, Class::Ip, false, 0x0a0b_0c0d, &[0u8; 16], 0)
                            .expect("a packet"),
                    );
                    continue;
                }
                "A" => {
                    tx.advance(&P).expect("a phase below the limit");
                    continue;
                }
                "W" => {
                    now += 3_000;
                    continue;
                }
                "T" => {
                    now += 1_000;
                    continue;
                }
                _ => {}
            }
            deliveries += 1;
            let mut parts = token.split('/');
            let ev = parts.next().expect("the event");
            let want: Vec<&str> = parts.collect();
            assert_eq!(want.len(), 7, "{}", here());
            let packet = if let Some(i) = ev.strip_prefix('D') {
                sent[i.parse::<usize>().expect("an index")].clone()
            } else if let Some(rest) = ev.strip_prefix('G') {
                // A forgery that reuses a packet's counter: that packet's header with
                // this phase byte, and a body no key sealed.
                let (q, i) = rest.split_once('.').expect("G<q>.<i>");
                let q = q.parse::<i16>().expect("a number") - 2;
                let original = &sent[i.parse::<usize>().expect("an index")];
                let counter = u64::from_le_bytes(original[8..16].try_into().expect("8 bytes"));
                forged((i16::from(rx.phase()) + q) as u8, counter)
            } else {
                let b = ev.as_bytes();
                assert!(b[0] == b'F' && b.len() == 3, "{}", here());
                let q = i16::from(b[1] - b'0') - 2;
                let phase = (i16::from(rx.phase()) + q) as u8;
                let counter = match b[2] {
                    b'a' => 1_000_000 + steps,
                    _ => rx
                        .highest()
                        .expect("the checker offers this only after a packet was accepted"),
                };
                forged(phase, counter)
            };
            let t = Transport::parse(&packet).expect("a transport packet");
            let (attempts_before, failures_before) = (rx.aead_attempts(), rx.tag_failures());
            let outcome = match rx.open(&P, &t.header, t.aad, t.sealed, now) {
                Ok(_) => "ok",
                Err(RecvDrop::Phase) => "P",
                Err(RecvDrop::Stale) => "S",
                Err(RecvDrop::Budget) => "B",
                Err(RecvDrop::Auth) => "A",
                Err(RecvDrop::Replay) => "R",
                Err(RecvDrop::Crypto) => "crypto",
            };
            let got = [
                outcome.to_string(),
                rx.phase().to_string(),
                u8::from(rx.has_previous_key()).to_string(),
                rx.highest().map_or("-".to_string(), |h| h.to_string()),
                rx.forward_tokens(now).to_string(),
                (rx.aead_attempts() - attempts_before).to_string(),
                (rx.tag_failures() - failures_before).to_string(),
            ];
            assert_eq!(
                got.iter().map(String::as_str).collect::<Vec<_>>(),
                want,
                "{}",
                here()
            );
        }
    }
    assert!(
        configs >= 2 && deliveries > 50_000,
        "the walks file is too small: {configs} configurations, {walks} walks, {deliveries} deliveries"
    );
    println!(
        "lane against checker: {configs} configurations, {walks} walks, {steps} events, {deliveries} deliveries, all agree"
    );
}
