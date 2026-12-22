//! **The reproduction of a k5-p question**,
//! with two bare k5-p endpoints and no daemon: a member and a hub at one address; the
//! hub's process restarts (a new endpoint with the same keys at the same address); the
//! member sends a control frame every 2 s on its session with it.
//!
//! - **Path not marked small:** `DEAD_AFTER` (15 s after the first frame nothing
//!   answered) starts a handshake whose whole INIT carries a `mac2` under the old
//!   process's cookie; the new process answers it with a cookie reply (K5P §4.6), and a
//!   session follows within a second.
//! - **Path marked small** (`small_path`, K5P §4.8): until K5P draft 48 the handshake went
//!   as INIT fragments whose `fmac` was keyed by the cookie the member held, from the old
//!   process; the new process dropped each one (§4.8 step 2) and answered nothing, and the
//!   member kept that cookie for 120 s from its receipt (§4.6): 143 s to a session (job
//!   29). **Draft 48 (fixed):** the initiator forgets its cookie when `DEAD_AFTER`
//!   fires, so the first attempt after it starts with a cookie request, and a session
//!   follows within 30 s of the restart, as on a path not marked small.

use std::collections::VecDeque;

use k5p::endpoint::*;
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::initiator::NO_TARGET;
use k5p::keys::Secret;
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::session::{Kind, Slot};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
/// When the hub's process restarts.
const RESTART: u64 = 10_000;

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, 0, 1]);
    Source { addr, port: 4000 }
}

/// Entropy that never repeats and is not random; `salt` keeps two machines apart.
struct Counting {
    n: u32,
    salt: u8,
}

impl Counting {
    fn bytes<const N: usize>(&mut self, salt: u8) -> [u8; N] {
        self.n += 1;
        let mut out = [salt ^ self.salt; N];
        out[4..8].copy_from_slice(&self.n.to_le_bytes());
        out
    }
}

impl Entropy for Counting {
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
        (
            Zeroizing::new(self.bytes(0xE8)),
            Zeroizing::new(self.bytes(0xE9)),
        )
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

const MEMBER: Who = Who {
    peer_id: [0xA1; 16],
    secret: [0x01; 32],
    kem_seed: [0x06; 64],
};
const HUB: Who = Who {
    peer_id: [0xB2; 16],
    secret: [0x02; 32],
    kem_seed: [0x07; 64],
};

fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
}

fn endpoint(w: &Who, hub: bool, entropy: &mut dyn Entropy) -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), OpenGate, entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

/// The hub as a process: a new one has no state but its keys.
fn hub_process(entropy: &mut Counting) -> Endpoint<OpenGate> {
    let mut h = endpoint(&HUB, true, entropy);
    h.set_member(member(&MEMBER), KeyStore::default());
    h
}

fn kind(b: &[u8]) -> &'static str {
    match b[0] {
        0x01 => "INIT",
        0x02 => "RESP",
        0x03 => "COOKIE-REPLY",
        0x04 => "CONF",
        0x05 => "FRAGMENT",
        0x06 => "TRANSPORT",
        0x07 => "COOKIE-REQUEST",
        _ => "?",
    }
}

/// The two machines and what each has yet to send; every datagram arrives.
struct World {
    a: Endpoint<OpenGate>,
    h: Endpoint<OpenGate>,
    ae: Counting,
    he: Counting,
    a_out: VecDeque<Vec<u8>>,
    h_out: VecDeque<Vec<u8>>,
    /// Every handshake datagram after the restart: (ms after it, from, kind, length).
    log: Vec<(u64, char, &'static str, usize)>,
}

impl World {
    fn deliver(&mut self, now: u64) {
        let mut rounds = 0;
        while !self.a_out.is_empty() || !self.h_out.is_empty() {
            if let Some(b) = self.a_out.pop_front() {
                self.note(now, 'A', &b);
                let o = self.h.datagram_in(&P, &b, source(), now, &mut self.he);
                self.h_out.extend(o.send.into_iter().map(|d| d.bytes));
            }
            if let Some(b) = self.h_out.pop_front() {
                self.note(now, 'H', &b);
                let o = self.a.datagram_in(&P, &b, source(), now, &mut self.ae);
                self.a_out.extend(o.send.into_iter().map(|d| d.bytes));
            }
            rounds += 1;
            assert!(rounds < 1_000, "the two endpoints never stop talking");
        }
    }

    fn note(&mut self, now: u64, from: char, b: &[u8]) {
        if now >= RESTART && b[0] != 0x06 {
            self.log.push((now - RESTART, from, kind(b), b.len()));
        }
    }

    fn tick(&mut self, now: u64) {
        let o = self.a.tick(&P, now, &mut self.ae);
        self.a_out.extend(o.send.into_iter().map(|d| d.bytes));
        let o = self.h.tick(&P, now, &mut self.he);
        self.h_out.extend(o.send.into_iter().map(|d| d.bytes));
        self.deliver(now);
    }
}

/// When the restarted hub first holds a session with the member, in ms after its
/// restart, if within `limit_ms`; and the handshake datagrams sent after the restart.
fn hub_restart(small: bool, limit_ms: u64) -> (Option<u64>, World) {
    let mut ae = Counting { n: 0, salt: 0x10 };
    let mut he = Counting { n: 0, salt: 0x20 };
    let mut a = endpoint(&MEMBER, false, &mut ae);
    let h = hub_process(&mut he);
    a.set_member(member(&HUB).hub(true), KeyStore::default());
    if small {
        // The mark is for the address handshakes go to: this world names none, so it is
        // K5P's first (`NO_TARGET`).
        assert!(a.set_small_path(&HUB.peer_id, &NO_TARGET, true, 0));
    }
    let mut w = World {
        a,
        h,
        ae,
        he,
        a_out: VecDeque::new(),
        h_out: VecDeque::new(),
        log: Vec::new(),
    };
    // First contact at 0: the member gets its cookie then (on the small path).
    let mut out = Output::default();
    w.a.connect(&P, &HUB.peer_id, 0, &mut w.ae, &mut out)
        .expect("the member starts");
    w.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    w.deliver(0);
    for now in (0..RESTART).step_by(100) {
        w.tick(now);
    }
    assert!(
        matches!(
            w.a.session(&HUB.peer_id, Slot::Current),
            Some((_, Kind::Normal))
        ),
        "a normal session with the hub before its restart"
    );
    w.h = hub_process(&mut w.he);
    let mut came = None;
    for now in (RESTART..=RESTART + limit_ms).step_by(100) {
        if now % 2_000 == 0 {
            let mut out = Output::default();
            w.a.send_control(
                &P,
                &HUB.peer_id,
                &ControlOut {
                    ctype: 0x38,
                    body: b"open",
                },
                now,
                &mut w.ae,
                &mut out,
            )
            .expect("sealed on the member's session with the hub");
            w.a_out.extend(out.send.into_iter().map(|d| d.bytes));
        }
        w.tick(now);
        if w.h.session(&MEMBER.peer_id, Slot::Current).is_some() {
            came = Some(now - RESTART);
            break;
        }
    }
    eprintln!(
        "small={small}: a session at the hub {came:?} ms after its restart; the hub's \
         counters {:?}; handshake datagrams after the restart (ms, from, kind, bytes): {:?}",
        w.h.counters(),
        w.log
    );
    (came, w)
}

#[test]
fn q_p_9_a_hub_restart_on_a_path_not_marked_small_costs_one_handshake() {
    let (came, w) = hub_restart(false, 200_000);
    let came = came.expect("a session with the restarted hub");
    assert!(came <= 30_000, "{came} ms after the restart");
    assert!(
        w.log
            .iter()
            .any(|(t, f, k, _)| *t >= 15_000 && *f == 'A' && *k == "INIT"),
        "DEAD_AFTER's whole INIT"
    );
}

/// Fixed in K5P draft 48: on a small path too, `DEAD_AFTER`'s attempt (15 s after
/// the first unanswered frame) starts with a cookie request, not with fragments under the
/// old process's cookie, and a session follows within 30 s of the restart.
#[test]
fn q_p_9_a_hub_restart_on_a_small_path_costs_one_handshake() {
    let (came, w) = hub_restart(true, 200_000);
    let came = came.expect("a session with the restarted hub");
    let first = w
        .log
        .iter()
        .find(|(_, f, _, _)| *f == 'A')
        .expect("a handshake datagram from the member after the restart");
    assert_eq!(
        (first.0, first.2),
        (15_000, "COOKIE-REQUEST"),
        "DEAD_AFTER's attempt starts with a cookie request: {:?}",
        w.log
    );
    assert!(came <= 30_000, "{came} ms after the restart");
}
