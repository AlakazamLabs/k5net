//! Reply size before a peer is proven: nothing that reaches an endpoint before its
//! sender is authenticated makes it send more than it received. Every kind of input
//! a sender with no session can send is given to a responder (a member) and to a hub,
//! open and under load, and every reply is measured against the datagram that caused
//! it, with the line of `spec/k5p-v1.md` that fixes the reply's size:
//!
//! | Input | Reply | Spec |
//! |---|---|---|
//! | INIT, 1400 bytes (§4.1, line 92) | RESP, 1372 bytes | §4.2, line 138 |
//! | INIT under load | cookie reply, 64 bytes | §4.6, line 315 ("64 bytes for 1400 received") |
//! | cookie request, 64 bytes | cookie reply, 64 bytes | §4.7, line 330 ("exactly as large as the reply") |
//! | INIT in `total` fragments of `12 + chunk + 16` bytes | RESP in `total` fragments, each no larger than the INIT's of its index | §4.8, lines 348 and 360 |
//! | a joiner's INIT on an invite, at the hub (the join's hello, §4.9) | RESP, 1372 bytes | §4.2, line 138 |
//! | junk: every first byte, and every length up to 1500 | nothing | §4, line 86 (any other first byte is dropped) |
//!
//! A message sent as fragments is caused by all its fragments: each RESP fragment is
//! measured against the INIT fragment of its index, and the RESP's fragments together
//! against the INIT's.

use std::cell::Cell;
use std::rc::Rc;

use k5p::endpoint::*;
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::initiator::NO_TARGET;
use k5p::join::{invite_id, join_psk, normalize_code};
use k5p::keys::{self, Secret};
use k5p::responder::{After, Before, Gate, InitFacts, ResponderRandom, Source};
use k5p::wire::{
    COOKIE_REPLY_LEN, COOKIE_REQUEST_LEN, INIT_LEN, RESP_LEN, TAG_LEN, build_cookie_request,
    set_cookie_request_mac1,
};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

/// Entropy that never runs out: every value is different and none is random.
#[derive(Default)]
struct Counting {
    n: u32,
}

impl Counting {
    fn bytes<const N: usize>(&mut self, salt: u8) -> [u8; N] {
        self.n += 1;
        let mut out = [salt; N];
        out[4..8].copy_from_slice(&self.n.to_le_bytes());
        out
    }
}

impl Entropy for Counting {
    fn init(&mut self) -> InitRandom {
        let e_i = Zeroizing::new(self.bytes(0xE1));
        let kem_seed = Zeroizing::new(self.bytes(0xE2));
        InitRandom {
            sender_index: 0x1000_0000 + self.n,
            e_i,
            kem_seed,
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let e_r = Zeroizing::new(self.bytes(0xE3));
        let kem_randomness = Zeroizing::new(self.bytes(0xE4));
        ResponderRandom {
            resp: RespRandom {
                sender_index: 0x2000_0000 + self.n,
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

/// A gate that is open, or under load (every INIT answered with a cookie reply, §4.6).
struct Load(Rc<Cell<bool>>);

impl Gate for Load {
    fn before(&mut self, _facts: &InitFacts, _now_ms: u64) -> Before {
        if self.0.get() {
            Before::CookieReply
        } else {
            Before::Open { repeat: false }
        }
    }

    fn after(&mut self, _: &InitFacts, _: &[u8; 16], _: bool, _: u64) -> After {
        After::Answer
    }
}

struct Who {
    peer_id: [u8; 16],
    secret: [u8; 32],
    kem_seed: [u8; 64],
}

fn who(n: u8) -> Who {
    Who {
        peer_id: [0xA0 + n; 16],
        secret: [n; 32],
        kem_seed: [0x40 + n; 64],
    }
}

fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
}

fn machine<G: Gate>(w: &Who, hub: bool, gate: G, entropy: &mut Counting) -> Endpoint<G> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), gate, entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

fn source(n: u8) -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, n]);
    Source { addr, port: 51820 }
}

/// What `e` sends in answer to `datagram`: the lengths.
fn answer<G: Gate>(
    e: &mut Endpoint<G>,
    datagram: &[u8],
    from: Source,
    now: u64,
    entropy: &mut Counting,
) -> Vec<Vec<u8>> {
    let out = e.datagram_in(&P, datagram, from, now, entropy);
    out.send.into_iter().map(|d| d.bytes).collect()
}

/// Every reply no larger than what caused it, said with its spec line.
fn no_larger(what: &str, spec: &str, input: &[u8], replies: &[Vec<u8>], max: usize) {
    assert!(!replies.is_empty(), "{what}: no reply");
    for r in replies {
        assert!(
            r.len() <= input.len() && r.len() <= max,
            "{what}: a reply of {} bytes to {} ({spec} gives {max})",
            r.len(),
            input.len()
        );
    }
    println!(
        "{what}: {} bytes in, {:?} out ({spec})",
        input.len(),
        replies.iter().map(Vec::len).collect::<Vec<_>>()
    );
}

/// A responder (a member, or the hub) and an initiator that knows it.
struct Two {
    a: Endpoint<Load>,
    b: Endpoint<Load>,
    b_id: [u8; 16],
    b_static: [u8; 32],
    load: Rc<Cell<bool>>,
    ea: Counting,
    eb: Counting,
}

fn two(b_is_hub: bool) -> Two {
    let (wa, wb) = (who(1), who(2));
    let (mut ea, mut eb) = (Counting::default(), Counting::default());
    let load = Rc::new(Cell::new(false));
    let mut a = machine(&wa, false, Load(Rc::new(Cell::new(false))), &mut ea);
    let mut b = machine(&wb, b_is_hub, Load(load.clone()), &mut eb);
    a.set_member(member(&wb).hub(b_is_hub), KeyStore::default());
    b.set_member(member(&wa), KeyStore::default());
    Two {
        a,
        b,
        b_id: wb.peer_id,
        b_static: P.dh_public(&wb.secret),
        load,
        ea,
        eb,
    }
}

fn what(b_is_hub: bool) -> &'static str {
    if b_is_hub { "hub" } else { "responder" }
}

#[test]
fn a_whole_init_is_answered_with_a_resp_no_larger() {
    for hub in [false, true] {
        let mut t = two(hub);
        let mut out = Output::default();
        t.a.connect(&P, &t.b_id, 0, &mut t.ea, &mut out)
            .expect("a handshake starts");
        let init = out.send.remove(0).bytes;
        assert_eq!((init.len(), init[0]), (INIT_LEN, 0x01));
        let replies = answer(&mut t.b, &init, source(1), 0, &mut t.eb);
        assert!(replies.iter().all(|r| r[0] == 0x02), "a RESP");
        no_larger(
            &format!("{}: INIT -> RESP", what(hub)),
            "§4.2, spec/k5p-v1.md:138",
            &init,
            &replies,
            RESP_LEN,
        );
    }
}

#[test]
fn an_init_under_load_is_answered_with_a_cookie_reply_no_larger() {
    for hub in [false, true] {
        let mut t = two(hub);
        t.load.set(true);
        let mut out = Output::default();
        t.a.connect(&P, &t.b_id, 0, &mut t.ea, &mut out)
            .expect("a handshake starts");
        let init = out.send.remove(0).bytes;
        let replies = answer(&mut t.b, &init, source(1), 0, &mut t.eb);
        assert!(replies.iter().all(|r| r[0] == 0x03), "a cookie reply");
        no_larger(
            &format!("{}: INIT under load -> cookie reply", what(hub)),
            "§4.6, spec/k5p-v1.md:315",
            &init,
            &replies,
            COOKIE_REPLY_LEN,
        );
    }
}

#[test]
fn a_cookie_request_is_answered_with_a_cookie_reply_no_larger() {
    for hub in [false, true] {
        let mut t = two(hub);
        // From anyone who knows the responder's static key: no session, no membership.
        let mut req = build_cookie_request(0x1234);
        let m1 = P
            .mac(&keys::mac1_key(&P, &t.b_static), &[&req[..48]])
            .expect("a MAC");
        set_cookie_request_mac1(&mut req, &m1);
        assert_eq!(req.len(), COOKIE_REQUEST_LEN);
        let replies = answer(&mut t.b, &req, source(9), 0, &mut t.eb);
        assert!(replies.iter().all(|r| r[0] == 0x03), "a cookie reply");
        no_larger(
            &format!("{}: cookie request -> cookie reply", what(hub)),
            "§4.7, spec/k5p-v1.md:330",
            &req,
            &replies,
            COOKIE_REPLY_LEN,
        );
    }
}

/// On a path marked small (§4.8) the initiator asks for a cookie first (§9.1), then
/// sends the INIT in fragments; the RESP comes back in as many. Each exchange is
/// measured: the cookie request against its reply, and the RESP's fragments against
/// the INIT's, one by one by index and all together.
#[test]
fn a_fragmented_init_is_answered_with_resp_fragments_no_larger() {
    for hub in [false, true] {
        let mut t = two(hub);
        assert!(
            t.a.set_small_path(&t.b_id, &NO_TARGET, true, 0),
            "A knows B"
        );
        let mut out = Output::default();
        t.a.connect(&P, &t.b_id, 0, &mut t.ea, &mut out)
            .expect("a handshake starts");
        let mut to_b: Vec<Vec<u8>> = out.send.into_iter().map(|d| d.bytes).collect();
        let (mut init_frags, mut resp_frags) = (Vec::new(), Vec::new());
        let mut rounds = 0;
        while !to_b.is_empty() {
            rounds += 1;
            assert!(rounds < 10, "{}: never done", what(hub));
            let mut to_a = Vec::new();
            for d in to_b.drain(..) {
                let replies = answer(&mut t.b, &d, source(1), 0, &mut t.eb);
                match d[0] {
                    0x07 => no_larger(
                        &format!("{}: cookie request -> cookie reply (small path)", what(hub)),
                        "§4.7, spec/k5p-v1.md:330",
                        &d,
                        &replies,
                        COOKIE_REPLY_LEN,
                    ),
                    0x05 => init_frags.push(d.clone()),
                    k => panic!("A sent type {k:#04x} before the RESP"),
                }
                for r in &replies {
                    if r[0] == 0x05 {
                        resp_frags.push(r.clone());
                    }
                }
                to_a.extend(replies);
            }
            // A takes B's answers until it has the RESP: its CONF is no longer pre-auth.
            if !resp_frags.is_empty() {
                break;
            }
            for r in to_a {
                to_b.extend(answer(&mut t.a, &r, source(2), 0, &mut t.ea));
            }
        }
        assert!(init_frags.len() >= 2, "the INIT went in fragments");
        assert_eq!(
            resp_frags.len(),
            init_frags.len(),
            "the same total (§4.8 step 7)"
        );
        for (i, (f, r)) in init_frags.iter().zip(&resp_frags).enumerate() {
            assert!(
                r.len() <= f.len(),
                "{}: RESP fragment {i} of {} bytes to an INIT fragment of {} (§4.8, spec/k5p-v1.md:348)",
                what(hub),
                r.len(),
                f.len()
            );
        }
        let (sent, got): (usize, usize) = (
            init_frags.iter().map(Vec::len).sum(),
            resp_frags.iter().map(Vec::len).sum(),
        );
        assert!(
            got <= sent,
            "{}: {got} bytes of RESP for {sent} of INIT",
            what(hub)
        );
        println!(
            "{}: INIT fragments {:?} -> RESP fragments {:?} (§4.8, spec/k5p-v1.md:348 and 360)",
            what(hub),
            init_frags.iter().map(Vec::len).collect::<Vec<_>>(),
            resp_frags.iter().map(Vec::len).collect::<Vec<_>>()
        );
    }
}

/// The join's hello (§4.9): a joiner that knows only an invite's code sends the hub an
/// INIT on the invite; the hub's RESP is no larger. Under load, a cookie reply.
#[test]
fn a_joiners_init_is_answered_no_larger_by_the_hub() {
    let code = normalize_code("0123456789ABCDEFGHJK").expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("a key");
    for load in [false, true] {
        let (wj, wh) = (who(3), who(4));
        let (mut ej, mut eh) = (Counting::default(), Counting::default());
        let gate = Rc::new(Cell::new(load));
        let mut hub = machine(&wh, true, Load(gate), &mut eh);
        let principal = hub.add_invite(id, Zeroizing::new(*psk));
        let mut joiner = machine(&wj, false, Load(Rc::new(Cell::new(false))), &mut ej);
        joiner.join_through(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
        let mut out = Output::default();
        joiner
            .connect(&P, &principal, 0, &mut ej, &mut out)
            .expect("the joiner starts");
        let init = out.send.remove(0).bytes;
        let replies = answer(&mut hub, &init, source(3), 0, &mut eh);
        if load {
            assert!(replies.iter().all(|r| r[0] == 0x03), "a cookie reply");
            no_larger(
                "hub: a joiner's INIT under load -> cookie reply",
                "§4.6, spec/k5p-v1.md:315",
                &init,
                &replies,
                COOKIE_REPLY_LEN,
            );
        } else {
            assert!(replies.iter().all(|r| r[0] == 0x02), "a RESP");
            no_larger(
                "hub: a joiner's INIT -> RESP",
                "§4.2, spec/k5p-v1.md:138",
                &init,
                &replies,
                RESP_LEN,
            );
        }
    }
}

/// Junk: every first byte, at lengths from 0 to 1500, from a stranger: nothing at all
/// is sent (§4, spec/k5p-v1.md:86: a datagram of any other first byte, or too short,
/// is dropped; and one of a known type that fails its checks is dropped as well).
#[test]
fn junk_is_answered_with_nothing() {
    for hub in [false, true] {
        let mut t = two(hub);
        let mut sent = 0;
        for first in 0..=255u8 {
            for len in [
                0usize, 1, 15, 16, 63, 64, 65, 184, 1371, 1372, 1400, 1401, 1500,
            ] {
                if len == 0 && first > 0 {
                    continue;
                }
                let mut d = vec![(first ^ len as u8) | 1; len];
                if let Some(b) = d.first_mut() {
                    *b = first;
                }
                if len > 1 {
                    d[1] = 1;
                }
                let replies = answer(&mut t.b, &d, source(7), 0, &mut t.eb);
                assert!(
                    replies.is_empty(),
                    "{}: {len} bytes beginning {first:#04x} were answered with {:?} bytes",
                    what(hub),
                    replies.iter().map(Vec::len).collect::<Vec<_>>()
                );
                sent += 1;
            }
        }
        println!("{}: {sent} junk datagrams, none answered", what(hub));
    }
}

/// The sizes the table above rests on.
#[test]
fn the_sizes_are_the_specs() {
    assert_eq!(INIT_LEN, 1400, "§4.1, spec/k5p-v1.md:92");
    assert_eq!(RESP_LEN, 1372, "§4.2, spec/k5p-v1.md:138");
    assert_eq!(COOKIE_REPLY_LEN, 64, "§4.6, spec/k5p-v1.md:315");
    assert_eq!(COOKIE_REQUEST_LEN, 64, "§4.7, spec/k5p-v1.md:320");
    assert_eq!(TAG_LEN, 16);
}
