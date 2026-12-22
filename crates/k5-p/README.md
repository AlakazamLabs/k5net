> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-p

This crate holds the K5P protocol ([`spec/k5p-v1.md`](https://github.com/AlakazamLabs/k5net/blob/main/spec/k5p-v1.md)) as a state machine: the handshake, cookies, the transport, key update and the pair key. It does no I/O and has no clock or random source of its own; the caller supplies them. The cipher code lives in `k5-p-crypto`.

**Status:** implemented, and checked against the reference implementation's vectors ([`spec/vectors/`](https://github.com/AlakazamLabs/k5net/tree/main/spec/vectors)) and, both ways, in the reference's interop scenarios ([`tools/k5p-ref/interop/`](https://github.com/AlakazamLabs/k5net/tree/main/tools/k5p-ref/interop)): the wire formats, the handshake's symmetric state and key derivations, the initiator and the responder with its fragment tables, the responder's duplicate filter, budgets and load rule, the join key, lanes with their replay window and key update, sessions, control frames, and the pair key and its exchange. The `test-hooks` feature, for tests only, builds messages no correct implementation sends; it is off by default and a release build refuses it.

## Quick Start

```toml
[dependencies]
k5-p = "0.0.1"
k5-p-crypto = { version = "0.0.1", features = ["ring", "aws-lc"] }
```

The crate's import name is `k5p`. Two machines that hold each other's roster records make first contact over an in-memory "network", and one IP packet goes from A to B. The endpoint does no I/O: the caller carries each datagram, gives the time, and supplies the random values.

```rust
use std::collections::VecDeque;

use k5p::endpoint::{Config, Endpoint, Entropy, Identity, IpOut, Member, Output};
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::Secret;
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::wire::Class;
use k5p_crypto::{Provider, Selected, Zeroizing};

/// For this example only: every value differs and none is random. A real machine draws
/// each one from the operating system's random source.
struct NotRandom {
    salt: u8,
    n: u32,
}

impl NotRandom {
    fn count(&mut self) -> u32 {
        self.n += 1;
        self.n
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let n = self.count();
        let mut out = [self.salt; N];
        out[4..8].copy_from_slice(&n.to_le_bytes());
        out
    }
}

impl Entropy for NotRandom {
    fn init(&mut self) -> InitRandom {
        InitRandom {
            sender_index: self.count(),
            e_i: Zeroizing::new(self.bytes()),
            kem_seed: Zeroizing::new(self.bytes()),
        }
    }
    fn responder(&mut self) -> ResponderRandom {
        ResponderRandom {
            resp: RespRandom {
                sender_index: self.count(),
                e_r: Zeroizing::new(self.bytes()),
                kem_randomness: Zeroizing::new(self.bytes()),
            },
            cookie_nonce: self.bytes(),
        }
    }
    fn exchange(&mut self) -> ExchangeRandom {
        ExchangeRandom {
            xid: self.bytes(),
            kem_randomness: Zeroizing::new(self.bytes()),
        }
    }
    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new(self.bytes()), Zeroizing::new(self.bytes()))
    }
    fn jitter(&mut self) -> u8 {
        0
    }
}

/// A machine and its roster record. Its keys are fixed for the example; a real machine
/// generates its own.
fn machine(p: &Selected, id: u8, entropy: &mut NotRandom) -> (Endpoint<OpenGate>, Member) {
    let secret = [id; 32];
    let kem = p.kem_keygen(&[id; 64]);
    let peer_id = [id; 16];
    let record = Member::new(peer_id, p.dh_public(&secret), Box::new(kem.ek));
    let me = Identity {
        peer_id,
        network_id: [0x09; 32],
        static_secret: Zeroizing::new(secret),
        kem,
        hub: false,
    };
    // `OpenGate` lets every INIT through. A real responder supplies a gate with the
    // duplicate filter and budgets of K5P §4.6.
    let mut e = Endpoint::new(p, me, Config::default(), OpenGate, entropy, 0);
    e.set_roster(1, [0; 8]);
    (e, record)
}

/// Carries datagrams both ways until neither side has one to send; returns the IP
/// packets B was handed.
fn carry(
    p: &Selected,
    (a, ea): (&mut Endpoint<OpenGate>, &mut NotRandom),
    (b, eb): (&mut Endpoint<OpenGate>, &mut NotRandom),
    mut to_b: VecDeque<Vec<u8>>,
    now: u64,
) -> Vec<Vec<u8>> {
    // Where every datagram comes from: ::ffff:192.0.2.1, port 51820.
    let mut addr = [0; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 192, 0, 2, 1]);
    let from = Source { addr, port: 51820 };
    let mut to_a = VecDeque::new();
    let mut at_b = Vec::new();
    while !to_a.is_empty() || !to_b.is_empty() {
        if let Some(d) = to_b.pop_front() {
            let out = b.datagram_in(p, &d, from, now, eb);
            to_a.extend(out.send.into_iter().map(|d| d.bytes));
            at_b.extend(out.ip.into_iter().map(|ip| ip.packet.to_vec()));
        }
        if let Some(d) = to_a.pop_front() {
            let out = a.datagram_in(p, &d, from, now, ea);
            to_b.extend(out.send.into_iter().map(|d| d.bytes));
        }
    }
    at_b
}

let p = Selected::at_start_up().provider;
let (mut ea, mut eb) = (NotRandom { salt: 0xA0, n: 0 }, NotRandom { salt: 0xB0, n: 0 });
let (mut a, a_record) = machine(&p, 1, &mut ea);
let (mut b, b_record) = machine(&p, 2, &mut eb);
a.set_member(b_record.clone(), KeyStore::default());
b.set_member(a_record.clone(), KeyStore::default());

// First contact: a restricted session, the pair-key exchange in it, and then a normal
// session made with the new pair key.
let mut out = Output::default();
a.connect(&p, &b_record.peer_id, 0, &mut ea, &mut out).expect("a handshake starts");
let first = out.send.into_iter().map(|d| d.bytes).collect();
carry(&p, (&mut a, &mut ea), (&mut b, &mut eb), first, 0);

// An IP packet from A to B on the normal session (padded to a multiple of 16 bytes).
let mut packet = vec![0u8; 32];
packet[0] = 0x45;
let ip = IpOut { class: Class::Ip, lane: 1, packet: &packet };
let mut out = Output::default();
a.send_ip(&p, &b_record.peer_id, &ip, 10, &mut ea, &mut out).expect("sent");
let sealed = out.send.into_iter().map(|d| d.bytes).collect();
let at_b = carry(&p, (&mut a, &mut ea), (&mut b, &mut eb), sealed, 10);
assert_eq!(at_b, vec![packet]);
```

## crates.io

Published as 0.0.1, with `k5-p-crypto`, `k5-net-path` and `k5-net-relay`, and kept at 0.0.x until the protocol has had an outside review. It depends on `k5-p-crypto`.

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new?labels=k5-p&template=k5-p.yml) (label `k5-p`).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
