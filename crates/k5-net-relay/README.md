> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-relay

The core of a k5net relay hub and of a member's side of the relay ([`spec/k5p-relay-v1.md`](https://github.com/AlakazamLabs/k5net/blob/main/spec/k5p-relay-v1.md), draft 28): the envelope, the relay's control frames, the names of relayed sources, the hub's path table and forwarding rule with its limits, and a member's path sets. Plain state and bytes: the daemon (`k5-net`) owns the sockets and sessions. A hub forwards K5P packets between peers without holding their session keys.

**Status:** implemented, and tested against the spec's §9 rows and the reference implementation's records of them.

## Quick Start

```toml
[dependencies]
k5-net-relay = "0.0.1"
```

The crate's import name is `k5net_relay`. A hub's table: member A asks for a path set to member B, the hub grants it to both, and an envelope A sends under its id is forwarded to B. The hub holds no session keys: what it forwards is opaque K5P bytes.

```rust
use k5net_relay::envelope;
use k5net_relay::frames::{Frame, PeerId};
use k5net_relay::hub::{self, Hub, HubView, Random};

/// What the hub knows of its sessions, the roster and the policy. Here: two admitted
/// members, each with a one-lane normal session, who may talk.
struct View;

impl HubView for View {
    fn admitted_member(&self, _: &PeerId) -> bool {
        true
    }
    fn may_talk(&self, _: &PeerId, _: &PeerId) -> bool {
        true
    }
    fn normal_lanes(&self, _: &PeerId) -> Option<u8> {
        Some(1)
    }
    fn any_session(&self, _: &PeerId) -> bool {
        true
    }
    fn confirmed_size(&self, _: &PeerId) -> u16 {
        1232
    }
}

/// For this example only: every id differs and none is random. A real hub fills `buf`
/// from the operating system's random source.
struct NotRandom(u64);

impl Random for NotRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.chunks_mut(8) {
            self.0 += 1;
            b.copy_from_slice(&self.0.to_le_bytes()[..b.len()]);
        }
    }
}

const A: PeerId = [0xA0; 16];
const B: PeerId = [0xB0; 16];

let mut rng = NotRandom(0);
let mut hub = Hub::new(hub::Config::default(), &mut rng);

// A's RELAY_OPEN, which came on its normal session with the hub: the hub answers with a
// RELAY_GRANT to each of the two, to send on its session with that peer.
let open = Frame::Open { req: 7, peer: B, lanes: 1 };
let out = hub.frame(&A, true, &open, 0, &View, &mut rng);
let grant_to_a = out
    .iter()
    .find_map(|(to, f)| match f {
        Frame::Grant { ids, .. } if *to == A => Some(ids[0]),
        _ => None,
    })
    .expect("a grant to A");
assert!(out.iter().any(|(to, f)| *to == B && matches!(f, Frame::Grant { .. })));

// A wraps a K5P packet (here 64 bytes standing for one) in an envelope under its id.
let datagram = envelope::wrap(grant_to_a.send_id, &[0x06; 64]);

// The hub forwards it if it came from one of A's Validated paths and the hub has a path
// to B; the path manager answers both questions in a real hub.
let mut from_a = |p: &PeerId| *p == A;
let mut toward = |p: &PeerId| (*p == B).then_some(1232u16);
let fwd = hub.forward(&datagram, 1, &mut from_a, &mut toward).expect("forwarded");
assert_eq!((fwd.from, fwd.to, fwd.lane), (A, B, 0));
```

## crates.io

Published as 0.0.1, with `k5-p-crypto`, `k5-p` and `k5-net-path`, and kept at 0.0.x until the protocol has had an outside review. It depends on `k5-p-crypto`.

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new?labels=k5-net-relay&template=k5-net-relay.yml) (label `k5-net-relay`).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
