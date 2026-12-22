> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-path

The k5net path manager, as [`spec/k5p-paths-v1.md`](https://github.com/AlakazamLabs/k5net/blob/main/spec/k5p-paths-v1.md) (draft 32) gives it: candidates and the `CAND`, `CAND_ACK` and `REPORT` frames, the probe and path validation, the budget per destination IP, path states and two-step failover, round-trip time and keepalives, path MTU, changing network, and getting through NATs with no punching protocol.

It is a state machine with no I/O: no system call, no clock and no randomness of its own. Events go in, actions come out, and the data loop asks where to send. See the crate documentation for the event alphabet.

**Status:** implemented and tested against the spec's §11 vectors and negative cases, with §12's properties PA1 to PA8 checked at run time under random attack in a model world (`model`), and fuzzed. The k5net daemon runs it in its data loop.

**The `paths-monitor` feature** is for this repository's own checks, and is off by default: it builds one more test, which puts the walks of the paths model ([`model/checker/paths_check.py`](https://github.com/AlakazamLabs/k5net/blob/main/model/checker/paths_check.py)) through a real `PathManager` and writes a trace for the model's monitor to judge. It needs the walks file and the checker from the repository; [`scripts/paths-monitor.sh`](https://github.com/AlakazamLabs/k5net/blob/main/scripts/paths-monitor.sh) runs the whole step. A build that only uses the crate never needs it.

## Quick Start

```toml
[dependencies]
k5-net-path = "0.0.1"
```

The crate's import name is `k5net_path`. A member learns its own address, a hub with its roster address, and a normal session with the hub; the clock then runs, and the path manager asks for probe requests to the hub. Nothing is sent by the crate: each `Action` is the caller's to carry out.

```rust
use k5net_path::addr::Addr;
use k5net_path::wire::Probe;
use k5net_path::{
    Action, Config, IfaceKind, Input, Local, LocalId, PathManager, Random, SessionKind,
};

/// For this example only. A real caller fills `out` from the operating system's random
/// source.
struct NotRandom(u64);

impl Random for NotRandom {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (self.0 >> 56) as u8;
        }
    }
}

let mut pm = PathManager::new(Config::default());
let mut rng = NotRandom(1);
let mut actions = Vec::new();
let mut now = 0;

// This machine's one address, on lane 0 (a /24: 120 bits of the 16-byte form).
let me = Local {
    id: LocalId(1),
    lane: 0,
    addr: Addr::v4([198, 18, 0, 1], 5000),
    prefix: 120,
    kind: IfaceKind::Normal,
};
pm.handle(Input::Locals(&[me]), now, &mut rng, &mut actions);

// A hub, with the address its roster record gives, and a normal session with it.
let hub = [9; 16];
let hub_addr = Addr::v4([198, 19, 0, 9], 7000);
let roster = [hub_addr];
let up = Input::PeerUp { peer: hub, hub: true, roster: &roster, hint: None };
pm.handle(up, now, &mut rng, &mut actions);
let session = Input::SessionUp { peer: hub, session: 0x50, kind: SessionKind::Normal, lanes: 1 };
pm.handle(session, now, &mut rng, &mut actions);

// The clock: run what is due at each deadline, for five seconds.
while let Some(at) = pm.next_deadline(now) {
    if at > 5_000 {
        break;
    }
    now = now.max(at);
    pm.tick(now, &mut rng, &mut actions);
}

// What to send: probe requests to the hub's roster address, each to be sealed under the
// session and sent by the caller. A response that comes back is given to the path
// manager as `Input::Probe`, and the path is then Validated.
let requests = actions
    .iter()
    .filter(|a| {
        matches!(a, Action::SendProbe { peer, probe: Probe::Request { .. }, .. } if *peer == hub)
    })
    .count();
assert!(requests > 0);
```

## crates.io

Published as 0.0.1, with `k5-p-crypto`, `k5-p` and `k5-net-relay`, and kept at 0.0.x until the protocol has had an outside review.

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new?labels=k5-net-path&template=k5-net-path.yml) (label `k5-net-path`).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
