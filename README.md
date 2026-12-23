> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5net

A private mesh network on its own wire protocol, K5P: an X25519 + ML-KEM-768
hybrid handshake, a stateless responder, per-core lanes and a forward-only relay hub.

## What exists

- **The specifications** (`spec/`): K5P itself, the control plane, paths, the relay and
  access policy, with their test vectors (`spec/vectors/`, `vectors/`). See
  [spec/README.md](spec/README.md).
- **A reference implementation** (`tools/k5p-ref/`): Python 3 standard library only,
  written from the specifications alone. It generates the test vectors and drives the
  interop scenarios; it is a test oracle, never used in production.
- **The Rust crates** (`crates/`, below): the protocol, the control plane and a daemon,
  `k5net`, that runs on Linux and macOS.
- **A desktop app** (`app/`), for macOS, built with Tauri, that talks to the local daemon.
- **Checks** (`scripts/`, `fuzz/`, `model/`): the gate script, fuzz targets, explicit-state
  model checkers and mutation scripts. What checks each crate and specification:
  [docs/assurance.md](docs/assurance.md).

How the parts fit together, layer by layer, with the specification section or file behind
each statement: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

`bench/` and `spikes/` hold measurement and trial code that is never shipped. `dist/`
holds the install kits and their tests.

## Cryptography

The protocol code and the post-quantum primitives are pure Rust: ML-KEM-768
(`libcrux-ml-kem`, its portable code) and, for the control plane's signatures, ML-DSA-65
(`libcrux-ml-dsa`), with Ed25519 (`ed25519-dalek`) and ECDSA P-256 (`p256`). X25519 is
`x25519-dalek` with ring and AWS-LC's own with aws-lc-rs. The
symmetric AEAD of the transport (AES-256-GCM, ChaCha20-Poly1305) comes from ring or
aws-lc-rs, chosen when the program starts, and so do SHA-256, HMAC and HKDF; what those
libraries lack (XChaCha20-Poly1305 for the cookie seal, keyed BLAKE2s for the
handshake's MACs) comes from RustCrypto crates. There is no supported pure-Rust build of the symmetric side: the
RustCrypto provider in `k5-p-crypto` (feature `dev-provider`) is for testing and
development only and is not a supported production provider; the gate checks that no
shipped binary enables it.
`crates/k5-p-crypto/README.md` lists each primitive, its crate and its licence.

## Crates

All are `MIT OR Apache-2.0` and need Rust 1.99. Four are published on crates.io, at 0.0.1
(below); every other one is `publish = false`.

| Crate | Library or binary | What it is now |
|---|---|---|
| [`k5-p`](crates/k5-p) | `k5p` | the K5P protocol as a state machine with no I/O: handshake, cookies, gate, transport lanes, key update, sessions, pair key |
| [`k5-p-crypto`](crates/k5-p-crypto) | `k5p_crypto` | the cipher-provider interface and its providers (ring, aws-lc-rs, and the test-only RustCrypto one) |
| [`k5-net-path`](crates/k5-net-path) | `k5net_path` | path management with no I/O: candidates, probing, validation, failover, MTU |
| [`k5-net-relay`](crates/k5-net-relay) | `k5net_relay` | the relay's envelope and frames, a hub's path table and forwarding rule, a member's path sets |
| [`k5-net-ctl`](crates/k5-net-ctl) | `k5net_ctl`, binary `k5net-ctl` | the daemon's local control socket and its command line |
| [`k5-net-client`](crates/k5-net-client) | `k5net_client` | the library an app will use to talk to the local daemon: scaffolding only so far |
| [`k5-net-stream`](crates/k5-net-stream) | `k5net_stream` | streams and messages inside a K5P session: scaffolding only so far |
| [`k5-control`](crates/k5-control) | `k5control` | the control plane's fixed-layout objects and their hybrid signatures |
| [`k5-roster`](crates/k5-roster) | `k5roster` | what one machine does with each control-plane object: the roster log and its verdicts |
| [`k5-signer`](crates/k5-signer) | `k5signer` | the signer's decisions: what it co-signs and when |
| [`k5-node`](crates/k5-node) | `k5node` | one machine's control plane as a pure function: events in, effects out |
| [`k5-enclave`](crates/k5-enclave) | `k5enclave` | the Mac approver's key in the Secure Enclave, behind Touch ID |
| [`k5-net-io`](crates/k5-net-io) | `k5net_io` | batched packet I/O: Linux TUN and UDP with offloads, macOS utun and UDP, routes |
| [`k5-net-traffic`](crates/k5-net-traffic) | `k5net_traffic` | the send side's traffic logic: flows, the latency queue, bursts, pacing on evidence, ECN |
| [`k5-net`](crates/k5-net) | binary `k5net`, library `k5net_daemon` | the daemon (a member, relay hub or signer) and its command line |

`unsafe` code is in `k5-net-io` and `k5-enclave` only; every other crate's library
forbids it. The inventory: [docs/unsafe.md](docs/unsafe.md).

Four crates are on crates.io, at 0.0.1:
[`k5-p-crypto`](https://crates.io/crates/k5-p-crypto),
[`k5-p`](https://crates.io/crates/k5-p),
[`k5-net-path`](https://crates.io/crates/k5-net-path) and
[`k5-net-relay`](https://crates.io/crates/k5-net-relay). They stay at 0.0.x until the
protocol has had an outside review. `k5-net-ctl` waits until it no longer depends on `k5-net-io`; the
others stay unpublished.

## Build and check

```
cargo build --locked --release -p k5-net        # the k5net binary
scripts/check.sh                                # the whole gate
scripts/check.sh --shard 1/2                    # or half of it (and then --shard 2/2)
python3 -I tools/k5p-ref/run.py test            # the reference implementation's own tests
```

The gate needs Rust 1.99, cargo-nextest, cmake and a C compiler (for aws-lc-rs), and
Node 22 for the app; it installs its pinned cargo-deny and cargo-vet itself. Some steps
are for Linux or macOS only and say so. It runs fmt, clippy, every crate's tests and
doc tests, the reference's interop scenarios both ways, the model checkers and their
mutations, rustdoc, `cargo deny`, `cargo vet`, the dependency-graph rules for what
ships, the public scan, the soak tests, every fuzz target briefly, and the app's own checks.
The comment at the top of `scripts/check.sh` says how the gate is split into its two shards,
and `scripts/gate.sh` judges a pair of them.

## Licence

The crates under `crates/` are licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option. Everything else in this repository,
the specifications included, is licensed under the [MIT License](LICENSE).

The names K5, K5P and k5net and their logos are Alakazam Labs' trademarks, which
these licences don't grant; see [TRADEMARKS.md](TRADEMARKS.md).

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
