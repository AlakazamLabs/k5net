> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-p-crypto

This crate holds the interface through which K5P uses hashing, key derivation, MACs, AEAD, X25519 and ML-KEM-768, and the providers that implement it. It is the only k5net crate that names a cipher.

**Status:** the interface (`Provider`), and three providers, each behind a feature: the development provider `RustCrypto` (feature `dev-provider`, for testing and development only, not a supported production provider; the tests, vectors, fuzz targets and benches turn it on, and a binary that ships is built without it, so that SHA-256, HMAC, HKDF and the AEADs in what ships come from a fast provider's library), and two fast providers: `Ring` (feature `ring`) and `AwsLc` (feature `aws-lc`). `Selected` holds whichever one a program chooses at start-up; `Selected::for_this_machine()` makes the choice below.

## Quick Start

```toml
[dependencies]
k5-p-crypto = { version = "0.0.1", features = ["ring", "aws-lc"] }
```

The crate's import name is `k5p_crypto`. Turn on at least one provider: with none, the crate is the `Provider` interface alone.

```rust
use k5p_crypto::{AeadAlg, Provider, Selected};

// The provider for this machine's CPU, among those built in, and why.
let choice = Selected::at_start_up();
let p = choice.provider;
println!("provider: {} ({})", p, choice.reason);

// A key and a nonce fixed for the example. A real caller derives a fresh key and never
// seals twice under one nonce with it.
let key = [0x42; 32];
let nonce = [0; 12];
let mut buf = *b"hello, k5p";
let tag = p.aead_seal(AeadAlg::ChaCha20Poly1305, &key, &nonce, b"header", &mut buf);
assert_ne!(&buf, b"hello, k5p");
p.aead_open(AeadAlg::ChaCha20Poly1305, &key, &nonce, b"header", &mut buf, &tag)
    .expect("the tag verifies");
assert_eq!(&buf, b"hello, k5p");

// A changed byte fails to open.
let tag = p.aead_seal(AeadAlg::Aes256Gcm, &key, &nonce, b"header", &mut buf);
buf[0] ^= 1;
assert!(p.aead_open(AeadAlg::Aes256Gcm, &key, &nonce, b"header", &mut buf, &tag).is_err());

// SHA-256 over the concatenation of its parts.
assert_eq!(p.hash(&[b"k5", b"p"]), p.hash(&[b"k5p"]));
```

## The development provider

**For testing and development only: `dev-provider` is not a supported production provider.** The tests, vectors, fuzz targets and benchmarks use it; no shipped binary enables it, and the gate checks that. Use `ring` or `aws-lc` in anything you run.

| Primitive | Crate | Licence |
|---|---|---|
| SHA-256, HKDF, HMAC | `sha2`, `hkdf`, `hmac` | MIT OR Apache-2.0 |
| keyed BLAKE2s (16-byte output) | `blake2` | MIT OR Apache-2.0 |
| AES-256-GCM | `aes-gcm` | MIT OR Apache-2.0 |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | `chacha20poly1305` | MIT OR Apache-2.0 |
| X25519 | `x25519-dalek` | BSD-3-Clause |
| ML-KEM-768 | `libcrux-ml-kem`, pinned to exactly `0.0.12` | Apache-2.0 |
| constant-time comparison, wiping | `subtle`, `zeroize` | BSD-3-Clause; MIT OR Apache-2.0 |

**ML-KEM-768.** ML-KEM-768 comes from libcrux-ml-kem 0.0.12, which its authors describe as pre-release. This provider calls only its portable implementation, on every platform. libcrux's build script also compiles its SIMD code unless LIBCRUX_DISABLE_SIMD128 and LIBCRUX_DISABLE_SIMD256 are set in the environment. Builds in this repository set both; a project that depends on this crate compiles that code unless its own build sets them too. Its authors report machine-checked proofs for the portable arithmetic, NTT and serialization code; the algorithm layer above it is only partly proved, and they describe secret independence as best-effort. This repository has not checked those proofs.

## The fast providers

Each takes from its library what the library has, and the rest from the development provider's crates (the table above). Both pin their library exactly; a new version is a new licence review.

The transport ciphers and hashes come from ring or AWS-LC (through aws-lc-rs with its non-FIPS aws-lc-sys backend), chosen at start-up. We found no outside audit of the versions we link, and no formal proof that covers how K5P uses them.

**`Ring`** (feature `ring`; `ring` =0.17.14, no default features):

| Primitive | Crate | Licence |
|---|---|---|
| SHA-256, HMAC, HKDF | `ring` | Apache-2.0 AND ISC |
| AES-256-GCM, ChaCha20-Poly1305 | `ring` | Apache-2.0 AND ISC |
| keyed BLAKE2s | `blake2` (`ring` has none) | MIT OR Apache-2.0 |
| XChaCha20-Poly1305 | `chacha20poly1305` (`ring` has none) | MIT OR Apache-2.0 |
| X25519 | `x25519-dalek` (`ring` doesn't take an X25519 secret key as bytes, which the interface needs) | BSD-3-Clause |
| ML-KEM-768 | `libcrux-ml-kem` =0.0.12, portable (`ring` has none) | Apache-2.0 |

**`AwsLc`** (feature `aws-lc`; `aws-lc-rs` =1.19.0 with only its `aws-lc-sys` backend feature, which builds `aws-lc-sys` 0.47.0, AWS-LC's C and assembly):

| Primitive | Crate | Licence |
|---|---|---|
| SHA-256, HMAC, HKDF | `aws-lc-rs` / `aws-lc-sys` | `aws-lc-rs`: ISC AND (Apache-2.0 OR ISC); `aws-lc-sys`: ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) (as each declares) |
| AES-256-GCM, ChaCha20-Poly1305 | `aws-lc-rs` / `aws-lc-sys` | as above |
| X25519 | `aws-lc-rs` / `aws-lc-sys` | as above |
| keyed BLAKE2s | `blake2` (`aws-lc-rs` has none) | MIT OR Apache-2.0 |
| XChaCha20-Poly1305 | `chacha20poly1305` (`aws-lc-rs` has none) | MIT OR Apache-2.0 |
| ML-KEM-768 | `libcrux-ml-kem` =0.0.12, portable (`aws-lc-rs` makes ML-KEM keys only from its own randomness, and the interface passes the randomness in) | Apache-2.0 |

**Build notes.** `aws-lc-sys` compiles C: building it needs a C compiler, and CMake on some targets. With `aws-lc-rs`'s default features off (as here), a Windows build also needs NASM installed and `AWS_LC_SYS_PREBUILT_NASM=0` set; k5net builds no Windows binary today. A binary that links `aws-lc-sys` carries its top-level LICENSE in its third-party notices (`scripts/notices.py` writes them for the k5net binary).

Constant-time comparison is `subtle` in every provider (`ct_eq`).

**Allocation, and keys set up once.** `aead_seal` and `aead_open` take the raw key, so each call sets the key up. `ring` does that on the stack. `aws-lc-rs` allocates one AWS-LC context per call with AWS-LC's own allocator (outside Rust's, so a counting Rust allocator doesn't see it). `Provider::aead_key` sets a key up once, as an `AeadKey`, for a provider that can hold one that is wiped when dropped: `AwsLc` can (AWS-LC cleanses the context when it frees it), and `aead_seal_with` and `aead_open_with` then allocate nothing per packet. `Ring` and the development provider return `None`: `ring` 0.17.14's keys have no wiping `Drop`, so their schedules stay per call, on the stack. `tests/alloc.rs` counts both paths; `tests/equivalence.rs` checks the prepared path against the raw one byte for byte.

## Choosing a provider

`Selected::for_this_machine()` (that is, `Selected::for_cpu(Cpu::this_machine())`) follows the [cipher benchmark](https://github.com/AlakazamLabs/k5net/blob/main/bench/cipher/REPORT.md): `aws-lc` on x86-64 with VAES and VPCLMULQDQ (checked on the running CPU) and on Apple silicon; `ring` everywhere else, including x86-64 without VAES. A provider that isn't built in is never chosen. `Selected::for_cpu` is a pure function, so a test reaches every branch on any machine. A program starts with `Selected::at_start_up()`: the machine's choice, or, in a build with the test cfg below, the provider that cfg forces. The development provider is selectable (`Selected::RustCrypto`) in builds that have it.

## Testing every provider

`tests/equivalence.rs` checks each fast provider against the development provider, byte for byte, on inputs from a fixed-seed generator. The repository's gate also builds with `--cfg k5p_crypto_test_provider="ring"` (or `"aws-lc"`), under which the name `RustCrypto` at the crate root names that provider, and runs k5-p's tests and vectors and the crypto fuzz targets unchanged under it. The development provider keeps its name in `k5p_crypto::providers`. Never set that cfg in a build that ships.

## crates.io

Published as 0.0.1, with `k5-p`, `k5-net-path` and `k5-net-relay`, and kept at 0.0.x until the protocol has had an outside review.

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/AlakazamLabs/k5net/blob/main/LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new?labels=k5-p-crypto&template=k5-p-crypto.yml) (label `k5-p-crypto`).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
