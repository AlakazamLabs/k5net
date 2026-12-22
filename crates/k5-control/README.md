> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-control

The control plane's fixed-layout objects (`spec/k5p-control-v1.md`): the roster state,
entries, heartbeats, notices, passes and invites as bytes, and the signatures on them.
No I/O, no clock, no generator of its own.

## What agrees with what

The bytes are checked against the reference's vector files in `vectors/control/ref/`.

- **ML-DSA-65.** This crate signs and verifies with `libcrux-ml-dsa` (portable code).
  The reference's ML-DSA-65 is its own implementation, written from NIST's ML-DSA standard
  alone and checked against NIST's ACVP cases. From the same seed, the two derive the same key
  pair and, with the vectors' `rnd` of 32 zero bytes, produce the same hybrid signature
  byte for byte (`tests/sig.rs`). That is two independent implementations agreeing on
  key derivation, deterministic signing and the hybrid order. It is agreement on the
  cases run, and no more than that.
- **A second library.** The reference's signatures, and a hundred hedged signatures made
  here, also verify under AWS-LC (`tests/cross.rs`, a dev-dependency only).
- **Hedged signing.** Outside tests, an ML-DSA signature takes a fresh 32-byte `rnd`
  (`sig::Rnd::fresh`). The chosen `rnd` exists only under `cfg(test)` or the
  `vector-rnd` feature, which no shipped build turns on.

## Crates

| For | Crate | Licence | Outside review |
|---|---|---|---|
| ML-DSA-65 (signing, verification, key generation) | `libcrux-ml-dsa` =0.0.12, portable code only | Apache-2.0 | its authors' proofs cover part of it (below); no audit found |
| Ed25519 (signing, strict verification) | `ed25519-dalek` =3.0.0, on `curve25519-dalek` 5.1.0 and `ed25519` 3.0.0, with `sha2` 0.11.1 for SHA-512 | BSD-3-Clause (the first two); Apache-2.0 OR MIT | no audit of these versions found |
| ECDSA P-256 (verification only) | `p256` =0.14.0 and `ecdsa` =0.17.1, on `elliptic-curve`, `primeorder`, `primefield`, `crypto-bigint`, `ff`, `group`, `wnaf`, `sec1`, `der`, `signature` | Apache-2.0 OR MIT | no audit found |
| brought by `ecdsa`'s `algorithm` feature, never called here | `rfc6979` 0.6.0, `hmac` 0.13.0 | Apache-2.0 OR MIT; MIT OR Apache-2.0 | no audit found |
| SHA-256, HKDF, HMAC | through `k5-p-crypto`'s provider | see that crate | see that crate |
| the tests' second verifier (a dev-dependency, never shipped) | `aws-lc-rs` =1.19.0 | ISC AND (Apache-2.0 OR ISC) | see `k5-p-crypto` |

The four crates named with `=` are pinned exactly; a new version is a new licence review.
The licences are as `cargo metadata` lists them for the versions in `Cargo.lock`.

**ML-DSA-65.** `libcrux-ml-dsa` 0.0.12 is, in its authors' words, pre-release. This crate
calls only its portable implementation, and builds in this repository keep its SIMD code
out (`LIBCRUX_DISABLE_SIMD128`, `LIBCRUX_DISABLE_SIMD256`; a project that depends on this
crate compiles that code unless its own build sets them too).

- **What its authors say is proved:** the portable and AVX2 code for field arithmetic,
  NTT polynomial arithmetic and serialization, with hax and F* (their statement). The
  signing and verification algorithms above that code are not in it.
- **What was found in it** (as described in the abstract of ePrint 2026/192,
  "Verification Theatre", the finder's post of 17 February 2026, and the advisory
  databases):
  - the verifier's bound on the signer response was 2γ1 − β where the standard requires
    γ1 − β, so it **accepted signatures it must refuse** (RUSTSEC-2026-0077; versions
    before 0.0.8);
  - the verifier's hint decoding did not check the last row's count
    (RUSTSEC-2026-0076 describes a panic in `verify`; versions before 0.0.8);
  - a wrong multiplication in the model of an AVX2 intrinsic that its AVX2 proofs rest
    on: proof code only by the finder's account, and AVX2 is not built here;
  - two more advisories for the AVX2 code (RUSTSEC-2026-0125, -0126; before 0.0.9), and
    one for an aarch64 SIMD path in 0.0.3 (RUSTSEC-2025-0133). None is built here.
- **The version pinned here is above every patched version named.** The two verifier
  defects were in code outside the proofs' stated scope.
- **The authors' word** (12 February 2026, before the ML-DSA findings were posted): not
  all of libcrux has proofs; no bugs had been found in the code that does; the crates
  are pre-release. We found no reply of theirs to the ML-DSA findings beyond the fixes.
- **What we rest on is agreement, not those proofs:** the reference's own ML-DSA code
  gives the same keys and signatures (above); every signature in the tests is judged by
  AWS-LC too, and so are thousands of changed ones, hint encodings and coefficients of
  `z` among them, where the two verifiers must give the same verdict (`tests/cross.rs`,
  and the fuzz target `control_mldsa_differential`). An over-accepting verifier is what
  that is for. It is a comparison on the cases run. The gate runs each fuzz target for
  30 seconds, which checks that it builds and runs: it is not a fuzzing campaign.
- **At the bound itself**, where no changed signature can reach (changing `z` breaks
  the challenge), the reference's own ML-DSA signer made fixed signatures with a
  correct challenge: `z` over the bound, `z` exactly at it, and hints encoded another
  way. Its fixture generator alone leaves the check out. Both verifiers must refuse
  each, and accept the one whose `z` is one below the bound (`tests/edge.rs`).
- **A hybrid signature needs both halves.** Nothing here is accepted on ML-DSA alone.

**Ed25519.** Verification is `verify_strict` everywhere, and a state refuses a key that
is not the canonical encoding of a point outside the small-order group (§1).

**ECDSA P-256.** Verification only: hardware tokens sign. A signature is 64 bytes
`r ‖ s`, and one with `s` in the upper half is refused by this crate's own comparison
before the library is asked (`p256` 0.14.0 does not refuse it), so each signature has
one accepted form.

## Dependencies that need a word

- `ecdsa` with `algorithm`: the feature that holds verification. It brings `rfc6979`
  and, through it, `hmac`, which this crate never calls. Allowed in the release review
  on this path only.
- `sha2` is here only as `ed25519-dalek`'s dependency.

## crates.io

Not planned for crates.io: it is part of the k5net daemon and stays `publish = false`.
