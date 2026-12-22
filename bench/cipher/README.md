# cipher-bench

The phase-0 AEAD benchmark for K5P (decides Q1, informs Q9).
A binary crate with `publish = false`. It is never shipped and is not part of
the `k5-*` crates.

## What it measures

| Provider | Suites | What code runs |
|---|---|---|
| `rustcrypto` | AES-256-GCM (`aes-gcm`), ChaCha20-Poly1305 (`chacha20poly1305`) | pure Rust; CPU intrinsics chosen at run time |
| `ring` | AES-256-GCM, ChaCha20-Poly1305 | assembly behind Rust (BoringSSL-derived perlasm) |
| `aws-lc-rs` | AES-256-GCM, ChaCha20-Poly1305 | C and assembly behind Rust (AWS-LC via `aws-lc-sys`) |
| `aegis-c` | AEGIS-128L, AEGIS-256 | the `aegis` crate's default build: its bundled C library, libaegis, compiled by `cc` at `-O3` with run-time CPU dispatch |
| `aegis-rust` | AEGIS-128L, AEGIS-256 | the `aegis` crate's `pure-rust` feature. It picks hardware AES **at compile time** (`target_feature = "aes"`), so on a default x86_64 target it runs a software AES; the run prints which |

AEGIS is benchmark-only and is kept out of the Q1 rule: there is no
audited Rust implementation yet. The C and pure-Rust AEGIS backends can't
share one binary (a Cargo feature switches the whole crate), so each is its own
build, and every row says which build it came from (`provider` and `build`
columns).

- **Operations:** seal and open, timed separately; 16-byte tag; 16-byte AAD
  (stands in for K5P's transport header). The nonce is the 64-bit packet
  counter, big-endian, in the nonce's last 8 bytes.
- **Sizes:** 64, 576, 1408 and 8192 bytes of plaintext. 1408 is a full K5P
  transport payload at a 1500-byte MTU; 8192 stands in for a GSO batch segment.
- **Harness:** single thread, `std::time::Instant`. Per measurement: calibrate
  M so a round takes about 100 ms, warm up 300 ms, then 15 timed rounds of M
  operations. Each row reports the median and min-max over rounds, in GB/s
  (10^9 bytes of plaintext per second) and ns/packet. `std::hint::black_box`
  keeps the work from being optimised away. No criterion, no clap.
- **Open** includes copying the sealed packet into the work buffer before each
  open (open in place destroys it). The copy is the same for every provider and
  is timed alone as the `baseline memcpy` row.
- **Keys** are set up once per provider, as K5P does per session key. AEGIS
  has no separate key schedule; its per-packet cost includes the state
  initialisation, which is inherent to the cipher.

## Correctness before timing (fails loudly)

Every run checks first and exits non-zero, with no timings, on any failure:

1. **Known answers**, one per algorithm, cited in `src/kat.rs`: NIST CAVP
   `gcmEncryptExtIV256.rsp` (AES-256-GCM), RFC 8439 §2.8.2
   (ChaCha20-Poly1305), draft-irtf-cfrg-aegis-aead-18 A.2.4 and A.3.4
   (AEGIS-128L, AEGIS-256). Each provider must reproduce the ciphertext and tag,
   open them, and reject a flipped tag bit.
2. **Cross-provider:** over 20 sizes (0 to 9000 bytes), 3 AAD lengths and 3
   nonces per algorithm, every provider seals; the outputs must be
   byte-identical; every provider must open every other's output; and each must
   reject a flipped bit in the ciphertext, tag, AAD and nonce.
3. **Fingerprints:** an FNV-1a hash of that corpus's outputs, per algorithm.
   `run.sh` fails if any two builds disagree. This is how the C and pure-Rust
   AEGIS builds are checked against each other.

## Running it

There is no cargo on the dev Mac: everything runs on compute nodes through
`run.sh`, from a commit.

```
# build every variant, check, compare fingerprints, quick smoke run (not a result)
<runner> run --sha <commit> --stall-timeout off --needs rust@1.99.1,cmake@3 -- \
    bash -c 'set -o pipefail; bash bench/cipher/run.sh check'

# the benchmark: pin an idle node of known hardware
<runner> run <node> --sha <commit> --stall-timeout off --needs rust@1.99.1,cmake@3 -- \
    bash -c 'set -o pipefail; bash bench/cipher/run.sh bench'

# licences
<runner> run --sha <commit> --stall-timeout off --needs rust@1.99.1,cmake@3 -- \
    bash -c 'set -o pipefail; bash bench/cipher/run.sh deny'
```

Build variants (`run.sh` builds each into its own target dir):

| Arch | Variant | RUSTFLAGS | AEGIS backend | Timed |
|---|---|---|---|---|
| x86_64 | `generic` | none (what a distro binary gets; run-time detection) | C | everything |
| x86_64 | `v3` | `-C target-cpu=x86-64-v3` | C | everything |
| x86_64 | `generic-aegis-rust` | none | pure Rust, software AES | AEGIS only |
| x86_64 | `v3aes-aegis-rust` | `-C target-cpu=x86-64-v3 -C target-feature=+aes,+pclmulqdq` | pure Rust, hardware AES | AEGIS only |
| aarch64 | `default` | none (`aarch64-apple-darwin` already enables AES and PMULL) | C | everything |
| aarch64 | `aegis-rust` | none | pure Rust, hardware AES | AEGIS only |

On Linux the timed runs are pinned to one CPU with `taskset`; macOS has no
pinning. The binary on its own:

```
cipher-bench --label NAME [--check-only] [--only TEXT] [--sizes 64,576,1408,8192]
             [--rounds 15] [--round-ms 100] [--warmup-ms 300] [--quick]
```

Each run prints the hardware (CPU model, logical CPUs, the AES/PCLMUL/VAES/
VPCLMULQDQ/AVX2/AVX-512F flags, or on arm64 the `hw.optional.arm` AES/PMULL/
SHA3 sysctls), the build (rustc, target, RUSTFLAGS, compile-time target
features, the AEGIS backend, every crypto crate's resolved version), the check
results, a table, the Q1 line, and then CSV and JSON between
`=== BEGIN CSV <label> ===` / `=== END CSV <label> ===` and the JSON markers.

## Results

See `REPORT.md`. Raw rows (every build, every round) are in `results/<chip>.csv`
and `results/<chip>.json`, named by chip family, never by machine. Licences: `deny-licenses.txt` (`cargo deny --all-features
check licenses` against `deny.toml` at the repo root).
