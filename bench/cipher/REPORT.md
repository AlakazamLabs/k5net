# Phase-0 cipher benchmark: report

Decides Q1 (pure Rust or the fast provider for the AEAD) and informs Q9
(AEGIS). How the numbers were taken is in `README.md`; every row, with every
round, is in `results/*.csv` and `results/*.json`.

## Answer first

**The Q1 rule picks the fast provider on every platform measured.** Pure Rust
(RustCrypto `aes-gcm` 0.11.1) runs AES-256-GCM at 1408 bytes at 38-58% of the
fastest provider on x86 and 72-84% on Apple silicon. The rule needs at least
85%. Apple M4 comes closest: on seal, two runs gave 83.3% and 84.2%. On open,
it is clearly outside (78-79%).

| Platform | Fastest at 1408 B, AES-256-GCM, generic build (seal / open) | RustCrypto as % of it (seal / open) | Q1 rule | Ship |
|---|---|---|---|---|
| A: AMD Zen 2 (Ryzen 7 3800X) | ring, 3.76 / 3.61 GB/s | 57.5% / 58.0% | outside 15% | `fast`: ring |
| B: AMD Zen 5 (Ryzen AI Max+ 395) | aws-lc-rs, 10.05 / 10.27 GB/s | 38.3% / 38.0% | outside 15% | `fast`: aws-lc-rs |
| D: Intel Coffee Lake (Xeon E-2236) | ring, 4.24 / 4.22 GB/s | 52.2% / 51.1% | outside 15% | `fast`: ring |
| C: Apple M4 | aws-lc-rs, 7.34 / 6.94 GB/s (run 2: 7.40 / 7.03) | 83.3% / 77.9% (run 2: 84.2% / 79.4%) | outside 15%, narrowly on seal | `fast`: aws-lc-rs |
| E: Apple M1 | aws-lc-rs, 5.48 / 5.09 GB/s | 74.0% / 72.0% | outside 15% | `fast`: aws-lc-rs |

**Which fast provider.** The rule as written ships the fastest provider on
each platform. That is ring on Zen 2 and Intel, and aws-lc-rs on Zen 5 and
Apple. Neither wins everywhere:

- **ring** is 11-13% faster than aws-lc-rs on Zen 2 (most of our fleet) and
  9-11% faster on Coffee Lake. It is 16-20% slower on Zen 5 and 7-12% slower on
  Apple. It needs no C toolchain or cmake, and K2 already ships it.
- **aws-lc-rs** wins on Zen 5 because it uses VAES/VPCLMULQDQ: at 8192 B it
  reaches 21 GB/s against ring's 11. (AWS-LC also has a separate build for a government certification;
  that is a different build from the one k5net links.) It needs a C compiler
  and cmake on every target.

My recommendation is **ring as the one `fast` provider for v1**:

- The fleet is mostly Zen 2, where ring is fastest.
- It keeps the build free of C.
- Its worst case here is 80-84% of aws-lc-rs on Zen 5, still 2.1-2.2x pure
  Rust there.

A third provider (aws-lc-rs for VAES machines) would add build complexity for
a gain only on hardware we have little of. Re-measure when the fleet changes.
The choice belongs to the maintainers; the rule's literal per-platform answer
is in the table above.

"Pure Rust" therefore scores 3 (assembly behind Rust) for the AEAD on every
platform Q1 expected. Everything outside the AEAD stays pure Rust.

## Hardware

Placeholders only: no node names. All are bare metal: the x86 machines show
no `hypervisor` flag, and the Macs are Apple hardware.

| | CPU | Family | AEAD-relevant features | OS | Notes |
|---|---|---|---|---|---|
| A | AMD Ryzen 7 3800X, 8 cores / 16 threads | Zen 2 | AES-NI, PCLMULQDQ, AVX2, SHA-NI; **no VAES, no VPCLMULQDQ, no AVX-512** | Linux 6.8 | governor schedutil |
| B | AMD Ryzen AI Max+ 395, 16 cores / 32 threads | Zen 5 | AES-NI, PCLMULQDQ, AVX2, **AVX-512F/VL, VAES, VPCLMULQDQ**, SHA-NI | Linux 7.2 | governor performance |
| C | Apple M4, 4 performance + 6 efficiency cores | Apple M4 | FEAT_AES, FEAT_PMULL, FEAT_SHA3, FEAT_SHA512 | macOS 26.5 | host load 2.0-3.4 from outside K2 during both runs (see Conditions) |
| D | Intel Xeon E-2236, 6 cores / 12 threads | Coffee Lake | AES-NI, PCLMULQDQ, AVX2; no AVX-512, no VAES | Linux 6.8 | governor powersave |
| E | Apple M1, 4 performance + 4 efficiency cores | Apple M1 | FEAT_AES, FEAT_PMULL, FEAT_SHA3, FEAT_SHA512 | macOS 26.4.1 | |

The brief asked for three chip families (Zen 2, a newer x86 with
VAES/AVX-512, Apple arm64). Two more idle nodes were cheap to add: Intel
Coffee Lake, and an Apple M1 next to the M4.

**Software, identical on every machine:**
- rustc 1.99.1, release profile, `lto = "fat"`, `codegen-units = 1`;
- aes-gcm 0.11.1, aes 0.9.4, ghash 0.6.0, polyval 0.7.3;
- chacha20poly1305 0.11.0, chacha20 0.10.2, poly1305 0.9.1;
- ring 0.17.14, aws-lc-rs 1.19.0, aws-lc-sys 0.47.0, aegis 0.9.22.

Every run prints these versions from Cargo.lock.

**Conditions.**
- Each benchmark was the only K2 job on its node, pinned to one CPU with
  `taskset` on Linux. macOS can't pin a thread.
- K2 rated A, B, D and E "quiet host: yes" at start.
- C was "no" in both runs: load 2.75-3.4 on 10 CPUs from work outside K2. Its
  rounds stayed tight (min-max within about 3% at 1408 B), and the two runs
  agree within 2%.
- Each node built its binaries just before timing, so the 1-minute load
  average at start includes the build's tail.

## What the numbers do and don't show

- **They show** single-core, single-thread AEAD cost: one key, in-cache
  buffers, a 16-byte AAD, a fresh counter nonce per packet. GB/s counts
  plaintext bytes (10^9 per second).
- **They don't show** syscalls, packet I/O, batching across packets, GSO/GRO,
  memory pressure or cache misses (buffers are hot and at most 8 KiB),
  multi-core scaling, frequency behaviour under all-core load, or
  thermal/power limits. A per-core AEAD gap shrinks once I/O dominates. These
  are upper bounds for the crypto step only.
- **Open** includes copying the sealed packet into the work buffer each time,
  because opening in place destroys it.
  - The copy is the same for every provider. The `baseline memcpy` row times
    it alone: 8-22 ns at 1408 B, 2-8% of an AES-GCM open.
  - Taking it off would lower RustCrypto's open ratio slightly, never raise
    it. It changes no ranking and not the Q1 verdict.
  - Seal has no copy and is the cleaner number.
- **Key setup** is excluded for AES-GCM and ChaCha20-Poly1305, since a K5P key
  lives a whole key phase. AEGIS has no key schedule, so its numbers include
  the per-packet state initialisation. That is inherent to AEGIS, not
  overhead.
- **Medians of 15 rounds** of about 100 ms each, after a 300 ms warm-up.
  - Every table gives the min-max of rounds. It is under 2% almost
    everywhere.
  - So a few percent between providers is real for this machine and build,
    but not necessarily for another stepping or microcode.
- **The Q1 rule** is applied at AES-256-GCM, 1408 bytes, generic build, using
  the median, on seal and on open separately.
  - "Within 15%" means RustCrypto ≥ 0.85 × the fastest provider.
  - Pure Rust would have to pass on both operations. It passes on neither, on
    any platform.

## Results per chip (generic/default build)

GB/s median at each size; ns per packet and the round min-max at 1408 B. The
x86 `v3` builds and the pure-Rust AEGIS builds follow these tables; every row
of every build is in `results/`.

### A: AMD Zen 2 (Ryzen 7 3800X), build `generic`

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 24.80 | 84.61 | 108.79 | 129.67 | 13 | 108.38-108.97 |
| rustcrypto | aes-256-gcm | seal | 0.64 | 1.85 | 2.16 | 2.40 | 651 | 2.16-2.17 |
| rustcrypto | aes-256-gcm | open | 0.59 | 1.77 | 2.10 | 2.35 | 671 | 2.09-2.11 |
| ring | aes-256-gcm | seal | 0.81 | 3.16 | 3.76 | 4.48 | 374 | 3.75-3.77 |
| ring | aes-256-gcm | open | 0.72 | 3.02 | 3.61 | 4.32 | 390 | 3.61-3.62 |
| aws-lc-rs | aes-256-gcm | seal | 0.49 | 2.39 | 3.32 | 4.36 | 425 | 3.30-3.33 |
| aws-lc-rs | aes-256-gcm | open | 0.50 | 2.45 | 3.26 | 4.23 | 432 | 3.24-3.27 |
| rustcrypto | chacha20-poly1305 | seal | 0.04 | 0.33 | 0.60 | 1.29 | 2329 | 0.60-0.61 |
| rustcrypto | chacha20-poly1305 | open | 0.04 | 0.33 | 0.61 | 1.28 | 2326 | 0.60-0.61 |
| ring | chacha20-poly1305 | seal | 0.44 | 1.73 | 2.14 | 2.74 | 658 | 2.14-2.14 |
| ring | chacha20-poly1305 | open | 0.42 | 1.84 | 2.23 | 2.78 | 632 | 2.22-2.23 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.39 | 1.64 | 2.09 | 2.72 | 672 | 2.09-2.10 |
| aws-lc-rs | chacha20-poly1305 | open | 0.42 | 1.87 | 2.25 | 2.77 | 625 | 2.25-2.26 |
| aegis-c | aegis-128l | seal | 1.65 | 8.69 | 12.75 | 17.27 | 110 | 12.73-12.77 |
| aegis-c | aegis-128l | open | 1.80 | 8.02 | 11.21 | 15.22 | 126 | 11.14-11.34 |
| aegis-c | aegis-256 | seal | 1.50 | 6.72 | 8.95 | 11.19 | 157 | 8.92-8.99 |
| aegis-c | aegis-256 | open | 1.66 | 6.03 | 8.19 | 10.10 | 172 | 8.15-8.20 |

### B: AMD Zen 5 (Ryzen AI Max+ 395), build `generic`

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 53.38 | 161.31 | 163.72 | 254.22 | 9 | 162.71-164.37 |
| rustcrypto | aes-256-gcm | seal | 0.77 | 2.76 | 3.85 | 4.69 | 366 | 3.85-3.85 |
| rustcrypto | aes-256-gcm | open | 0.69 | 2.76 | 3.90 | 4.56 | 361 | 3.90-3.90 |
| ring | aes-256-gcm | seal | 1.07 | 5.39 | 8.44 | 11.20 | 167 | 8.44-8.44 |
| ring | aes-256-gcm | open | 0.97 | 5.23 | 8.22 | 11.47 | 171 | 8.22-8.24 |
| aws-lc-rs | aes-256-gcm | seal | 0.98 | 5.40 | 10.05 | 21.07 | 140 | 10.04-10.06 |
| aws-lc-rs | aes-256-gcm | open | 1.15 | 5.64 | 10.27 | 19.48 | 137 | 10.26-10.30 |
| rustcrypto | chacha20-poly1305 | seal | 0.06 | 0.39 | 0.66 | 1.24 | 2118 | 0.66-0.67 |
| rustcrypto | chacha20-poly1305 | open | 0.06 | 0.40 | 0.68 | 1.24 | 2069 | 0.67-0.68 |
| ring | chacha20-poly1305 | seal | 0.38 | 1.96 | 2.42 | 3.06 | 581 | 2.42-2.44 |
| ring | chacha20-poly1305 | open | 0.37 | 1.79 | 2.27 | 2.99 | 621 | 2.26-2.27 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.37 | 1.92 | 2.41 | 3.05 | 583 | 2.41-2.42 |
| aws-lc-rs | chacha20-poly1305 | open | 0.37 | 1.78 | 2.17 | 2.99 | 650 | 2.16-2.17 |
| aegis-c | aegis-128l | seal | 1.68 | 9.42 | 14.03 | 19.71 | 100 | 14.02-14.03 |
| aegis-c | aegis-128l | open | 2.22 | 10.45 | 13.88 | 17.34 | 101 | 13.85-13.91 |
| aegis-c | aegis-256 | seal | 1.50 | 6.91 | 9.41 | 11.87 | 150 | 9.39-9.41 |
| aegis-c | aegis-256 | open | 2.02 | 7.69 | 9.46 | 11.27 | 149 | 9.44-9.46 |

### D: Intel Coffee Lake (Xeon E-2236), build `generic`

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 33.46 | 81.47 | 107.87 | 139.72 | 13 | 105.78-108.82 |
| rustcrypto | aes-256-gcm | seal | 0.75 | 1.94 | 2.21 | 2.37 | 636 | 2.19-2.24 |
| rustcrypto | aes-256-gcm | open | 0.70 | 1.89 | 2.15 | 2.34 | 654 | 2.14-2.18 |
| ring | aes-256-gcm | seal | 0.91 | 3.40 | 4.24 | 5.10 | 332 | 4.19-4.26 |
| ring | aes-256-gcm | open | 0.88 | 3.50 | 4.22 | 4.87 | 334 | 4.18-4.28 |
| aws-lc-rs | aes-256-gcm | seal | 0.62 | 2.82 | 3.83 | 5.00 | 367 | 3.78-3.88 |
| aws-lc-rs | aes-256-gcm | open | 0.62 | 3.00 | 3.88 | 4.77 | 363 | 3.81-3.95 |
| rustcrypto | chacha20-poly1305 | seal | 0.06 | 0.41 | 0.72 | 1.35 | 1950 | 0.71-0.73 |
| rustcrypto | chacha20-poly1305 | open | 0.06 | 0.41 | 0.72 | 1.34 | 1957 | 0.71-0.73 |
| ring | chacha20-poly1305 | seal | 0.50 | 1.81 | 2.12 | 2.64 | 663 | 2.10-2.14 |
| ring | chacha20-poly1305 | open | 0.48 | 1.89 | 2.22 | 2.63 | 634 | 2.21-2.24 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.44 | 1.72 | 2.07 | 2.63 | 680 | 2.00-2.10 |
| aws-lc-rs | chacha20-poly1305 | open | 0.48 | 1.90 | 2.22 | 2.64 | 633 | 2.18-2.26 |
| aegis-c | aegis-128l | seal | 1.53 | 8.30 | 12.33 | 17.12 | 114 | 12.22-12.50 |
| aegis-c | aegis-128l | open | 1.54 | 7.71 | 11.25 | 15.30 | 125 | 11.04-11.42 |
| aegis-c | aegis-256 | seal | 1.31 | 5.86 | 7.87 | 9.57 | 179 | 7.77-7.98 |
| aegis-c | aegis-256 | open | 1.34 | 5.45 | 7.39 | 9.28 | 190 | 7.32-7.49 |

### C: Apple M4, build `default`, run 1

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 37.72 | 83.99 | 103.36 | 108.38 | 14 | 102.21-103.84 |
| rustcrypto | aes-256-gcm | seal | 3.11 | 5.90 | 6.11 | 6.26 | 230 | 6.08-6.15 |
| rustcrypto | aes-256-gcm | open | 2.91 | 4.94 | 5.41 | 5.86 | 260 | 5.36-5.47 |
| ring | aes-256-gcm | seal | 1.43 | 5.37 | 6.84 | 8.04 | 206 | 6.67-6.95 |
| ring | aes-256-gcm | open | 1.67 | 4.74 | 6.12 | 7.40 | 230 | 6.04-6.15 |
| aws-lc-rs | aes-256-gcm | seal | 1.16 | 5.15 | 7.34 | 9.47 | 192 | 7.17-7.38 |
| aws-lc-rs | aes-256-gcm | open | 1.13 | 5.09 | 6.94 | 8.91 | 203 | 6.87-7.01 |
| rustcrypto | chacha20-poly1305 | seal | 0.24 | 0.78 | 0.82 | 1.11 | 1718 | 0.82-0.82 |
| rustcrypto | chacha20-poly1305 | open | 0.24 | 0.73 | 0.79 | 1.09 | 1779 | 0.77-0.79 |
| ring | chacha20-poly1305 | seal | 0.44 | 1.74 | 1.92 | 2.21 | 732 | 1.89-1.94 |
| ring | chacha20-poly1305 | open | 0.41 | 1.42 | 1.67 | 2.12 | 843 | 1.64-1.69 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.39 | 1.66 | 1.88 | 2.20 | 748 | 1.85-1.90 |
| aws-lc-rs | chacha20-poly1305 | open | 0.39 | 1.40 | 1.67 | 2.12 | 844 | 1.64-1.68 |
| aegis-c | aegis-128l | seal | 2.08 | 10.59 | 15.51 | 20.86 | 91 | 14.95-15.63 |
| aegis-c | aegis-128l | open | 1.88 | 9.29 | 12.02 | 16.77 | 117 | 11.72-12.14 |
| aegis-c | aegis-256 | seal | 1.90 | 8.46 | 11.27 | 14.40 | 125 | 11.00-12.01 |
| aegis-c | aegis-256 | open | 1.72 | 6.89 | 8.05 | 10.16 | 175 | 7.97-8.15 |

### C: Apple M4, build `default`, run 2 (repeat on the same node)

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 38.06 | 84.59 | 102.44 | 106.87 | 14 | 101.25-103.16 |
| rustcrypto | aes-256-gcm | seal | 3.13 | 6.02 | 6.23 | 6.37 | 226 | 6.16-6.29 |
| rustcrypto | aes-256-gcm | open | 2.95 | 5.09 | 5.58 | 5.97 | 252 | 5.52-5.64 |
| ring | aes-256-gcm | seal | 1.46 | 5.50 | 6.71 | 8.19 | 210 | 6.62-6.93 |
| ring | aes-256-gcm | open | 1.70 | 4.81 | 6.18 | 7.50 | 228 | 6.13-6.21 |
| aws-lc-rs | aes-256-gcm | seal | 1.16 | 5.31 | 7.40 | 9.54 | 190 | 7.31-7.50 |
| aws-lc-rs | aes-256-gcm | open | 1.14 | 5.14 | 7.03 | 8.99 | 200 | 6.94-7.10 |
| rustcrypto | chacha20-poly1305 | seal | 0.24 | 0.78 | 0.82 | 1.12 | 1718 | 0.80-0.82 |
| rustcrypto | chacha20-poly1305 | open | 0.24 | 0.73 | 0.79 | 1.10 | 1778 | 0.79-0.79 |
| ring | chacha20-poly1305 | seal | 0.44 | 1.76 | 1.94 | 2.24 | 724 | 1.91-1.96 |
| ring | chacha20-poly1305 | open | 0.42 | 1.42 | 1.69 | 2.15 | 832 | 1.67-1.70 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.39 | 1.68 | 1.90 | 2.22 | 741 | 1.88-1.92 |
| aws-lc-rs | chacha20-poly1305 | open | 0.39 | 1.41 | 1.69 | 2.14 | 835 | 1.64-1.70 |
| aegis-c | aegis-128l | seal | 2.08 | 10.66 | 15.60 | 20.96 | 90 | 15.30-15.70 |
| aegis-c | aegis-128l | open | 1.89 | 9.33 | 12.10 | 16.85 | 116 | 11.92-12.26 |
| aegis-c | aegis-256 | seal | 1.91 | 8.54 | 11.24 | 14.45 | 125 | 11.10-11.43 |
| aegis-c | aegis-256 | open | 1.75 | 6.97 | 8.07 | 10.22 | 174 | 7.98-8.15 |

### E: Apple M1, build `default`

| Provider | Suite | Op | 64 B | 576 B | 1408 B | 8192 B | ns/pkt at 1408 | min-max GB/s at 1408 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| baseline | memcpy | copy | 22.77 | 50.40 | 63.33 | 73.86 | 22 | 62.87-64.13 |
| rustcrypto | aes-256-gcm | seal | 2.28 | 3.74 | 4.05 | 4.23 | 348 | 3.98-4.06 |
| rustcrypto | aes-256-gcm | open | 1.74 | 3.24 | 3.66 | 3.96 | 384 | 3.65-3.67 |
| ring | aes-256-gcm | seal | 1.15 | 4.11 | 5.01 | 5.74 | 281 | 4.97-5.01 |
| ring | aes-256-gcm | open | 1.39 | 3.68 | 4.60 | 5.43 | 306 | 4.58-4.62 |
| aws-lc-rs | aes-256-gcm | seal | 0.91 | 3.99 | 5.48 | 6.93 | 257 | 5.45-5.49 |
| aws-lc-rs | aes-256-gcm | open | 0.98 | 3.73 | 5.09 | 6.46 | 277 | 4.97-5.09 |
| rustcrypto | chacha20-poly1305 | seal | 0.14 | 0.52 | 0.54 | 0.75 | 2630 | 0.53-0.54 |
| rustcrypto | chacha20-poly1305 | open | 0.13 | 0.50 | 0.52 | 0.74 | 2723 | 0.52-0.52 |
| ring | chacha20-poly1305 | seal | 0.30 | 1.20 | 1.37 | 1.59 | 1028 | 1.37-1.37 |
| ring | chacha20-poly1305 | open | 0.29 | 1.02 | 1.22 | 1.53 | 1150 | 1.20-1.23 |
| aws-lc-rs | chacha20-poly1305 | seal | 0.28 | 1.16 | 1.35 | 1.59 | 1045 | 1.30-1.35 |
| aws-lc-rs | chacha20-poly1305 | open | 0.29 | 1.01 | 1.22 | 1.53 | 1153 | 1.21-1.22 |
| aegis-c | aegis-128l | seal | 1.40 | 7.39 | 10.76 | 14.40 | 131 | 10.73-10.76 |
| aegis-c | aegis-128l | open | 1.40 | 6.47 | 8.80 | 11.82 | 160 | 8.78-8.81 |
| aegis-c | aegis-256 | seal | 1.36 | 5.91 | 8.05 | 9.99 | 175 | 7.96-8.06 |
| aegis-c | aegis-256 | open | 1.20 | 4.63 | 5.87 | 7.24 | 240 | 5.85-5.87 |

## x86-64-v3 build against generic (1408 B, GB/s median, seal / open)

| Chip | Provider | AES-256-GCM generic | AES-256-GCM v3 | ChaCha20-Poly1305 generic | ChaCha20-Poly1305 v3 |
|---|---|---:|---:|---:|---:|
| A Zen 2 | rustcrypto | 2.16 / 2.10 | 2.01 / 1.95 | 0.60 / 0.61 | 1.20 / 1.19 |
| A Zen 2 | ring | 3.76 / 3.61 | 3.73 / 3.59 | 2.14 / 2.23 | 2.08 / 2.24 |
| A Zen 2 | aws-lc-rs | 3.32 / 3.26 | 3.35 / 3.25 | 2.09 / 2.25 | 2.11 / 2.24 |
| B Zen 5 | rustcrypto | 3.85 / 3.90 | 3.05 / 3.07 | 0.66 / 0.68 | 1.09 / 1.11 |
| B Zen 5 | ring | 8.44 / 8.22 | 8.35 / 8.46 | 2.42 / 2.27 | 2.43 / 2.30 |
| B Zen 5 | aws-lc-rs | 10.05 / 10.27 | 10.04 / 10.01 | 2.41 / 2.17 | 2.40 / 2.27 |
| D Coffee Lake | rustcrypto | 2.21 / 2.15 | 2.15 / 2.10 | 0.72 / 0.72 | 1.32 / 1.31 |
| D Coffee Lake | ring | 4.24 / 4.22 | 4.21 / 4.18 | 2.12 / 2.22 | 2.12 / 2.22 |
| D Coffee Lake | aws-lc-rs | 3.83 / 3.88 | 3.83 / 3.91 | 2.07 / 2.22 | 2.08 / 2.22 |

- **ring and aws-lc-rs:** unchanged, within 3%. Their assembly is chosen at
  run time either way.
- **RustCrypto AES-256-GCM gets slower with `x86-64-v3`:** 7% on Zen 2, 3% on
  Coffee Lake, 21% on Zen 5. The Q1 verdict is the same on either build (54%,
  51% and 30% of the fastest). The cause was not investigated; it is a
  property of these crate versions and this rustc.
- **RustCrypto ChaCha20-Poly1305 has a fixed cost of about 1.3-1.4 µs per
  packet in the generic x86 build.**
  - At 64 B it takes 1449 ns on Zen 2, against 148 ns for ring. The v3 build
    cuts that to about 0.34 µs, still more than 2x ring.
  - ChaCha20-Poly1305 is K5P's suite only for CPUs without hardware AES, which
    we don't own, so this doesn't affect Q1.
  - It does mean pure-Rust ChaCha shouldn't be the x86 fallback without more
    work. Cause not investigated.

## AEGIS (benchmark only; outside the Q1 rule)

There is no audited Rust AEGIS, so AEGIS stays out of a release
(Q9). The `aegis` 0.9.22 crate was measured in two builds, which can't share a
binary:

- **`aegis-c`:** the default build, the crate's bundled C library (libaegis)
  compiled by `cc` at `-O3`. It picks its AES-NI or ARMv8 Crypto path at run
  time.
- **`aegis-rust`:** the `pure-rust` feature. It picks hardware AES **at
  compile time** (`target_feature = "aes"`):
  - generic x86_64 target: software AES;
  - `-C target-cpu=x86-64-v3 -C target-feature=+aes,+pclmulqdq` (build
    `v3aes-aegis-rust`): AES-NI;
  - `aarch64-apple-darwin`: the target already enables AES, so the default
    build is hardware.

Both builds passed the same draft-irtf-cfrg-aegis-aead-18 known answers, and
their corpus fingerprints matched each other and every other machine.

GB/s median at 1408 B (seal / open), with the fastest AES-256-GCM on the same
chip for scale:

| Chip | AEGIS-128L, C | AEGIS-256, C | AEGIS-128L, pure Rust, hw AES | AEGIS-256, pure Rust, hw AES | AEGIS-128L, pure Rust, generic x86 (soft AES) | Fastest AES-256-GCM |
|---|---:|---:|---:|---:|---:|---:|
| A Zen 2 | 12.75 / 11.21 | 8.95 / 8.19 | 4.93 / 4.82 | 9.02 / 7.99 | 0.15 / 0.15 | 3.76 / 3.61 |
| B Zen 5 | 14.03 / 13.88 | 9.41 / 9.46 | 7.90 / 8.23 | 9.43 / 9.30 | 0.23 / 0.23 | 10.05 / 10.27 |
| D Coffee Lake | 12.33 / 11.25 | 7.87 / 7.39 | 5.97 / 6.03 | 8.15 / 7.77 | 0.14 / 0.14 | 4.24 / 4.22 |
| C Apple M4 (run 1) | 15.51 / 12.02 | 11.27 / 8.05 | 12.88 / 10.86 | 9.89 / 7.46 | n/a | 7.34 / 6.94 |
| E Apple M1 | 10.76 / 8.80 | 8.05 / 5.87 | 9.67 / 8.22 | 6.55 / 5.16 | n/a | 5.48 / 5.09 |

- **AEGIS-128L (C) against the fastest AES-256-GCM at 1408 B:**
  - 3.4x on Zen 2, 2.9x on Coffee Lake, 2.1x on M4, 2.0x on M1, 1.4x on Zen 5;
  - larger at 64 B (Zen 2: 1.65 against 0.81 GB/s).

  The gain is largest on the fleet we have, where AES-GCM is weakest. That is
  the "large gain" case that Q9 names.
- **Pure-Rust AEGIS with hardware AES:**
  - AEGIS-256 matches the C build on x86 and reaches 81-93% of it on Apple;
  - AEGIS-128L reaches 39-59% of C on x86 and 83-93% on Apple.

  The pure-Rust 128L code is the weak spot.
- **A distro-style pure-Rust AEGIS binary** (generic x86_64, no
  `target_feature=aes`) runs software AES at 0.11-0.23 GB/s. A Rust AEGIS we
  fund an audit for would need run-time CPU dispatch, as RustCrypto's `aes`
  and libaegis already have.

## Correctness (all runs, all builds)

Every build on every machine passed these checks before timing:

- 8 known-answer checks: NIST CAVP GCM, RFC 8439 §2.8.2, and
  draft-irtf-cfrg-aegis-aead-18 A.2.4 and A.3.4;
- 720 cross-provider seal agreements;
- 3600 cross-opens;
- 5208 rejections of a flipped bit in the ciphertext, tag, AAD or nonce.

The per-algorithm corpus fingerprints were identical across all builds and all
five machines:

| Suite | Fingerprint |
|---|---|
| aes-256-gcm | c2c196291aa0169e |
| chacha20-poly1305 | ee72f0dfc679caa6 |
| aegis-128l | 762e8b3e582d6b1f |
| aegis-256 | df87419b5075c57d |

## Licences

`cargo deny --all-features check licenses` passes against the company
allowlist: `deny.toml`, confidence threshold 0.95, no exceptions. The full
output is in `deny-licenses.txt`.

- **No OpenSSL:** aws-lc-sys 0.47.0 doesn't need it, so `OpenSSL` is not on
  the list.
- **Outside the allowlist, but only as alternatives:**
  - `MIT-0` in aws-lc-sys's `(Apache-2.0 OR ISC OR MIT-0)`;
  - `MIT-0` and `CC0-1.0` in `dunce` (`CC0-1.0 OR MIT-0 OR Apache-2.0`, a
    build-time dependency of aws-lc-sys).

  An allowlisted choice satisfies both expressions, so nothing was excepted.
- **Unused entries:** cargo-deny notes that Zlib, Unicode-3.0, BSL-1.0,
  BSD-2-Clause and 0BSD are on the list but match no crate here. That is a
  warning, not a failure.
- **AEGIS:** the `aegis` crate is MIT, approved in the release review for this
  benchmark only.

## Re-running

See `README.md`. These results come from an earlier commit of the code. Benchmarks
run on idle nodes, pinned for known hardware. Re-measure after phase 1 rather
than reuse these numbers for other questions.
