# k5p-ref

An independent reference implementation of K5P v1, written from `spec/k5p-v1.md` alone. It exists to be a second implementation that the Rust core must agree with byte for byte, and to generate the spec's test vectors (§10).

**It is a test oracle, never used in production.** It is slow, not constant time, and keeps secrets in ordinary Python objects.

## Independence

- Written only from the spec. No Rust in this repository, no formal model, and no other implementation was read.
- No third-party packages: Python 3 standard library only. Every primitive is written here from its standard (X25519 from RFC 7748, ML-KEM-768 from FIPS 203, AES-256-GCM from SP 800-38D, ChaCha20-Poly1305 and XChaCha20-Poly1305 from RFC 8439 and draft-irtf-cfrg-xchacha, HKDF from RFC 5869). SHA-256, SHA-3, SHAKE, HMAC and BLAKE2s come from `hashlib` and `hmac`.
- Every primitive passes its official known-answer tests before anything uses it (`tests/test_primitives.py`; the NIST files used are in `tests/kat/`, with their source URLs). A failing KAT stops the test run and the vector generator.
- Where the spec was unclear, the question went to the spec's authors, and the spec was made exact.

## Use

```
python3 -I run.py test       # the KATs first, then everything else
python3 -I run.py vectors    # regenerate vectors/ (runs the KATs first)
```

## Layout

| Path | What |
|---|---|
| `k5pref/primitives/` | the primitives of spec §1 |
| `k5pref/handshake.py` | §3 symmetric state; INIT, RESP and CONF; the biscuit; cookies; the join key; the initiator |
| `k5pref/responder.py` | the responder: §4.1 steps 1-8, RESP, CONF, cookie request, §9.2's memory |
| `k5pref/budgets.py` | §4.6 source levels, principal budgets, the duplicate filter |
| `k5pref/fragments.py` | §4.8 fragments, the seen-set and reassembly |
| `k5pref/transport.py`, `keyupdate.py` | §6 transport packet and session; §4.5 lane keys and §7 key update |
| `k5pref/control.py`, `pairkey.py` | §8.1 control frames; §8.2-§8.6 pair-key exchange and its two state machines |
| `k5pref/fixtures.py` | §10's fixed inputs |
| `k5pref/vectors.py` | the vector generator (positive sets V1-V8, V10, V11, V13-V15, V18) |
| `k5pref/negatives.py` | the negative vectors that need one end and the wire |
| `k5pref/clock.py` | §10's clock rule: two machines with every §5, §8.4 and §9.1 timer running; V9, V12 (with N35, N41), V16, V16b, V17, N45, N46 |
| `k5pref/scenarios.py` | two machines stepped by hand: N10, N11, N34, N34b, N42-N44 |
| `vectors/` | one `.json` and one `.txt` per vector set; `n-negatives` and `n-scenarios` hold the negatives |
| `k5pref/cplane/` | the control plane (`spec/k5p-control-v1.md`): §1 keys and signatures, §3 the state, §2/§4.3 entries and acceptance, §6-§10 objects, tier 1's generator |
| `cases/control/` | the control-plane case files (K5net's; they decide outcomes), copied unchanged |
| `vectors/control/tier1/` | the control-plane tier 1 bytes, one `.json` and one `.txt` per case (`python3 -I run.py control`) |
| `vectors/control/tier2/` | tier 2 (part KD): each case's objects, this reference's machine log (`k5pref/cplane/machine.py`) and end state, compared with the case |

## What a vector file holds

Positive sets: every intermediate value §10 asks for (each `h` and `ck` after each mix step, on both sides, which `tests/test_vectors.py` checks are equal), each sealed field, `mac1`, `mac2`, the biscuit, `th`, the session secrets, lanes 0 and 1 for phases 0 to 5, CONF, ACK, and the per-phase transport packets, for suites 1 and 2. Negative sets: each input, the result the spec requires, what k5p-ref observed, and the step that rejected it (for example `4.1/4` is §4.1 step 4). Where a negative was scaled down to run in pure Python, or needs a file outside `k5p-v1.md`, its record says so.

`tests/test_coverage.py` checks that every V and N id in §10's tables appears in a vector file.
