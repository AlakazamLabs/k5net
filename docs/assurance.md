> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# What checks what

For each crate and each specification, what checks it, with counts made by commands.
Nothing here is a security review: the protocol and the code have had none from outside
the project. Every check below is our own. Where something is not checked, the table says
so.

The checks, and what each does and doesn't show:

- **Rust tests** (`cargo nextest`, doc tests with `cargo test --doc`). Run by the gate on
  every commit. They show the cases they run pass, and no more.
- **Vectors and the reference's agreement.** The reference implementation
  (`tools/k5p-ref/`, Python standard library only, written from the specifications alone)
  makes the vector files; the Rust tests read them and must give the same bytes and
  outcomes. Two implementations agreeing on the cases run; not a proof that either is
  right. [docs/agreement.md](agreement.md) lists each vector file, whether the copy
  here is byte for byte the reference's, and which Rust files read it.
- **Interop scenarios** (`tools/k5p-ref/interop/`): the reference's peer and `k5-p`'s
  peer run a scenario over a socket, each way round; the transcript must equal the
  committed oracle. K5P only.
- **Fuzz targets** (`fuzz/`): a mutational driver with no dependency outside this
  workspace. The gate runs every target for 30 seconds on a fixed seed: that shows each
  target builds and runs, **it is not a fuzzing campaign**, and no longer campaign's
  results are recorded in this repository.
- **Models and monitors** (`model/checker/`): explicit-state checkers of a part of a
  specification, written separately from the Rust code. Where a monitor judges a log the
  Rust code writes, the gate runs it. They check the properties they state, over the
  bounded state space they explore.
- **Mutation scripts** (`scripts/mutate-*.sh` and beside some tests): each changes one
  place in the code and shows that a test fails. **The gate does not run them**; it checks that each mutation's text is still in the code
  (`scripts/check-mutations.py`). The counts below say how many exist, not that they
  were all run on this commit.

## By crate

| Crate | Rust tests | Doc tests | Vector files read | Fuzz targets | Mutations (scripts) | Models and monitors | Notes |
|---|---|---|---|---|---|---|---|
| `k5-control` | 57 | 0 | 73 | 11 | 17 (5) | none | ML-DSA-65 agrees with the reference's own implementation and is cross-checked against AWS-LC (`tests/cross.rs`); fuzz target `control_mldsa_differential`. |
| `k5-enclave` | 28 | 0 | 2 | 1 | 22 (2) | none | The Secure Enclave tests run on macOS only (a gate step for the Mac approver). |
| `k5-net` | 536 | 2 | 94 | 7 | 387 (52) | none | The daemon: whole-daemon tests, the soak tests (two minutes, and the whole stack 180 s), the policy vectors and their differential test, the reference's relay and paths records replayed through daemons. |
| `k5-net-client` | 0 | 0 | 0 | 0 | 0 (0) | none | **Unchecked: an empty placeholder, no code and no tests.** |
| `k5-net-ctl` | 20 | 0 | 0 | 3 | 5 (3) | none | No vectors and no model. |
| `k5-net-io` | 160 | 0 | 0 | 7 | 3 (2) | none | Host tests that need a real TUN or utun are built by the gate and run only on machines lent for it (`HOST-TESTS.md`); **not run on every commit**. |
| `k5-net-path` | 160 | 0 | 12 | 1 | 98 (10) | `paths_check.py`: the model's walks through the real path manager, judged by its monitor (`scripts/paths-monitor.sh`, `tests/paths_monitor.rs`) |  |
| `k5-net-relay` | 86 | 0 | 10 | 1 | 50 (9) | none | The reference's relay vectors (`spec/vectors/relay-*`). |
| `k5-net-stream` | 0 | 0 | 0 | 0 | 0 (0) | none | **Unchecked: an empty placeholder, no code and no tests.** |
| `k5-net-traffic` | 48 | 0 | 0 | 1 | 0 (0) | none | No vectors and no model; its tests and one fuzz target. |
| `k5-node` | 429 | 0 | 243 | 0 | 271 (41) | none | Replays the reference's node records (`vectors/control/ref/node/`) and the tier 2 cases through the node. |
| `k5-p` | 548 | 1 | 54 | 21 | 222 (26) | `filter_check.py` (the duplicate filter: its walks replayed through the real gate, `tests/gate_model.rs`) and `lane_check.py` (key update: through the real lane, `tests/lane_model.rs`), each with its own mutations | Interop: every scenario both ways (below). Vectors: K5P's and part of the relay's. |
| `k5-p-crypto` | 27 | 0 | 0 | 21 | 0 (0) | none | No reference vectors of its own: known-answer tests from the standards (RFCs, NIST), and the two fast providers checked against the development provider (`tests/equivalence.rs`, a gate step with both providers). |
| `k5-roster` | 92 | 0 | 172 | 3 | 70 (15) | the control monitors (`control_check.py`, `control_reroot.py`, `control_kd.py`, `control_kc_time.py`, `control_kc_signer.py`) judge the logs this crate's tests write for the tier 2 cases |  |
| `k5-signer` | 22 | 0 | 29 | 1 | 26 (6) | `control_kc_signer.py` judges the signer cases' logs (written through `k5-roster`'s tests) |  |
| all | 2213 | 3 | | 44 targets | 1,182 mutations (120 scripts) | | |

Where the numbers come from:

- **Rust tests:** `cargo nextest list --locked -p <every crate> --message-format oneline`,
  counted by package: the default-feature set. Tests
  behind a feature (`k5-p`'s `test-hooks`, `k5-p-crypto`'s provider tests, `k5-roster`'s
  `long-tests`, `k5-net`'s development features) are not in these counts; the gate runs
  them in steps of their own. **Doc tests:** `cargo test --locked -p <crate> --doc --
  --list`, the same job.
- **Vector files, fuzz targets, mutations:** `python3 -I scripts/assurance-counts.py`
  (it reads the tree): a vector file counts for a crate when a Rust file of that crate
  reads it (scripts/agreement.py's reading); a fuzz target counts for every crate its
  file imports, so the column sums to more than the 44 targets; a mutation counts for the
  crate of the first file it changes (the rest change files outside `crates/`).
- **Models and monitors:** the steps of `scripts/check.sh` that run `model/checker/`.

## By specification

| Specification | Vector files (made by the reference) | The reference agrees with | Interop | Models and monitors | Not checked |
|---|---|---|---|---|---|
| `spec/k5p-v1.md` (K5P) | 55 in `spec/vectors/` (not `relay-*`) | 53 of the 55 are read by `k5-p`'s and the daemon's tests; `n86-peer-control-only` and `n88-give-up-after-run` only as fuzz seeds (`k5-p`'s `tests/clocked.rs` has tests for rows N86 and N88, but no Rust file opens those two files) | 18 scenarios, 33 runs each way, 32 oracle transcripts | duplicate filter and key update (`filter_check.py`, `lane_check.py`) | the handshake as a whole has no model checker here; no outside review |
| `spec/k5p-control-v1.md` (control plane) | 130 in `vectors/control/ref/`; 199 case files that say what each is | `k5-control`, `k5-roster`, `k5-signer`, `k5-node`, `k5-net`: 121 of the 130 read, the rest named below | none | five control monitors (KA, KB, KD, KC time, signer) on the tier 2 logs | 9 reference files no Rust test reads (`docs/agreement.md`); one value of CN201 (g)'s record is wrong (below); no outside review |
| `spec/k5p-paths-v1.md` (paths) | 12 in `spec/vectors/paths/` | all 12 are read by `k5-net-path`'s and `k5-net`'s tests | none | `paths_check.py`, properties PA1 to PA4, PA6 and PA8, on the real path manager | PA5 and PA7 are not in the checker; one step of PN63 is wrong in the code (below); no outside review |
| `spec/k5p-relay-v1.md` (relay) | 13 `spec/vectors/relay-*` | 12 of the 13 are read by `k5-net-relay`'s and `k5-net`'s tests (and `k5-p`'s for `relay-step4`); `relay-draft-19` only as fuzz seeds | none | **none**: the spec's section 10 says what a model must cover; there is no checker for it here | no model; no outside review |
| `spec/k5net-policy-v1.md` (policy) | 45 in `vectors/policy/` | `k5-net` reads all 45 (`tests/policy_vectors/`), with a differential test | none | **none** | no model; no outside review |

Counts: `ls spec/vectors/*.json | grep -v /relay | wc -l` (55), `ls spec/vectors/relay*.json
| wc -l` (13), `ls spec/vectors/paths/*.json | wc -l` (12), `find vectors/control/ref -name
'*.json' | wc -l` (130), `find vectors/control -name '*.json' -not -path '*/ref/*' | wc -l`
(199), `find vectors/policy -name '*.json' | wc -l` (45). The scenario and oracle counts are
the interop step's own (`tools/k5p-ref/interop/scenarios/*.json`, their `suites`, and
`tools/k5p-ref/interop/oracle/`).

## The agreement report

[docs/agreement.md](agreement.md), printed by `python3 -I scripts/agreement.py`. In
short: 454 vector files; 453 are byte for byte the reference's own copy. One,
`vectors/policy/ref/av5.json`, has no reference copy to compare with.

436 are read by a Rust test, 3 only as fuzz seeds, and 15 by no Rust code. Of those 15,
nine are reference outputs (four node records, three spec-led records, two negative byte
rows) and six are case files that are inputs to both implementations. The interop
scenarios: 18 files, 33 runs, every one run both ways by the gate.

That the Rust code **agrees** with each file it reads, and with every interop transcript,
is what the gate's test and interop steps show on each commit: they fail on any
difference in what they compare. **Two known differences are not compared;** the
test beside each names it:
- `vectors/control/ref/node/node-asks-behind-the-door.json` (CN201), case (g): **the
  record is wrong, and is to be corrected in the reference.** A suspended machine's own
  operator vetoes the key that approved a held re-root. The control specification's
  section 4.3 has that machine drop the re-root, and `k5-node` does; the record leaves it
  held at the end.
- `spec/vectors/paths/pn63-the-door.json` (PN63), a second candidate list within 5
  seconds, on a newer normal session: **the code is wrong, and is to be fixed.** The paths
  specification's section 7.1 applies at most one list per 5 seconds for each table, and
  normal sessions with one peer share a table; the record has the second list wait.
  `k5-net-path` counts the 5 seconds on one session, so it applies the first list of each
  newer normal session at once. In practice a peer that makes new sessions quickly can have
  its list replaced, and new paths probed, more often than every 5 seconds. Each path still
  gets only the small probes, under the budget for each destination IP. In PN63's run
  nothing that is sent depends on it.
