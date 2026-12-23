# Scaffolding

The repository layout the crates are built in: their manifests, lints, licence files
and the gate. This page was written when every crate was still empty; the crates have
been filled in since (`README.md` says what each is now). The crate table below lists
only the first ten crates and their lint attributes; `k5-enclave`, `k5-net-io` and
`docs/unsafe.md` say where `unsafe` is allowed today.

## What exists

### Crates (`crates/`)

| Package | Target | Lints |
|---|---|---|
| `k5-p` | lib `k5p` | `#![forbid(unsafe_code)]` |
| `k5-p-crypto` | lib `k5p_crypto` | `#![forbid(unsafe_code)]` |
| `k5-net-path` | lib `k5net_path` | `#![forbid(unsafe_code)]` |
| `k5-net-io` | lib `k5net_io` | `#![deny(unsafe_op_in_unsafe_fn)]`; `unsafe` allowed, each block justified |
| `k5-net-ctl` | lib `k5net_ctl` | `#![forbid(unsafe_code)]` |
| `k5-net-relay` | lib `k5net_relay` | `#![forbid(unsafe_code)]` |
| `k5-net-client` | lib `k5net_client` | `#![forbid(unsafe_code)]` |
| `k5-net-stream` | lib `k5net_stream` | `#![forbid(unsafe_code)]` |
| `k5-net-traffic` | lib `k5net_traffic` | `#![forbid(unsafe_code)]` |
| `k5-net` | bin `k5net` | `#![forbid(unsafe_code)]` |

Every crate also opts into the workspace lints: `missing_docs` (warn, so an error under
`-D warnings`) and `clippy::undocumented_unsafe_blocks` (deny), which makes the
`// SAFETY:` comment in `k5-net-io` mandatory.

Each crate has:
- `Cargo.toml` with the metadata of the Published Crate Standard: `description`,
  `license`, `repository`, `homepage` (the crate's folder), `documentation` (docs.rs),
  `readme`, `keywords`, `categories`, `rust-version`, `edition` and `include`. Shared
  fields come from `[workspace.package]` (version 0.0.0, edition 2024, Rust 1.99,
  `MIT OR Apache-2.0`, the repository URL, the `include` list);
- **`publish = false`**, set in the crate's own manifest, but for the four crates on
  crates.io (`k5-p-crypto`, `k5-p`, `k5-net-path`, `k5-net-relay`), which don't have it.
  Nothing is published from a working tree;
- `README.md`, opening with the Experimental banner, then what the crate will hold, its
  status, MSRV, licence, an Issues link and the Security line;
- `CHANGELOG.md` with an `Unreleased` section;
- `LICENSE-MIT` and `LICENSE-APACHE` as symlinks to the root files. `cargo package`
  follows them, so the `.crate` carries the real texts.

`cargo package --list` gives the same files for every crate: `src/` (`lib.rs`, or
`main.rs` for `k5-net`), `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `README.md`,
`CHANGELOG.md`, both licence files and `.cargo_vcs_info.json`.

### Repository root

- `LICENSE-MIT` and `LICENSE-APACHE` (copyright "the k5net authors");
- `SECURITY.md`: private reporting through GitHub private vulnerability reporting, never a
  public issue; says the protocol has not had an outside security review and that
  design reports are welcome;
- `README.md` with the crate table;
- `deny.toml` (unchanged);
- `supply-chain/` for cargo-vet 0.10.3: every dependency version in `Cargo.lock` is
  recorded. Five public sets of supply-chain audits are imported (mozilla, google,
  bytecode-alliance, isrg, zcash); 25 crates are covered by them and 114 are recorded
  exemptions; this repository has written no audit of its own. The gate runs
  `cargo vet --locked`, which reads `supply-chain/imports.lock` and fetches nothing.
  It is a record of versions, not a security or cryptography review;
- `scripts/check.sh`, the gate.

`bench/cipher` and `spikes/*` stay workspace members, unchanged.

## The gate

`scripts/check.sh`, run on a compute node (never on a dev Mac), in two shards that are
two jobs (each step is in exactly one; the top of `scripts/check.sh` says what each
shard runs). `scripts/check.sh` with no argument is still the
whole gate in one run.

```
<runner> run --sha <commit> --stall-timeout off --needs rust@1.99.1,cmake@3,node@22 --mem 16G -- bash -c 'set -o pipefail; bash scripts/gate.sh --shard 1/2'
```

Steps, in order; `set -euo pipefail` stops at the first failure:

1. `cargo fmt --check -p <each crate>`;
2. `cargo clippy -p <each crate> --all-targets --locked -- -D warnings`;
3. `cargo nextest run -p <each crate> --locked`, then `cargo test -p <each crate> --locked --doc`;
4. `RUSTDOCFLAGS="-D warnings" cargo doc -p <each crate> --no-deps --locked`;
5. `cargo deny --all-features check` over the **whole workspace** (licences, bans,
   sources, advisories), with cargo-deny 0.22.0 installed into the target dir if the node
   has none;
6. `cargo package --list --locked -p <crate>` for each crate, printed.

"Each crate" is every directory under `crates/`, found when the script runs, so a new
crate is covered without editing it.

**Why the compile steps are scoped to `crates/`:** the older measurement code fails the
workspace-wide fmt, clippy and rustdoc checks, and is left as it is:

| Member | fmt | clippy `-D warnings` | rustdoc `-D warnings` |
|---|---|---|---|
| `bench/cipher` | fails (`build.rs` and six of seven source files) | fails: 2 × `collapsible_if` in `build.rs` | passes |
| `spikes/linux-tun` | fails (all five source files) | fails: `chunks_exact` with a constant size, manual `is_multiple_of` (`pkt.rs`) | fails: an unresolved link and two unclosed HTML tags (`probes.rs`) |
| `spikes/quinn-keys` | fails (both source files) | fails: 6 lints (`large_enum_variant`, 3 × `collapsible_if`, `while_let_loop`, `needless_range_loop`) | passes |

`cargo test --workspace --locked` passes on Linux. `spikes/linux-tun` builds only on
Linux, which is a second reason to keep the gate on `crates/`: scoped like this it does
not depend on the node's OS. It has passed on Linux x86-64 and macOS arm64.

`cargo deny` warnings that are not failures: two `getrandom` versions (0.2 through `ring`,
0.4 through `quinn-proto`'s `rand`), and three allowlisted licences that no dependency
uses yet (`0BSD`, `BSD-2-Clause`, `BSL-1.0`).

### Mutation scripts

A mutation script (`mutate.sh` or `mutate-*.sh`; most are in `scripts/`, some sit beside
the tests they are for) changes one place in the code at a time and shows that a test
fails for it. No gate runs them (they take too long), so the gate has a step that keeps them from
going stale unseen: `scripts/check-mutations.py` reads every script and the code,
applies nothing, runs no test, and fails for each mutation whose text is no longer in
its file exactly once, and for each script it cannot read. The pre-check runs it too.

For that, every script declares its mutations in one shape, described at the top of
`scripts/check-mutations.py`:

```
mutate "the name" FILE 'the text there now' 'the text put in its place' [+ FILE 'old' 'new']... [what the script's own function takes]
```

`scripts/mutate-apply.py FILE OLD NEW [+ FILE OLD NEW]...` applies one, or stops when a
text is not found exactly once. A script's function may call it or do the same itself.

## Deliberately absent

- **Any logic.** No protocol, crypto, networking, I/O, configuration or CLI parsing. The
  protocol crates are written from the spec, after the formal models, by a different
  builder.
- **Dependencies.** None of the crates under `crates/` has one. Every crate added later
  goes to the release review first.
- **Examples and feature tables in the READMEs.** The Standard asks for a compiling
  example and a feature table; there is nothing to show yet.
- **`cargo vet` in the gate.** `supply-chain/` is initialised only; adding `cargo vet
  --locked` to the gate, and audits or imports for the real dependencies, is a later step.
- **Issue templates and labels.** The README links (`issues/new?labels=<crate>&
  template=<crate>.yml`) are placeholders until the forms and labels exist in the repo.
- **Private vulnerability reporting** has to be turned on in the GitHub repository
  before it goes public; `SECURITY.md` points to it.
- **Release tags, signing and an SBOM.** They come with the first publish.
