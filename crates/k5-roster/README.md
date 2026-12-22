> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-roster

What one machine does with the control plane's objects (`spec/k5p-control-v1.md`): the
log it keeps and the verdict it gives on each thing it is handed. `k5-control` says what
the objects are as bytes; this crate says what a machine does with them. No I/O, no
clock, no randomness: objects and seconds come in, verdicts come out.

**Status:** five modules.
- The log (`log`: §2.4, §4.1, §4.2): acceptance, kept entries and the walk back, fork
  proofs and the freeze, the limits on what is kept and on a walk back (64 steps a
  round, 256 entries a peer, never below the last re-root), the carried-removal list,
  and what is saved for a restart.
- The re-root (`reroot`: §4.3, §5.4): the four steps against the base, the held forms
  and their holds, vetoes, a signer's objection, the hubs' answers at a hold's end, the
  re-root conflict alarm, and what is saved. The caller is the clock: it says how many
  seconds have run and hands over each hub's answer.

- Suspension notices and break-glass passes (`notice`: §7, §10, §3.6): which notice a
  machine acts on, keeps or refuses; what ends one (a removal, a key replacement, a
  reinstate, a re-root); the 64 for each key; a lift that is never undone; a pass's
  eight steps and what ends it. Fetching the entries up to a pass's `head` is the
  caller's.
- Time (`time`: §6): which heartbeat is accepted, `top` and `est`, the lowering rule
  and its cap, the operator's settle, whether a lease holds, and what a re-root does to
  time. The caller is the clock, and it writes `top` and `est` to disk when §6.3 says.

- Fetching large entries (`fetch`: §8.1): the bookkeeping only, with no bytes in it.
  It says whom to ask for which part, what a part that arrives is (taken, dropped, a
  miss), when a peer is barred, and which fetch starts next; the daemon sends the
  frames and reads and writes the disk.

Not here: the frames themselves and their rate limits (§8.2), the per-peer lease states of §6.4 (this crate answers
"does a lease of so many seconds hold"; which peer and which path is the daemon's), and
the signer's own rules.

## How it is tested, and what that shows

The vector cases of `vectors/control/tier2/` each give a sequence of events and the log
a machine must write. A test harness (`tests/judge/`, not shipped) builds the real
signed objects of each case, gives them to this crate, and prints the log in the case's
format. Two checks:

1. **The log equals the case's own trace, line for line.**
2. **The model's monitor, run as an outside program on that log, passes it**
   (`scripts/check.sh`; the monitors are in `model/checker/`, copied unchanged from the
   model's branch, and their being there says nothing about the model's own audit, which
   is still owed).

What that shows, said plainly: this code is by the author of the model, and it is judged
by the same author's monitor. So the checks show the code does what that author read the
specification to say, not that the reading is right. **The independent leg is the
reference implementation,** built by someone else from the specification alone, which
passed the same cases. Because both logs must equal the case traces line for line, this
crate's log and the reference's are equal too. That is the tie.

Beside the tier 2 cases: the tier 1 cases' `expect` lines on the reference's own bytes
(`tests/tier1.rs`), NEG-CN31, NEG-CN32 and NEG-CN64 (`tests/fetch.rs`, `tests/limits.rs`,
`tests/kb.rs`), and two fuzz targets (`fuzz/src/targets/roster.rs`).

The harness signs with fixed TEST keys (the seeds of `vectors/control/inputs.json`).
They are not keys of any network.

## crates.io

Not planned for crates.io: it is part of the k5net daemon and stays `publish = false`.
