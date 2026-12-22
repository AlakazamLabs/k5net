# model/checker

Explicit-state checkers of the specification's rules, and the monitors that judge a log
against them. The gate (`scripts/check.sh`) runs them.

- `filter_check.py`, `lane_check.py`: K5P's duplicate filter and key update.
- `paths_check.py`: the path rules (`spec/k5p-paths-v1.md`), properties PA1 to PA4, PA6
  and PA8.
- `control_check.py` (part KA: entries, forks, the freeze), `control_reroot.py` (KB:
  re-roots, holds, vetoes), `control_kd.py` (KD: notices, removals, passes),
  `control_kc_time.py` (KC: a machine's time and lease), `control_kc_signer.py` (the
  signer's own rules), with `control_trace.py`, which they import.

A judge that meets a line it cannot read (an unknown word, change kind or name, or a case
newer than itself) says so, ends with `RESULT: NOT JUDGED` and exit status 2, and never
with a Python traceback.

They are judges for the gate. A checker explores the bounded state space it states and
checks the properties it names; it is not a proof of the specification, and no one
outside the project has reviewed these models.

## Running them

Run them from the repository root, without `python3 -I` (the control checkers import
`control_trace` from beside them).

- **Explore:** `python3 model/checker/<checker>.py` with no argument explores the
  checker's own world and prints what it found.
- **Judge a log:** `--monitor <file>` reads a log an implementation wrote and says
  whether it keeps that part's properties. For the control checkers the log's format is
  in `vectors/control/README.md`, and `--monitor <file> --spec-numbers` judges with the
  specification's own numbers (`control_check.py` takes `--monitor <file>` alone). The gate's form: `scripts/check.sh` runs it on the logs
  `k5-roster`'s tests write for the tier 2 cases. `paths_check.py --monitor <file>`
  judges the trace the real path manager wrote (`crates/k5-net-path/tests/paths_monitor.rs`).
- **Walks for an implementation to replay:** `--walks <file>` also writes input
  sequences that cover every transition (`filter_check.py` and `lane_check.py`: the gate
  replays them through the real gate and lane, `crates/k5-p/tests/gate_model.rs` and
  `lane_model.rs`). `paths_check.py --walks-only <file>` writes those sequences and
  explores nothing (`scripts/paths-monitor.sh`).
- Each checker's own help (the docstring at its top) lists the rest of its options.
