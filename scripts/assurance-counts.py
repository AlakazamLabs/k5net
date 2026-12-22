#!/usr/bin/env python3
"""The counts behind docs/assurance.md, for each crate under crates/.

    python3 -I scripts/assurance-counts.py [TESTS DOCTESTS]

From the repository root. With no argument it counts what can be read from the tree:
the vector files each crate's tests read (scripts/agreement.py's reading), the fuzz
targets that call into each crate, and the mutations aimed at each crate's files. With
two files it adds the Rust tests:
  TESTS     the output of `cargo nextest list --locked -p <every crate>
            --message-format oneline` (one line per test: its binary id, then its name);
  DOCTESTS  one line per crate, "<crate> <number of doc tests>".
It runs nothing itself.

How each is counted:
  - a vector file counts for a crate when a Rust file under crates/<crate>/ reads it;
  - a fuzz target counts for every crate its target file imports (fuzz/src/targets/);
  - a mutation counts for the crate of the first file it changes (the mutation scripts'
    own reading, scripts/check-mutations.py).
"""

import glob
import importlib.util
import io
import os
import re
import sys
from contextlib import redirect_stdout

sys.dont_write_bytecode = True


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def crates():
    return sorted(os.path.basename(os.path.dirname(p)) for p in glob.glob("crates/*/Cargo.toml"))


def lib_names():
    """Library name (as `use`d) to package name."""
    out = {}
    for c in crates():
        text = open(f"crates/{c}/Cargo.toml", encoding="utf-8").read()
        m = re.search(r'\[lib\][^\[]*?name\s*=\s*"([^"]+)"', text, re.S)
        out[m.group(1) if m else c.replace("-", "_")] = c
    out["k5net_daemon"] = "k5-net"
    return out


def vectors_by_crate():
    ag = load("scripts/agreement.py", "agreement")
    with redirect_stdout(io.StringIO()) as buf:
        ag.main()
    text = buf.getvalue()
    per = {c: set() for c in crates()}
    for line in text.splitlines():
        m = re.match(r"\| `([^`]+\.json)` \| (.*) \|$", line)
        if not m:
            continue
        for r in re.findall(r"`([^`]+)`", m.group(2)):
            if r.startswith("crates/"):
                per[r.split("/")[1]].add(m.group(1))
    return per


def fuzz_by_crate():
    libs = lib_names()
    per = {c: [] for c in crates()}
    total = 0
    for f in sorted(glob.glob("fuzz/src/targets/*.rs")):
        text = open(f, encoding="utf-8").read()
        n = len(re.findall(r"\bTarget\s*\{", text))
        if not n:
            continue
        total += n
        used = {libs[u] for u in re.findall(r"\b(k5[a-z_]+)::", text) if u in libs}
        for c in used:
            per[c].append((os.path.basename(f)[:-3], n))
    return per, total


def mutations_by_crate():
    cm = load("scripts/check-mutations.py", "check_mutations")
    per = {c: [0, set()] for c in crates()}
    other = [0, set()]
    for script in cm.scripts_under("."):
        for _, _, places in cm.mutations(script):
            first = places[0][0]
            parts = first.split("/")
            slot = per[parts[1]] if parts[0] == "crates" and parts[1] in per else other
            slot[0] += 1
            slot[1].add(os.path.relpath(script, "."))
    return per, other


def tests_by_crate(tests_file, doc_file):
    per = {c: 0 for c in crates()}
    for line in open(tests_file, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        binary = line.split()[0]
        c = binary.split("::")[0]
        if c not in per:
            sys.exit(f"assurance-counts: a test of an unknown package: {line}")
        per[c] += 1
    docs = {c: 0 for c in crates()}
    for line in open(doc_file, encoding="utf-8"):
        c, n = line.split()
        docs[c] = int(n)
    return per, docs


def main(argv):
    if argv and len(argv) != 2:
        sys.exit("usage: python3 -I scripts/assurance-counts.py [TESTS DOCTESTS]")
    vec = vectors_by_crate()
    fuzz, fuzz_total = fuzz_by_crate()
    mut, mut_other = mutations_by_crate()
    tests = docs = None
    if argv:
        tests, docs = tests_by_crate(*argv)
    head = "| Crate |" + (" Rust tests | Doc tests |" if tests else "") + \
        " Vector files read | Fuzz targets | Mutations (scripts) |"
    print(head)
    print("|" + "---|" * (head.count("|") - 1))
    tot = [0, 0, 0, 0, 0]
    for c in crates():
        nf = sum(n for _, n in fuzz[c])
        cells = []
        if tests:
            cells += [str(tests[c]), str(docs[c])]
            tot[0] += tests[c]
            tot[1] += docs[c]
        cells += [str(len(vec[c])), str(nf), f"{mut[c][0]} ({len(mut[c][1])})"]
        tot[2] += len(vec[c])
        tot[4] += mut[c][0]
        print(f"| `{c}` | " + " | ".join(cells) + " |")
    print()
    if tests:
        print(f"Rust tests in all: {tot[0]}; doc tests: {tot[1]}.")
    print(f"Fuzz targets in all: {fuzz_total} (a target that calls into several crates counts "
          f"for each). Mutations in all: {tot[4] + mut_other[0]}, of which {mut_other[0]} "
          f"are aimed at files outside crates/ ({len(mut_other[1])} scripts).")
    print()
    print("Fuzz target files and the crates they call:")
    print()
    rev = {}
    for c, lst in fuzz.items():
        for name, n in lst:
            rev.setdefault((name, n), []).append(c)
    for (name, n), cs in sorted(rev.items()):
        print(f"- `fuzz/src/targets/{name}.rs` ({n}): {', '.join(sorted(cs))}")


if __name__ == "__main__":
    main(sys.argv[1:])
