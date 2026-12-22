#!/usr/bin/env python3
"""The agreement report: for every vector file the reference implementation made, and
every interop scenario, which Rust code is held to it, and whether the copy here is the
reference's own.

    python3 -I scripts/agreement.py           print the report (Markdown)

From the repository root. It reads files only and runs nothing: whether the named tests
PASS is the gate's to show (scripts/check.sh runs every one of them, and the interop
step runs every scenario both ways). What this shows is coverage: which vector files a
Rust test or fuzz target reads, and which none reads.

A vector file counts as read by a Rust file when that file
  - names it: its stem, or its path below the vector folder, is in a string literal; or
  - builds its name: a string literal with `{…}` placeholders (a `format!` pattern) whose
    fixed text, with each placeholder standing for any text, matches the file's path
    below the vector folder, and fixes at least four characters of the file name; or
  - reads its whole folder: it calls `read_dir` and names that folder.
This is a reading of the source, so it can count a file a test only might read (a
pattern that matches more than the test opens); it never misses a file named outright.

Vector folders: `spec/vectors/` (K5P, paths, relay), `vectors/control/` and
`vectors/policy/`. The reference's own copies are under `tools/k5p-ref/vectors/`.
"""

import glob
import os
import re
import sys

ROOTS = [
    ("spec/vectors", "tools/k5p-ref/vectors"),
    ("vectors/control", "tools/k5p-ref/vectors/control"),
    ("vectors/policy", "tools/k5p-ref/vectors/policy"),
]
# The reference's copy of each folder: its own output for `ref/`, and for the control
# plane's case files (`inputs.json`, `tier1/`, `tier2/`, `spec-led/`: what each vector
# is, written before any byte, read by the reference's generator) its `cases/control/`.
REF_ALIASES = {
    "vectors/control/ref": "tools/k5p-ref/vectors/control",
    "vectors/control": "tools/k5p-ref/cases/control",
}
LIT = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def rust_files():
    out = []
    for pat in ("crates/*/src/**/*.rs", "crates/*/tests/**/*.rs", "crates/*/examples/**/*.rs",
                "fuzz/src/**/*.rs"):
        out += glob.glob(pat, recursive=True)
    return sorted(set(out))


TEXT = {}


def literals(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    TEXT[path] = text
    return LIT.findall(text), ("read_dir" in text)


def ref_copy(path):
    """The reference's copy of a vector file, or None."""
    for here, there in sorted(REF_ALIASES.items(), key=lambda x: -len(x[0])):
        if path.startswith(here + "/"):
            cand = os.path.join(there, path[len(here) + 1:])
            return cand if os.path.exists(cand) else None
    for here, there in ROOTS:
        if path.startswith(here + "/"):
            cand = os.path.join(there, path[len(here) + 1:])
            return cand if os.path.exists(cand) else None
    return None


def main():
    if sys.argv[1:]:
        sys.exit("usage: python3 -I scripts/agreement.py")
    files = []
    for here, _ in ROOTS:
        files += sorted(glob.glob(os.path.join(here, "**", "*.json"), recursive=True))
    rust = {r: literals(r) for r in rust_files()}
    pats = []
    for r, (lits, _) in rust.items():
        for lit in lits:
            if "{" not in lit or "vectors" in lit and lit.count("{") == lit.count("{}") and \
                    re.search(r"/\{[a-z_]*\}\.json$", lit):
                continue
            name = lit.rsplit("/", 1)[-1]
            fixed = re.sub(r"\{[^}]*\}", "", name).replace(".json", "")
            if len(fixed) < 4:
                continue
            rx = re.escape(lit)
            rx = re.sub(r"\\\{[^}]*\\\}", ".+?", rx)
            pats.append((r, re.compile(r"(^|/)" + rx + r"(\.json)?$")))
    readers = {}
    for f in files:
        root = next(h for h, _ in ROOTS if f.startswith(h + "/"))
        rel = f[len(root) + 1:]
        stem = os.path.basename(f)[:-5]
        relstem = rel[:-5]
        folder = os.path.dirname(f)
        who = set()
        # The name, or a path ending in it, between a quote or slash and a quote or ".json".
        parts = relstem.split("/")
        tails = ["/".join(parts[i:]) for i in range(len(parts))]
        named = re.compile(r'["/](' + "|".join(re.escape(t) for t in tails) + r')(\.json)?"')
        for r, (lits, has_read_dir) in rust.items():
            if named.search(TEXT[r]):
                who.add(r)
            for lit in lits:
                if has_read_dir and (lit.rstrip("/").endswith(folder) or
                                     lit.rstrip("/").endswith(folder.split("/", 1)[-1]) and
                                     folder.split("/", 1)[-1].count("/") >= 1):
                    who.add(r)
        for r, rx in pats:
            if rx.search(relstem) or rx.search(rel):
                who.add(r)
        readers[f] = sorted(who)
    # Directory readers that join a sub-folder name to a root (`vectors().join("tier2-kb")`).
    for r, (lits, has_read_dir) in rust.items():
        if not has_read_dir:
            continue
        with open(r, encoding="utf-8") as fh:
            text = fh.read()
        for m in re.finditer(r'read_dir\(\s*[a-z_]+\(\)\.join\("([^"]+)"\)', text):
            sub = m.group(1)
            for f in files:
                if os.path.dirname(f).endswith("/" + sub) and r not in readers[f]:
                    readers[f].append(r)
    print("# Agreement: the reference's vectors and the Rust code\n")
    print("Printed by `python3 -I scripts/agreement.py` (it reads files and runs nothing).\n")
    print("| Vector folder | Files | Same bytes as the reference's copy | No reference copy | "
          "Differs from it | Read by a Rust test | Only as fuzz seeds | Read by none |")
    print("|---|---|---|---|---|---|---|---|")
    groups = {}
    for f in files:
        groups.setdefault(os.path.dirname(f), []).append(f)
    tot = [0] * 7
    unread, differ = [], []
    for g in sorted(groups):
        fs = groups[g]
        same = nocopy = diff = 0
        for f in fs:
            c = ref_copy(f)
            if c is None:
                nocopy += 1
            elif open(c, "rb").read() == open(f, "rb").read():
                same += 1
            else:
                diff += 1
                differ.append(f)
        tested = sum(1 for f in fs if any(not r.startswith("fuzz/") for r in readers[f]))
        seeds = sum(1 for f in fs if readers[f] and all(r.startswith("fuzz/") for r in readers[f]))
        unread += [f for f in fs if not readers[f]]
        row = [len(fs), same, nocopy, diff, tested, seeds, len(fs) - tested - seeds]
        tot = [a + b for a, b in zip(tot, row)]
        print(f"| `{g}/` | " + " | ".join(str(x) for x in row) + " |")
    print("| all | " + " | ".join(str(x) for x in tot) + " |")
    print("\n## Read by no Rust test or fuzz target\n")
    print("Each is a file no Rust code opens; a row may still have a Rust test that builds "
          "its objects itself (the per-file table names none for it).\n")
    if unread:
        for f in unread:
            print(f"- `{f}`")
    else:
        print("None.")
    print("\n## Different from the reference's copy\n")
    if differ:
        for f in differ:
            print(f"- `{f}`")
    else:
        print("None.")
    print("\n## Which Rust files read each vector file\n")
    print("| Vector file | Read by |")
    print("|---|---|")
    for f in files:
        rs = ", ".join(f"`{r}`" for r in readers[f]) or "**none**"
        print(f"| `{f}` | {rs} |")
    scen = sorted(glob.glob("tools/k5p-ref/interop/scenarios/*.json"))
    orac = sorted(os.listdir("tools/k5p-ref/interop/oracle"))
    print("\n## Interop scenarios\n")
    print(f"{len(scen)} scenario files in `tools/k5p-ref/interop/scenarios/`, "
          f"{len(orac)} oracle transcripts in `tools/k5p-ref/interop/oracle/`. The gate's "
          "interop step runs every suite of every scenario with `k5-p`'s `interop_peer` as "
          "peer B and then as peer A, against the reference's peer, and compares each "
          "transcript that has an oracle byte for byte; it fails unless the counts of runs "
          "and of oracle matches equal these.\n")
    import json
    print("| Scenario | Suites |")
    print("|---|---|")
    runs = 0
    for s in scen:
        with open(s, encoding="utf-8") as fh:
            suites = json.load(fh)["suites"]
        runs += len(suites)
        print(f"| `{os.path.basename(s)}` | {len(suites)} |")
    print(f"| all | {runs} runs each way |")


if __name__ == "__main__":
    main()
