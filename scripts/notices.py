#!/usr/bin/env python3
"""Third-party notices for the k5net daemon binary, built from Cargo.lock.

    python3 -I scripts/notices.py           write crates/k5-net/THIRD-PARTY-NOTICES
    python3 -I scripts/notices.py --check   fail if that file is not what this writes

Needs cargo (it reads `cargo metadata --locked`); run it on a compute node, from the
repository root. The gate runs --check, so a dependency change without new notices fails.

What is in it: every crate linked into the `k5net` binary (package k5-net) on any of the
targets below, meaning k5-net's normal dependencies and theirs, followed transitively.
Not in it: build scripts' dependencies and proc-macros (they run at build time and are
not linked), dev-dependencies, and k5net's own crates. Each crate's licence files from
its published package are copied verbatim (LICENSE*, LICENCE*, COPYING*, NOTICE*,
COPYRIGHT*). aws-lc-sys's top-level LICENSE must be there verbatim (the release review's
shipping duty for anything that links AWS-LC), and so must the BSD-3-Clause texts of
the dalek crates and subtle and ring's three files: this script fails if any of them is
missing. A crate whose package has no licence file gets its licence's standard text at
the end (only Apache-2.0 is known here; anything else fails).

The output depends only on Cargo.lock and the crates' published contents: no paths,
hosts or times.
"""

import json
import os
import subprocess
import sys

TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
]
ROOT_PACKAGE = "k5-net"
OUT = os.path.join("crates", "k5-net", "THIRD-PARTY-NOTICES")
LICENCE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")
BSD3_MARK = "Redistribution and use in source and binary forms"
# Crates whose licence text must be present, and a phrase it must contain.
REQUIRED = {
    "aws-lc-sys": "AWS Libcrypto (AWS-LC)",
    "ring": "Apache License",
    "x25519-dalek": BSD3_MARK,
    "curve25519-dalek": BSD3_MARK,
    "subtle": BSD3_MARK,
}


def apache_2_0():
    """The Apache License 2.0's terms, from the repository's LICENSE-APACHE, up to and
    including END OF TERMS AND CONDITIONS (what follows there is k5net's own notice)."""
    with open("LICENSE-APACHE", encoding="utf-8") as f:
        text = f.read()
    end = "END OF TERMS AND CONDITIONS"
    if end not in text or "Apache License" not in text:
        die("LICENSE-APACHE is not the Apache License 2.0 text")
    return text[: text.index(end) + len(end)] + "\n"


# Licences with a standard text this script can add for a crate whose package carries
# no licence file. Only texts with no per-author notice belong here.
STANDARD = {"Apache-2.0": apache_2_0}


def die(msg):
    print(f"notices: {msg}", file=sys.stderr)
    sys.exit(1)


def metadata(target):
    out = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


def built(target):
    """(name, version) of every crate in ROOT_PACKAGE's normal dependency graph for a
    target, with ROOT_PACKAGE's own features and nobody else's. `cargo metadata` resolves
    the whole workspace at once, so it turns on features that only tests, the fuzz
    targets and the benches ask for (k5-p-crypto's development provider); `cargo tree -p`
    for the one package does not."""
    out = subprocess.run(
        ["cargo", "tree", "-p", ROOT_PACKAGE, "-e", "normal", "--locked", "--target", target,
         "--prefix", "none", "--format", "{p}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    crates = set()
    for line in out.splitlines():
        w = line.split()
        if len(w) >= 2 and w[1].startswith("v"):
            crates.add((w[0], w[1][1:]))
    if not any(name == ROOT_PACKAGE for name, _ in crates):
        die(f"cargo tree did not list {ROOT_PACKAGE} for {target}")
    return crates


def linked(meta, target):
    """Package ids linked into ROOT_PACKAGE's binary for this metadata's platform."""
    in_graph = built(target)
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [p["id"] for p in meta["packages"] if p["name"] == ROOT_PACKAGE and p["source"] is None]
    if len(roots) != 1:
        die(f"expected one workspace package {ROOT_PACKAGE}, found {len(roots)}")
    seen = set()
    stack = list(roots)
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            if not any(k["kind"] is None for k in dep["dep_kinds"]):
                continue  # build or dev only
            child = pkgs[dep["pkg"]]
            if any("proc-macro" in t["kind"] for t in child["targets"]):
                continue  # runs in the compiler, not linked
            stack.append(dep["pkg"])
    return {
        pid: pkgs[pid]
        for pid in seen
        if pkgs[pid]["source"] is not None and (pkgs[pid]["name"], pkgs[pid]["version"]) in in_graph
    }


def licence_files(pkg):
    d = os.path.dirname(pkg["manifest_path"])
    names = sorted(
        n for n in os.listdir(d)
        if n.upper().startswith(LICENCE_PREFIXES) and os.path.isfile(os.path.join(d, n))
    )
    files = []
    for n in names:
        with open(os.path.join(d, n), "rb") as f:
            files.append((n, f.read().decode("utf-8", errors="replace")))
    return files


def build():
    crates = {}  # (name, version) -> (package, set of targets)
    for t in TARGETS:
        for pkg in linked(metadata(t), t).values():
            key = (pkg["name"], pkg["version"])
            crates.setdefault(key, (pkg, set()))[1].add(t)
    if not crates:
        die("no third-party crates found")

    out = []
    out.append("Third-party notices for the k5net binary (package k5-net)\n")
    out.append("=" * 58 + "\n\n")
    out.append(
        "Generated by scripts/notices.py from Cargo.lock; do not edit by hand.\n"
        "The k5net binary is built from k5net's own crates (MIT OR Apache-2.0) and the\n"
        "third-party crates below, each under its own licence. For each crate: its name,\n"
        "version, declared licence, the targets it is linked on, and the licence files of\n"
        "its published package, verbatim.\n\n"
        f"Targets: {', '.join(TARGETS)}.\n\n"
    )
    out.append("Contents\n--------\n")
    for (name, version), (pkg, targets) in sorted(crates.items()):
        out.append(f"  {name} {version}  ({pkg.get('license') or 'no licence declared'})\n")
    out.append("\n")

    found = {}
    needed = set()
    for (name, version), (pkg, targets) in sorted(crates.items()):
        files = licence_files(pkg)
        out.append("-" * 78 + "\n")
        out.append(f"{name} {version}\n")
        out.append(f"Licence: {pkg.get('license') or 'not declared'}\n")
        if pkg.get("repository"):
            out.append(f"Source: {pkg['repository']}\n")
        if len(targets) == len(TARGETS):
            out.append("Linked on: every target above\n")
        else:
            out.append(f"Linked on: {', '.join(sorted(targets))}\n")
        if not files:
            lic = pkg.get("license") or ""
            if lic not in STANDARD:
                die(f"{name} {version}: no licence file, and no standard text here for {lic!r}")
            out.append(
                f"\nThis crate's published package carries no licence file. It is under\n"
                f"{lic}; that licence's text is at the end of this file.\n\n"
            )
            needed.add(lic)
        for fname, text in files:
            out.append(f"\n--- {name} {version}: {fname} ---\n\n")
            out.append(text)
            if not text.endswith("\n"):
                out.append("\n")
            out.append("\n")
        found.setdefault(name, []).extend(text for _, text in files)

    for lic in sorted(needed):
        out.append("=" * 78 + "\n")
        out.append(f"{lic}: the text of the licence named above for crates with no licence file\n\n")
        out.append(STANDARD[lic]())

    ring_files = sorted(n for n, _ in licence_files(next(p for (n, _), (p, _) in crates.items() if n == "ring")))
    if ring_files != ["LICENSE", "LICENSE-BoringSSL", "LICENSE-other-bits"]:
        die(f"ring's licence files are {ring_files}, not its three")

    for name, phrase in REQUIRED.items():
        texts = found.get(name)
        if texts is None:
            die(f"{name} is not linked into the binary on any target; check REQUIRED")
        if not any(phrase in t for t in texts):
            die(f"{name}: no licence file containing {phrase!r}")
    return "".join(out)


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        die("usage: notices.py [--check]")
    text = build()
    if check:
        try:
            with open(OUT, encoding="utf-8") as f:
                have = f.read()
        except FileNotFoundError:
            die(f"{OUT} is missing: run python3 -I scripts/notices.py")
        if have != text:
            import difflib

            sys.stdout.writelines(
                difflib.unified_diff(
                    have.splitlines(True), text.splitlines(True), OUT, "generated", n=1
                )
            )
            die(f"{OUT} is out of date: run python3 -I scripts/notices.py and commit it")
        print(f"notices: {OUT} is current ({text.count(chr(10))} lines)")
    else:
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"notices: wrote {OUT} ({text.count(chr(10))} lines)")


if __name__ == "__main__":
    main()
