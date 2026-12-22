#!/usr/bin/env python3
"""Every control-frame `ctype` the specifications define, read from the spec files.

    python3 -I crates/k5-p/tests/spec_ctypes.py           write crates/k5-p/tests/spec-ctypes.txt
    python3 -I crates/k5-p/tests/spec_ctypes.py --check   fail if that file is not what this writes

Run it from anywhere: paths are taken from this file's own place in the repository.
Python standard library only. k5-p's test `tests/ctypes.rs` runs --check and then holds
`k5p::ctypes`'s table to the list, both ways: a frame a later draft adds fails the gate
until the list is written again and the table has a row for it.

What it reads, in K5P, control, paths and relay (spec/k5p-v1.md, k5p-control-v1.md,
k5p-paths-v1.md, k5p-relay-v1.md):
- every Markdown table whose header row's first cell is exactly `ctype` (K5P §8.2,
  control §8.1 and §9.2, relay §3): each row whose first cell is one value (`0x28`) or a
  range (`0x20`-`0x24`), with the frame's name from the second cell;
- every heading that names a frame as `ctype 0xNN` `NAME`, with any further `0xNN`
  `NAME` pairs in the same heading (paths §7.1 and §7.3).
A range is listed value by value. A value defined in more than one place keeps the name
it has where it is defined alone (not as part of a range), and lists every place; two
places that give one value two different names make this script fail.

The output depends only on the spec files: no paths, hosts or times.
"""

import difflib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
OUT = os.path.join(HERE, "spec-ctypes.txt")
# The spec files, each with the short name the table's citations use.
SPECS = [
    ("K5P", os.path.join("spec", "k5p-v1.md")),
    ("control", os.path.join("spec", "k5p-control-v1.md")),
    ("paths", os.path.join("spec", "k5p-paths-v1.md")),
    ("relay", os.path.join("spec", "k5p-relay-v1.md")),
]

HEADING = re.compile(r"^(#+)\s+(\d+(?:\.\d+)*)\.?\s")
SEPARATOR = re.compile(r"^\|\s*:?-{3,}")
ONE = re.compile(r"^`0x([0-9A-Fa-f]{2})`$")
RANGE = re.compile(r"^`0x([0-9A-Fa-f]{2})`\s*-\s*`0x([0-9A-Fa-f]{2})`$")
IN_HEADING = re.compile(r"`(?:ctype )?0x([0-9A-Fa-f]{2})`\s+`([A-Z][A-Z0-9_]*)`")


def die(message):
    print(f"spec_ctypes.py: {message}", file=sys.stderr)
    sys.exit(1)


def cells(line):
    """The cells of a Markdown table row."""
    inner = line.strip()
    if not (inner.startswith("|") and inner.endswith("|")):
        return None
    return [c.strip() for c in inner[1:-1].split("|")]


def plain(name):
    """A frame's name without Markdown: `GET_PART` / `ENTRY_PART` -> GET_PART / ENTRY_PART."""
    return re.sub(r"\s+", " ", name.replace("`", "").replace("*", "")).strip()


def read(short, path):
    """(value, name, alone, place) for every frame this file defines."""
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            lines = f.read().split("\n")
    except OSError as e:
        die(f"cannot read {path}: {e}")
    found = []
    section = None
    in_table = False
    for i, line in enumerate(lines):
        h = HEADING.match(line)
        if h:
            section = h.group(2)
            in_table = False
            if "`ctype 0x" in line:
                for value, name in IN_HEADING.findall(line):
                    found.append((int(value, 16), name, True, f"{short} §{section}"))
            continue
        row = cells(line)
        if row is None:
            in_table = False
            continue
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if row[0] == "`ctype`" and SEPARATOR.match(nxt):
            if section is None:
                die(f"{path}:{i + 1}: a ctype table before any numbered heading")
            in_table = True
            continue
        if not in_table or SEPARATOR.match(line):
            continue
        if len(row) < 2:
            die(f"{path}:{i + 1}: a ctype row with no frame name")
        place = f"{short} §{section}"
        one = ONE.match(row[0])
        span = RANGE.match(row[0])
        if one:
            found.append((int(one.group(1), 16), plain(row[1]), True, place))
        elif span:
            first, last = int(span.group(1), 16), int(span.group(2), 16)
            if first > last:
                die(f"{path}:{i + 1}: a range that runs backwards")
            for value in range(first, last + 1):
                found.append((value, plain(row[1]), False, place))
        else:
            die(f"{path}:{i + 1}: a ctype table row whose first cell is not a ctype: {row[0]!r}")
    return found


def build():
    by_value = {}
    for short, path in SPECS:
        for value, name, alone, place in read(short, path):
            entry = by_value.setdefault(value, {"names": set(), "ranged": set(), "places": []})
            (entry["names"] if alone else entry["ranged"]).add(name)
            if place not in entry["places"]:
                entry["places"].append(place)
    if not by_value:
        die("no ctype found in the spec files")
    out = [
        "# Every control-frame ctype the specifications define, one per line: the value,",
        "# the frame's name, and every place that defines it. Written by",
        "# crates/k5-p/tests/spec_ctypes.py from spec/; do not edit by hand.",
    ]
    for value in sorted(by_value):
        entry = by_value[value]
        if len(entry["names"]) > 1:
            die(f"0x{value:02X} has two names: {sorted(entry['names'])}")
        names = entry["names"] or entry["ranged"]
        if len(names) != 1:
            die(f"0x{value:02X} is named only in ranges, differently: {sorted(names)}")
        name = next(iter(names))
        out.append(f"0x{value:02X}\t{name}\t{'; '.join(entry['places'])}")
    return "\n".join(out) + "\n"


def main():
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        die("usage: spec_ctypes.py [--check]")
    text = build()
    if args == ["--check"]:
        try:
            with open(OUT, encoding="utf-8") as f:
                old = f.read()
        except OSError:
            die(f"{OUT} is missing: run python3 -I crates/k5-p/tests/spec_ctypes.py")
        if old != text:
            sys.stderr.writelines(
                difflib.unified_diff(
                    old.splitlines(True), text.splitlines(True), "checked in", "from spec/"
                )
            )
            die("spec-ctypes.txt is out of date: run python3 -I crates/k5-p/tests/spec_ctypes.py and commit it")
        print(f"spec_ctypes.py: {text.count(chr(10)) - 3} ctypes, as checked in")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"spec_ctypes.py: wrote {OUT}")


if __name__ == "__main__":
    main()
