#!/usr/bin/env python3
"""Applies one mutation for a scripts/mutate-*.sh: FILE OLD NEW [+ FILE OLD NEW]...

Each OLD must be in its FILE exactly once, in the file as it stands and again when its
turn comes; otherwise nothing is written, and the exit status is 1 with the count. The
shape of a mutation is described in scripts/check-mutations.py.
"""

import sys


def main(args):
    places = []
    while True:
        if len(args) < 3:
            sys.exit("a mutation is FILE OLD NEW [+ FILE OLD NEW]...")
        places.append(tuple(args[:3]))
        args = args[3:]
        if not args:
            break
        if args[0] != "+":
            sys.exit(f"after a mutation's two texts comes `+` or nothing, not {args[0]!r}")
        args = args[1:]
    texts = {}
    for path, old, new in places:
        if path not in texts:
            with open(path, encoding="utf-8") as f:
                texts[path] = f.read()
        if not old or old == new:
            sys.exit(f"{path}: a mutation that changes nothing")
        if texts[path].count(old) != 1:
            sys.exit(f"{texts[path].count(old)} matches in {path}")
    for path, old, new in places:
        if texts[path].count(old) != 1:
            sys.exit(f"{texts[path].count(old)} matches in {path} after the places before it")
        texts[path] = texts[path].replace(old, new)
    for path, text in texts.items():
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main(sys.argv[1:])
