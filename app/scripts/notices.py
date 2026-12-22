#!/usr/bin/env python3
"""Third-party notices for the k5net app: the Rust crates linked into it and the npm
packages its bundle ships, from app/Cargo.lock and app/package-lock.json.

    python3 -I app/scripts/notices.py           write app/THIRD-PARTY-NOTICES
    python3 -I app/scripts/notices.py --check   fail if that file is not what this writes

Run it from the repository root, on a compute node, after `npm ci` in app/ (it reads the
installed packages' licence files) and with cargo (it reads `cargo metadata --locked`
for the app's workspace). The gate runs --check.

**The same bytes on every host.** The graph of each target below is the one
`cargo metadata --filter-platform <target>` resolves, walked by normal edges, never the
host's (an earlier `cargo tree` gave a macOS host an iOS-only crate on aarch64-apple-darwin);
the npm build-only tools are counted from the lockfile, not from what npm installed on
this host.

What is in it (the release review's condition):
- every crate linked into the `k5net-app` binary on the desktop targets below (normal
  dependencies, followed transitively; not build scripts' dependencies, proc-macros or
  dev-dependencies), each with its licence files verbatim;
- **the source of each MPL-2.0 crate** (Tauri's five: cssparser, cssparser-macros,
  selectors, dtoa-short, option-ext, used unmodified): where its source is, as MPL-2.0
  section 3.2 asks of an executable;
- every npm package in the production tree (what the bundle ships), with its licence
  files verbatim; the build-only tools are named, not copied (they don't ship);
- K2's MIT licence, for the code copied from K2 (NOTICE-K2.md).

The output depends only on the lockfiles and the packages' published contents.
"""

import json
import os
import subprocess
import sys

APP = "app"
MANIFEST = os.path.join(APP, "Cargo.toml")
ROOT_PACKAGE = "k5net-app"
OUT = os.path.join(APP, "THIRD-PARTY-NOTICES")
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
]
LICENCE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")
MPL_CRATES = {"cssparser", "cssparser-macros", "selectors", "dtoa-short", "option-ext"}


def die(msg):
    print(f"notices: {msg}", file=sys.stderr)
    sys.exit(1)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def apache_2_0():
    with open("LICENSE-APACHE", encoding="utf-8") as f:
        text = f.read()
    end = "END OF TERMS AND CONDITIONS"
    if end not in text or "Apache License" not in text:
        die("LICENSE-APACHE is not the Apache License 2.0 text")
    return text[: text.index(end) + len(end)] + "\n"


def mit():
    """The MIT License's terms, from the repository's LICENSE-MIT, without its copyright
    line (k5net's): for a crate whose package carries no licence file, and so no
    copyright line of its own to keep."""
    with open("LICENSE-MIT", encoding="utf-8") as f:
        text = f.read()
    start = text.index("Permission is hereby granted")
    return "MIT License\n\n" + text[start:]


STANDARD = {"Apache-2.0": apache_2_0, "MIT": mit}


def linked(target):
    meta = json.loads(
        run(["cargo", "metadata", "--manifest-path", MANIFEST, "--locked", "--format-version", "1",
             "--filter-platform", target])
    )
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
                continue
            child = pkgs[dep["pkg"]]
            if any("proc-macro" in t["kind"] for t in child["targets"]):
                continue
            stack.append(dep["pkg"])
    return {pid: pkgs[pid] for pid in seen if pkgs[pid]["source"] is not None}


def licence_files(d):
    names = sorted(
        n for n in os.listdir(d)
        if n.upper().startswith(LICENCE_PREFIXES) and os.path.isfile(os.path.join(d, n))
    )
    out = []
    for n in names:
        with open(os.path.join(d, n), "rb") as f:
            out.append((n, f.read().decode("utf-8", errors="replace")))
    return out


def npm_production():
    with open(os.path.join(APP, "package-lock.json"), encoding="utf-8") as f:
        lock = json.load(f)
    prod, dev = [], []
    for path, p in sorted(lock["packages"].items()):
        if path == "":
            continue
        d = os.path.join(APP, path)
        is_dev = p.get("dev") is True or p.get("devOptional") is True
        if is_dev:
            # Named and counted from the lockfile alone: which of them npm installs
            # depends on the host (each platform's own lightningcss binary).
            dev.append((path, p.get("version", ""), p.get("license"), None))
            continue
        if not os.path.isfile(os.path.join(d, "package.json")):
            die(f"{path} is a production package and not installed: run npm ci in app/ first")
        with open(os.path.join(d, "package.json"), encoding="utf-8") as f:
            pj = json.load(f)
        entry = (pj.get("name", path), p.get("version", pj.get("version", "")), p.get("license") or pj.get("license"), d)
        prod.append(entry)
    return prod, dev


def build():
    crates = {}
    for t in TARGETS:
        for pkg in linked(t).values():
            crates.setdefault((pkg["name"], pkg["version"]), (pkg, set()))[1].add(t)
    if not crates:
        die("no third-party crates found")
    prod, dev = npm_production()
    if not prod:
        die("no npm production packages found")

    out = []
    out.append("Third-party notices for the k5net app\n")
    out.append("=" * 37 + "\n\n")
    out.append(
        "Generated by app/scripts/notices.py from app/Cargo.lock and app/package-lock.json;\n"
        "do not edit by hand. The app is k5net's own code (MIT; the k5net crates it links are\n"
        "MIT OR Apache-2.0), code copied from K2 (MIT, below), the Rust crates linked into it\n"
        "and the npm packages its pages ship, each under its own licence.\n\n"
        f"Rust targets: {', '.join(TARGETS)}.\n\n"
    )
    out.append("Contents\n--------\n")
    out.append("Rust crates:\n")
    for (name, version), (pkg, _) in sorted(crates.items()):
        out.append(f"  {name} {version}  ({pkg.get('license') or 'no licence declared'})\n")
    out.append("npm packages (shipped in the pages):\n")
    for name, version, lic, _ in sorted(prod):
        out.append(f"  {name} {version}  ({lic or 'no licence declared'})\n")
    out.append("npm build-only tools (not shipped, named only): "
               f"{len(dev)} packages, listed by app/scripts/npm-licences.mjs\n\n")

    # The MPL-2.0 text for a crate that ships without it (selectors): the text another of
    # Tauri's MPL crates carries verbatim (cssparser's LICENSE).
    for (name, _), (pkg, _) in sorted(crates.items()):
        if name in MPL_CRATES and "MPL-2.0" not in STANDARD:
            for _, text in licence_files(os.path.dirname(pkg["manifest_path"])):
                if "Mozilla Public License Version 2.0" in text:
                    STANDARD["MPL-2.0"] = lambda t=text: t
                    break
    needed = set()
    mpl_seen = set()
    for (name, version), (pkg, targets) in sorted(crates.items()):
        files = licence_files(os.path.dirname(pkg["manifest_path"]))
        out.append("-" * 78 + "\n")
        out.append(f"{name} {version} (Rust crate)\n")
        out.append(f"Licence: {pkg.get('license') or 'not declared'}\n")
        if pkg.get("repository"):
            out.append(f"Source: {pkg['repository']}\n")
        if name in MPL_CRATES:
            mpl_seen.add(name)
            out.append(
                f"MPL-2.0 source: this crate is used unmodified; its source is the published\n"
                f"package https://crates.io/crates/{name}/{version} (and its repository above).\n"
            )
        elif "MPL" in (pkg.get("license") or ""):
            die(f"{name} {version} is MPL and not one of Tauri's five: it needs a licence review")
        if len(targets) == len(TARGETS):
            out.append("Linked on: every target above\n")
        else:
            out.append(f"Linked on: {', '.join(sorted(targets))}\n")
        if not files:
            lic = pkg.get("license") or ""
            alts = [a.strip() for a in lic.replace("/", " OR ").split(" OR ")]
            std = next((a for a in alts if a in STANDARD), None)
            if std is None:
                die(f"{name} {version}: no licence file, and no standard text here for {lic!r}")
            out.append(f"\nIts package carries no licence file; it is under {lic} (the {std} text is at the end).\n\n")
            needed.add(std)
        for fname, text in files:
            out.append(f"\n--- {name} {version}: {fname} ---\n\n")
            out.append(text if text.endswith("\n") else text + "\n")
            out.append("\n")

    for name, version, lic, d in sorted(prod):
        files = licence_files(d)
        out.append("-" * 78 + "\n")
        out.append(f"{name} {version} (npm package, in the app's pages)\n")
        out.append(f"Licence: {lic or 'not declared'}\n")
        if not files:
            if lic not in STANDARD:
                die(f"npm {name} {version}: no licence file, and no standard text here for {lic!r}")
            out.append(f"\nIts package carries no licence file; it is under {lic} (the text is at the end).\n\n")
            needed.add(lic)
        for fname, text in files:
            out.append(f"\n--- {name} {version}: {fname} ---\n\n")
            out.append(text if text.endswith("\n") else text + "\n")
            out.append("\n")

    out.append("=" * 78 + "\n")
    out.append("K2 (Alakazam Labs): code copied into this app, under the MIT License\n\n")
    with open(os.path.join(APP, "NOTICE-K2.md"), encoding="utf-8") as f:
        out.append(f.read())
    for lic in sorted(needed):
        out.append("=" * 78 + "\n")
        out.append(f"{lic}: the text of the licence named above for packages with no licence file\n\n")
        out.append(STANDARD[lic]())

    missing = MPL_CRATES - mpl_seen
    if missing:
        print(f"notices: not linked into the app (no source pointer needed): {', '.join(sorted(missing))}")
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
            die(f"{OUT} is missing: run python3 -I app/scripts/notices.py")
        if have != text:
            import difflib

            sys.stdout.writelines(
                difflib.unified_diff(have.splitlines(True), text.splitlines(True), OUT, "generated", n=1)
            )
            die(f"{OUT} is out of date: run python3 -I app/scripts/notices.py and commit it")
        print(f"notices: {OUT} is current ({text.count(chr(10))} lines)")
    else:
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"notices: wrote {OUT} ({text.count(chr(10))} lines)")


if __name__ == "__main__":
    main()
