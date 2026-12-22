#!/usr/bin/env bash
# Every target that `cargo clippy --all-targets` and `cargo check --all-targets` skip,
# LINTED by name with clippy (-D warnings), each with its own required features, read from
# the manifests so a new one is linted without being listed here: each `test = false`
# target (--all-targets leaves them out: network_host, soak_stack, bench_loop) and each
# target behind required-features (daemon_host, perf_host, the soak and the rest). Before
# job 89 the gate only compiled them, so a lint in one (job 85 found it in network_host)
# passed every gate. scripts/check.sh runs it in its first step; scripts/precheck.sh runs
# it for the crates it is given.
#   bash scripts/skipped-targets.sh                every workspace member
#   bash scripts/skipped-targets.sh k5-net k5-p    only these packages' skipped targets
# A target that cannot build on this OS is left out only by the table below, each with
# its reason, and the table fails if a name in it no longer exists. The last line says
# how many targets were linted; a run that finds none fails.
set -euo pipefail
cd "$(dirname "$0")/.."
os="$(uname -s)"
only="${*:-}"
skipped="$(cargo metadata --no-deps --format-version 1 --locked | K5_OS="$os" K5_ONLY="$only" python3 -I -c '
import json, os, sys
m = json.load(sys.stdin)
# (package, target) -> why it cannot build on that OS.
not_here = {
    "Darwin": {
        ("k5-net", "first_light"): "the Linux first light: k5net_io::linux (a TUN with offloads)",
        ("linux-tun-spike", "linux-tun-spike"): "Linux only: raw TUN and namespace syscalls",
    },
    "Linux": {},
}[os.environ["K5_OS"]]
only = set(os.environ["K5_ONLY"].split())
members = set(m["workspace_members"])
names = {p["name"] for p in m["packages"] if p["id"] in members}
unknown = only - names
if unknown:
    sys.exit("not a workspace member: " + ", ".join(sorted(unknown)))
seen = set()
groups = {}
flag = {"test": "--test", "bin": "--bin", "bench": "--bench", "example": "--example", "lib": "--lib"}
for p in m["packages"]:
    if p["id"] not in members:
        continue
    for t in p["targets"]:
        kind = t["kind"][0]
        if "test" not in t:
            sys.exit("cargo metadata gives no test flag for " + p["name"] + " " + t["name"])
        feats = tuple(sorted(t.get("required-features") or []))
        skipped = bool(feats) or (kind == "test" and not t["test"])
        if not skipped:
            continue
        if kind not in flag:
            sys.exit("a skipped target of a kind this step cannot name: " + p["name"] + " " + kind + " " + t["name"])
        key = (p["name"], t["name"])
        seen.add(key)
        if only and p["name"] not in only:
            continue
        if key in not_here:
            print("# left out here: " + p["name"] + " " + t["name"] + ": " + not_here[key], file=sys.stderr)
            continue
        arg = flag[kind] if kind == "lib" else flag[kind] + " " + t["name"]
        groups.setdefault((p["name"], feats), []).append(arg)
for p in m["packages"]:
    if p["id"] in members:
        for t in p["targets"]:
            seen.add((p["name"], t["name"]))
gone = [a + " " + b for (a, b) in not_here if (a, b) not in seen]
if gone:
    sys.exit("left out on this OS but no longer a target: " + ", ".join(gone))
if not groups and not only:
    sys.exit("no skipped targets found: the step is not looking at the manifests")
for (pkg, feats), args in sorted(groups.items()):
    print(pkg + "|" + ",".join(feats) + "|" + " ".join(args))
')"
n_linted=0
while IFS='|' read -r pkg feats args; do
    [ -n "$pkg" ] || continue
    echo "-- $pkg${feats:+ (features $feats)}: $args"
    # shellcheck disable=SC2086
    cargo clippy -p "$pkg" --locked ${feats:+--features "$feats"} $args -- -D warnings
    # shellcheck disable=SC2086
    n_linted=$((n_linted + $(printf '%s\n' $args | grep -c '^--')))
done <<<"$skipped"
echo "skipped targets: $n_linted linted by name with clippy -D warnings${only:+ (packages: $only)}"
