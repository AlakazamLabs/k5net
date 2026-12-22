#!/usr/bin/env bash
# The Mac approver's test-only access controls never ship (job 94; the release review's
# condition). k5-enclave's `dev-no-biometry` (keys with no Touch ID, for the headless
# tests) and k5-net's `dev-approver-test` (which turns it on) must be:
#   1. off by default in both manifests (`default = []`);
#   2. named by no other manifest: dev-no-biometry by k5-enclave's and k5-net's alone,
#      dev-approver-test by k5-net's alone;
#   3. off in every shipped graph: per target the daemon ships for, the normal-dependency
#      feature graph of k5-net (the `k5net` binary) holds k5-enclave (or the check is
#      looking at nothing) and neither feature, as scripts/check.sh proves p256's
#      `ecdsa` off;
#   4. refused by a release build: `cargo check --release` with either feature fails,
#      by the crate's own compile_error!;
#   5. absent from a release-optimized build with debug assertions on (the host-test
#      profile, where that compile_error! does not fire), by cargo's record of the units;
#   6. decrypting only behind Touch ID (the release review's condition for the switch to
#      the standby key, re-root part 2): k5-enclave's `decrypt`, which opens a sealed seed
#      such as the standby's, is called in k5-net's sources (outside their tests) from one
#      function alone, tools::standby's `open_seed`, which takes the key's access from the
#      sealed file through `access_of` (a build without the test feature knows Touch ID
#      alone; k5-enclave judges the restored key's access control against it, and makes
#      a fresh LAContext for every decrypt). k5-net calls the in-process one
#      (`k5enclave::here::decrypt`) nowhere: as root, `decrypt` runs it in the helper
#      child (k5-enclave's asuser::serve, which maps the access byte back the same way),
#      and its one caller is still open_seed; and, on macOS, the host-test build of k5net
#      imports both SecKeyCreateEncryptedData and SecKeyCreateDecryptedData (the check is
#      looking at the program that seals and opens).
# scripts/check.sh runs it; it can run alone. Every failure is a FAILURE line, all are
# printed, and the exit is 1 if there is any. Its last line counts what it judged.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

fails=0
fail() {
    echo "FAILURE: $*" >&2
    fails=$((fails + 1))
}
judged=0

# 1. Off by default.
for m in crates/k5-enclave/Cargo.toml crates/k5-net/Cargo.toml; do
    if grep -qxF 'default = []' "$m"; then
        judged=$((judged + 1))
    else
        fail "$m: the default feature set is not empty"
    fi
done

# 2. No other manifest names them.
others="$(grep -rln --include=Cargo.toml -F 'dev-no-biometry' . | grep -vxE '\./crates/(k5-enclave|k5-net)/Cargo.toml' || true)"
[ -z "$others" ] || fail "a manifest other than k5-enclave's and k5-net's names dev-no-biometry: $others"
others="$(grep -rln --include=Cargo.toml -F 'dev-approver-test' . | grep -vxF './crates/k5-net/Cargo.toml' || true)"
[ -z "$others" ] || fail "a manifest other than k5-net's names dev-approver-test: $others"

# 3. Off in every shipped graph.
for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin; do
    if ! feats="$(cargo tree -p k5-net -e features,normal --locked --target "$t" --prefix none 2>&1)"; then
        fail "cargo tree for $t: $feats"
        continue
    fi
    feats="$(echo "$feats" | sed 's/ (\*)$//' | sort -u)"
    if ! echo "$feats" | grep -q '^k5-enclave '; then
        fail "k5-enclave is not in k5-net's graph for $t: the check is not looking at it"
        continue
    fi
    found="$(echo "$feats" | grep -E '^(k5-enclave feature "dev-no-biometry"|k5-net feature "dev-approver-test")' || true)"
    if [ -n "$found" ]; then
        fail "in k5-net's shipped feature graph for $t: $found"
    else
        echo "$t: k5-net ships with k5-enclave and without dev-no-biometry or dev-approver-test"
        judged=$((judged + 1))
    fi
done

# 4. A release build refuses either.
log="$(mktemp)"
for pair in "k5-enclave dev-no-biometry" "k5-net dev-approver-test"; do
    set -- $pair
    if cargo check -p "$1" --release --locked --features "$2" >"$log" 2>&1; then
        fail "a release build of $1 with $2 compiled"
    elif ! grep -qF "the \`$2\` feature is for tests only" "$log" &&
        ! grep -qF 'the `dev-no-biometry` feature is for tests only' "$log"; then
        tail -20 "$log" >&2
        fail "the release build of $1 with $2 failed, but not by its compile_error!"
    else
        echo "a release build of $1 with $2 is refused by its compile_error!"
        judged=$((judged + 1))
    fi
done
rm -f "$log"

# 5. A release build WITH debug assertions (the host-test profile: release's optimizer,
#    debug-assertions on, where the compile_error! of step 4 does not fire) of the shipped
#    binary still builds k5-enclave and k5-net without either feature: read from cargo's
#    own record of each unit it built (--message-format=json, "features").
art="$(mktemp)"
if cargo build -p k5-net --bin k5net --profile host-test --locked --message-format=json >"$art" 2>/dev/null; then
    if verdict="$(python3 -I -c '
import json, sys
seen = {}
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact":
        continue
    name = m["target"]["name"]
    if name in ("k5enclave", "k5net_daemon"):
        seen[name] = m.get("features", [])
bad = [n + ": " + f for n, fs in seen.items() for f in fs if f in ("dev-no-biometry", "dev-approver-test")]
if set(seen) != {"k5enclave", "k5net_daemon"}:
    sys.exit("not every unit was seen: " + ", ".join(sorted(seen)))
if bad:
    sys.exit("built with: " + ", ".join(bad))
print("k5enclave " + str(seen["k5enclave"]) + ", k5net_daemon " + str(seen["k5net_daemon"]))
' "$art")"; then
        echo "a host-test build (release, debug assertions on) of k5net: $verdict"
        judged=$((judged + 1))
    else
        fail "the host-test build of k5net: $verdict"
    fi
else
    fail "the host-test build of k5net did not build"
fi

# 6. Decrypting: one caller in k5-net's sources, taking its access through access_of.
if ! verdict="$(python3 -I -c '
import re, sys, glob
calls = []
here = []
for f in sorted(glob.glob("crates/k5-net/src/**/*.rs", recursive=True)):
    text = open(f).read()
    # The code outside test modules: a file under a tests directory, or the part of a
    # file after its `#[cfg(test)]` line, is a test.
    if "/tests/" in f or f.endswith("/tests.rs"):
        continue
    code = text.split("#[cfg(test)]")[0]
    for i, l in enumerate(code.split("\n")):
        if re.search(r"\bk5enclave::decrypt\s*\(", l.split("//")[0]):
            calls.append((f, i + 1, code))
        if re.search(r"\bhere::decrypt\b", l.split("//")[0]):
            here.append("%s:%d" % (f, i + 1))
if here:
    sys.exit("the in-process k5enclave::here::decrypt is named outside the tests: %s" % ", ".join(here))
if len(calls) != 1:
    sys.exit("k5enclave::decrypt is called %d times outside the tests: %s" % (
        len(calls), ", ".join("%s:%d" % (f, n) for f, n, _ in calls)))
f, n, code = calls[0]
if not f.endswith("crates/k5-net/src/tools/standby.rs"):
    sys.exit("the one call of k5enclave::decrypt is not in tools/standby.rs: %s:%d" % (f, n))
body = code.split("pub fn open_seed")[1] if "pub fn open_seed" in code else ""
body = body.split("\npub fn ")[0].split("\nfn ")[0]
if "k5enclave::decrypt" not in body:
    sys.exit("the call of k5enclave::decrypt is not inside open_seed")
if not re.search(r"access_of\(", body):
    sys.exit("open_seed takes its access from somewhere other than access_of")
print("one call, in open_seed, its access from access_of")
')"; then
    fail "decrypting: $verdict"
else
    echo "$verdict"
    judged=$((judged + 1))
fi
if [ "$(uname -s)" = Darwin ]; then
    exe="$(python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "k5net" and m.get("executable"):
        print(m["executable"])
' "$art")"
    if [ -z "$exe" ] || [ ! -f "$exe" ]; then
        fail "the host-test build's k5net program was not found ($exe)"
    elif ! syms="$(nm -u "$exe" 2>&1)"; then
        fail "nm -u $exe: $syms"
    elif ! echo "$syms" | grep -q 'SecKeyCreateEncryptedData'; then
        fail "$exe imports no SecKeyCreateEncryptedData: the check is not looking at the program that seals"
    elif ! echo "$syms" | grep -q 'SecKeyCreateDecryptedData'; then
        fail "$exe imports no SecKeyCreateDecryptedData: the check is not looking at the program that opens the standby"
    else
        echo "the host-test build of k5net seals and opens (SecKeyCreateEncryptedData, SecKeyCreateDecryptedData)"
        judged=$((judged + 1))
    fi
fi
rm -f "$art"

echo "approver-feature-check: judged $judged, $fails failed"
[ "$fails" -eq 0 ]
