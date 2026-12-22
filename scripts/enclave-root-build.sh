#!/usr/bin/env bash
# Builds on a Mac, as a user that is not root (a compute job's user), what
# scripts/enclave-root-run.sh runs as root on another Mac with `--bins`: the Enclave
# test binaries of k5-enclave (feature dev-no-biometry) and of k5-net (feature
# dev-approver-test: its library's tests, and tests/enclave_as_user.rs where the tree has
# it), the k5net program built with that feature (the helper), a MANIFEST naming each,
# and a copy of the run script; then a tar of the directory with SHA256SUMS beside it.
#
#   bash scripts/enclave-root-build.sh out/enclave-root
#
# The tar is OUT.tgz and its sums OUT.sha256 (for a compute job: --artifact
# 'out/enclave-root.*'). On the other Mac, as the user at its screen:
#   tar -xzf enclave-root.tgz && sudo -S bash enclave-root/enclave-root-run.sh --bins enclave-root
# Debug info is left out (CARGO_PROFILE_DEV_DEBUG=0) to keep the tar small; a panic
# still names its file and line. Last line: `enclave-root-build: BUILT …` or `FAILED`.
set -uo pipefail
die() { echo "REFUSED: $*"; echo "enclave-root-build: FAILED"; exit 2; }
cd "$(git rev-parse --show-toplevel)" || exit 2
[ "$(uname -s)" = Darwin ] || die "macOS only: the binaries run on a Mac"
[ "$(id -u)" != 0 ] || die "never build as root"
OUT=${1:-}
[ -n "$OUT" ] || die "usage: enclave-root-build.sh OUT_DIR"
case "$OUT" in /* | ..*) die "OUT_DIR is a path inside the repository" ;; esac
rm -rf "$OUT" "$OUT.tgz" "$OUT.sha256"
mkdir -p "$OUT" || die "can't make $OUT"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export CARGO_PROFILE_DEV_DEBUG=0
helper=0
[ -f crates/k5-net/tests/enclave_as_user.rs ] && helper=1
net_targets=(--lib)
[ "$helper" = 1 ] && net_targets+=(--test enclave_as_user)

# Each artifact cargo built, as "kind name path" (kind: test for a test binary, bin for
# a program), from cargo's own record.
artifacts() {
  python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact" or not m.get("executable"):
        continue
    t = m["target"]
    kind = "test" if m["profile"]["test"] else "bin"
    name = t["name"] + ("-" + t["kind"][0] if kind == "test" else "")
    print(kind, name, m["executable"])
' "$1"
}
cargo test --locked --no-run --message-format=json -p k5-enclave --features dev-no-biometry \
  --lib --test enclave >"$W/enclave.json" 2>"$W/enclave.err" || { tail -30 "$W/enclave.err"; die "k5-enclave's tests did not build"; }
cargo test --locked --no-run --message-format=json -p k5-net --features dev-approver-test \
  "${net_targets[@]}" >"$W/net.json" 2>"$W/net.err" || { tail -30 "$W/net.err"; die "k5-net's tests did not build"; }
cargo build --locked --message-format=json -p k5-net --features dev-approver-test --bin k5net \
  >"$W/bin.json" 2>"$W/bin.err" || { tail -30 "$W/bin.err"; die "the k5net program did not build"; }

{
  echo "commit $(git rev-parse HEAD)"
  echo "helper $helper"
} >"$OUT/MANIFEST"
n=0
while read -r kind name path; do
  [ "$kind" = test ] || continue
  cp "$path" "$OUT/$name" || die "copy $path"
  echo "enclave $name" >>"$OUT/MANIFEST"
  n=$((n + 1))
done < <(artifacts "$W/enclave.json")
while read -r kind name path; do
  [ "$kind" = test ] || continue
  cp "$path" "$OUT/$name" || die "copy $path"
  echo "net $name" >>"$OUT/MANIFEST"
  n=$((n + 1))
done < <(artifacts "$W/net.json")
k5net=$(artifacts "$W/bin.json" | awk '$1 == "bin" && $2 == "k5net" { print $3 }')
[ -n "$k5net" ] && [ -x "$k5net" ] || die "the k5net program was not in cargo's record"
cp "$k5net" "$OUT/k5net" || die "copy $k5net"
if [ -f scripts/enclave-root-run.sh ]; then
  cp scripts/enclave-root-run.sh "$OUT/" || die "copy the run script"
fi
grep -q '^enclave ' "$OUT/MANIFEST" && grep -q '^net ' "$OUT/MANIFEST" || die "a test binary is missing from the MANIFEST"
tar -C "$(dirname "$OUT")" -czf "$OUT.tgz" "$(basename "$OUT")" || die "tar"
(cd "$OUT" && shasum -a 256 MANIFEST k5net $(sed -n -E 's/^(enclave|net) //p' MANIFEST)) >"$OUT.sha256" || die "sums"
shasum -a 256 "$OUT.tgz" >>"$OUT.sha256"
cat "$OUT/MANIFEST"
cat "$OUT.sha256"
echo "enclave-root-build: BUILT $n test binaries and k5net at $(git rev-parse --short HEAD), $(du -h "$OUT.tgz" | cut -f1) in $OUT.tgz"
