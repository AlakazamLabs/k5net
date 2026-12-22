#!/usr/bin/env bash
# Build and run the quinn-proto external-keys spike on a compute node.
#
#   spikes/quinn-keys/run.sh
#
# Writes, relative to the repo root (job paths stripped):
#   spikes/quinn-keys/results/run.txt          unit tests + every scenario
#   spikes/quinn-keys/results/cargo-tree-rustls.txt
#   spikes/quinn-keys/deny-licenses.txt
# Exits non-zero if a unit test or a scenario fails, if rustls is in the
# graph, or if the licence check fails.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
tdir="${CARGO_TARGET_DIR:-$root/target}"
res=spikes/quinn-keys/results
mkdir -p "$res"

strip() { sed -e "s#$root/#./#g" -e "s#$root#.#g" -e "s#$tdir#\$CARGO_TARGET_DIR#g" -e "s#$HOME#~#g"; }

echo "== commit: $(git rev-parse HEAD)"
echo "== node: $(uname -srm)"
cargo --version
rustc --version

locked=(--locked)
if ! cargo metadata --locked --format-version 1 >/dev/null 2>&1; then
    echo "== Cargo.lock lacks the spike's crates: resolving them (the job keeps Cargo.lock as an artifact)"
    locked=()
fi

# 1. Build, unit tests, scenarios. Debug build on purpose: quinn-proto's
#    debug_asserts (packet-space order, key state) stay on.
{
    echo "\$ cargo test -p quinn-keys-spike"
    cargo test "${locked[@]}" -p quinn-keys-spike 2>&1
    echo
    echo "\$ cargo run -p quinn-keys-spike"
    cargo run "${locked[@]}" -q -p quinn-keys-spike 2>&1
} | strip | tee "$res/run.txt"

# 2. rustls must be absent from the normal dependency graph.
set +e
tree="$(cargo tree -q "${locked[@]}" -e normal -i rustls 2>&1)"
trc=$?
set -e
{
    echo "\$ cargo tree -e normal -i rustls   (exit $trc)"
    echo "$tree"
} | strip | tee "$res/cargo-tree-rustls.txt"
if echo "$tree" | grep -q '^rustls v'; then
    echo "FAIL: rustls is in the dependency graph" >&2
    exit 5
fi
# The crates the release review excluded, in the spike's own graph (the cipher
# bench elsewhere in the workspace links aws-lc-rs on purpose).
for bad in aws-lc-rs aws-lc-sys rustls; do
    if cargo tree "${locked[@]}" -e normal -p quinn-keys-spike --prefix none 2>/dev/null | grep -q "^$bad v"; then
        echo "FAIL: $bad is in the dependency graph" >&2
        exit 5
    fi
done
echo "== the spike's resolved graph (normal deps):"
cargo tree "${locked[@]}" -e normal -p quinn-keys-spike 2>&1 | strip | tee "$res/cargo-tree-spike.txt"

# 3. Licences.
if ! command -v cargo-deny >/dev/null 2>&1; then
    cargo install --locked cargo-deny --version 0.22.0 --root "$tdir/tools" >/dev/null 2>&1
    export PATH="$tdir/tools/bin:$PATH"
fi
set +e
out="$(cargo deny --all-features check licenses 2>&1)"
rc=$?
set -e
{
    echo "\$ $(cargo deny --version)"
    echo "\$ cargo deny --all-features check licenses   (exit $rc)"
    echo "$out"
} | strip > spikes/quinn-keys/deny-licenses.txt
tail -5 spikes/quinn-keys/deny-licenses.txt
exit "$rc"
