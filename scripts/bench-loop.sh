#!/usr/bin/env bash
# The data loop's benchmark suite (crates/k5-net/tests/bench_loop.rs), for a compute job
# on an idle node: builds the harness with the given profile and runs each case for 10 s.
# Usage: scripts/bench-loop.sh <profile> <label> [extra harness options...]
#   profile: bench-loop (release, debug assertions off but in k5-net) or host-test.
# Fails loudly: a case that panics or prints no result stops the suite.
set -euo pipefail
prof=${1:?profile}
tag=${2:?label}
shift 2
cargo build --locked -p k5-net --features dev-static-peers --profile "$prof" --test bench_loop 2>&1 | tail -2
bin=$(ls -t "${CARGO_TARGET_DIR:-target}/$prof/deps/"bench_loop-* | grep -v '\.d$' | head -1)
sha256sum "$bin"
run() {
    local out
    out=$("$bin" --seconds 10 "$@" 2>&1) || { echo "$out"; echo "case failed: $*" >&2; exit 1; }
    echo "$out" | grep -E '^(box|suite|ready|RESULT|STAGES|KERNEL)'
    echo "$out" | grep -q '^RESULT' || { echo "$out"; echo "no result: $*" >&2; exit 1; }
}
run --label "$tag-1flow" "$@"
run --label "$tag-1flow-t" --timing "$@"
run --label "$tag-8flows" --flows 8 "$@"
run --label "$tag-both" --both "$@"
run --label "$tag-plain-t" --plain --timing "$@"
