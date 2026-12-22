#!/usr/bin/env bash
# The paths model's walks through the real path manager, judged by the model's monitor
# (spec/k5p-paths-v1.md §12: PA1 to PA4, PA6 and PA8). scripts/check.sh runs this as a step;
# scripts/precheck.sh runs it when k5-net-path is named.
#   1. model/checker/paths_check.py --walks-only: the input sequences, 20 for each of the
#      checker's 21 configurations and 5 for each of its 3 aimed walks (435), the same
#      every time; nothing is explored.
#   2. crates/k5-net-path/tests/paths_monitor.rs (feature paths-monitor): the real
#      PathManager is given every sequence and writes what it does as a trace.
#   3. paths_check.py --monitor: the trace is judged from its lines alone.
#
# WHAT THIS STEP IS SHOWN TO CATCH (scripts/mutate-paths-monitor.sh: seven mutations of
# the real manager, each run through this whole step, each ending "step exit 1" with the
# monitor naming the property):
#   - a path in Probing used as if Validated (PA1);
#   - the budget letting every request go (PA2);
#   - the last 8 of the 64 going to anyone (PA2);
#   - a response on the limited session validating a pair-table path (PA1, PA2);
#   - a kept path that has gone silent neither erased nor due to be (PA3);
#   - a list on a session the manager does not hold taken as its newest normal
#     session's (PA3, PA6);
#   - a limited session's list put into the pair table (PA3, PA6).
# The first is caught by the walks of the configurations A to S (380), and the last two
# by those of W and X, which give a list on a session that is not up (40). The other
# four are caught only by the three AIMED walks (T, U, V in the checker): the 380 never
# bring a manager to
# 64 requests to one address inside 60 seconds, to a kept path answered from elsewhere for
# 30 seconds, or to a response on the limited session for the pair table's request.
# What it is NOT shown to catch: anything no mutation here stands for. PA5 and PA7 are not
# in the monitor at all, and a rule a walk does not reach is not held by this step.
#
# Fails loudly: a walk the rule model itself faults, a walk count that is not 435, a
# test failure, or any verdict but the monitor's passing line.
set -euo pipefail
cd "$(dirname "$0")/.."
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
jobs="${K5NET_TEST_CPUS:-$(python3 -I -c 'import os; print(os.cpu_count() or 1)')}"
start=$SECONDS
python3 -I model/checker/paths_check.py --walks-only "$dir/walks" --parallel "$jobs"
walks="$(grep -c '^RESET' "$dir/walks")"
if [ "$walks" != 435 ]; then
    echo "FAILURE paths: $walks walks, not 435 (21 configurations, 20 each, and 3 aimed walks, 5 each)" >&2
    exit 1
fi
made=$((SECONDS - start))
K5NET_PATHS_WALKS="$dir/walks" K5NET_PATHS_TRACE="$dir/trace" \
    cargo test -p k5-net-path --locked --features paths-monitor --test paths_monitor
replayed=$((SECONDS - start - made))
python3 -I model/checker/paths_check.py --monitor "$dir/trace" | tee "$dir/verdict"
if ! grep -qx 'RESULT: the trace keeps PA1 to PA4, PA6 and PA8' "$dir/verdict"; then
    echo "FAILURE paths: the monitor did not pass the real path manager's trace" >&2
    exit 1
fi
echo "paths: $walks walks ($(wc -l < "$dir/walks" | tr -d ' ') lines, sha256 $(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()[:16])' "$dir/walks")) on $jobs processes in $made s; replayed in $replayed s; $(wc -l < "$dir/trace" | tr -d ' ') trace lines judged; $((SECONDS - start)) s in all"
