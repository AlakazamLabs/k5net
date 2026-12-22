#!/usr/bin/env bash
# The gate with a short log: runs scripts/check.sh, keeps its whole output in a file,
# and prints the lines a reader of a gate needs:
#   - every step ("== …"), the commit line and "== gate passed";
#   - each step's wall time and the summary of them, slowest first ("TIME …");
#   - every FAILURE, FAILED and "error" line, each failing "test result" line, the
#     monitor step's "part K…" lines, and cargo nextest's line for each test that failed
#     ("FAIL [", a signal or a timeout) and its "Summary [" line (how many ran);
#   - a failed soak_stack's own explanation of a reorder: its "PATHEVENTS … UNEXPLAINED"
#     and "DIAG" lines (check.sh prints the soak's output only when it fails);
#   - for EVERY PANIC, the "panicked at <file>:<line>" line AND ITS MESSAGE: the lines
#     after it up to the next empty line or the "note: run with" line (12 at most).
#     A filter that keeps only the "panicked" line loses what the test said (the
#     assertion, left and right), which is the part that tells a failure from another.
# Then "CHECK EXIT <n>", the status of check.sh, which is also this script's own.
#   scripts/gate.sh                  run the gate and print the short log
#   scripts/gate.sh --shard 1/2      run shard 1 of the gate (or 2/2: shard 2), as its
#                                    own job; neither shard alone is the gate
#   scripts/gate.sh --filter <log>   print the short log of a whole log already made
#   scripts/gate.sh --pair <a> <b>   judge two shards' short logs (each job's output):
#                                    "GATE PASSED" only if one is shard 1/2 and the
#                                    other 2/2, of the same commit, each ending in its
#                                    "== gate shard N/2 passed" and "CHECK EXIT 0";
#                                    else "GATE NOT PASSED" with the reason, exit 1
# A gate that must be read test by test (each "test <name> ... ok" by its own line) runs
# scripts/check.sh itself, whose output is the whole log.
set -uo pipefail
cd "$(dirname "$0")/.."
# A runner's own variables, mapped to the K5NET_* names this tree reads, when the mapping
# file is there (it is kept out of the public tree); without it the defaults apply.
if [ -f scripts/compute-env.sh ]; then . scripts/compute-env.sh; fi
short() {
    awk '
        /panicked at/ { print; keep = 12; next }
        keep > 0 {
            if ($0 ~ /^note: run with/ || $0 ~ /^[[:space:]]*$/) { keep = 0 }
            else { print; keep--; next }
        }
        /^== |^TIME |FAILURE|FAILED|^error|^test result: F|^[[:space:]]+(FAIL|SIGSEGV|SIGABRT|SIGKILL|SIGBUS|TIMEOUT|LEAK-FAIL|ABORT) \[|^[[:space:]]+Summary \[|^part K|^PATHEVENTS.*UNEXPLAINED|^DIAG/ { print }
    ' "$1"
}
if [ "${1:-}" = "--filter" ]; then
    [ -r "${2:-}" ] || { echo "usage: scripts/gate.sh --filter <log>" >&2; exit 2; }
    short "$2"
    exit 0
fi
if [ "${1:-}" = "--pair" ]; then
    [ "$#" -eq 3 ] && [ -r "$2" ] && [ -r "$3" ] || { echo "usage: scripts/gate.sh --pair <short log> <short log>" >&2; exit 2; }
    python3 -I - "$2" "$3" <<'PAIR'
import re, sys
def read(path):
    text = open(path, errors="replace").read()
    commit = re.findall(r"^== commit: ([0-9a-f]{40})$", text, re.M)
    shard = re.findall(r"^== shard: (\S+)$", text, re.M)
    passed = re.findall(r"^== gate shard ([12])/2 passed", text, re.M)
    exits = re.findall(r"^CHECK EXIT (\d+)$", text, re.M)
    return path, commit, shard, passed, exits
why = []
logs = [read(p) for p in sys.argv[1:3]]
for path, commit, shard, passed, exits in logs:
    if len(commit) != 1:
        why.append("%s: %d commit lines" % (path, len(commit)))
    if shard not in (["1/2"], ["2/2"]):
        why.append("%s: not one shard's log (shard lines: %s)" % (path, shard or "none"))
    if exits != ["0"]:
        why.append("%s: CHECK EXIT %s" % (path, exits or "missing"))
    if not shard or passed != [shard[0][0]]:
        why.append("%s: no '== gate shard %s passed' line" % (path, shard[0] if shard else "N/2"))
if sorted(s for l in logs for s in l[2]) != ["1/2", "2/2"]:
    why.append("the two logs are not shard 1/2 and shard 2/2")
if logs[0][1] != logs[1][1]:
    why.append("the two shards ran different commits: %s and %s" % (logs[0][1], logs[1][1]))
if why:
    print("GATE NOT PASSED")
    for w in why:
        print("  " + w)
    sys.exit(1)
print("GATE PASSED: shards 1/2 and 2/2 of commit %s" % logs[0][1][0])
PAIR
    exit $?
fi
shard_args=()
case "$#:${1:-}:${2:-}" in
    0::) ;;
    2:--shard:1/2 | 2:--shard:2/2) shard_args=(--shard "$2") ;;
    *) echo "usage: scripts/gate.sh [--shard 1/2|--shard 2/2] | --filter <log> | --pair <log> <log>" >&2; exit 2 ;;
esac
log="$(mktemp)"
bash scripts/check.sh "${shard_args[@]+"${shard_args[@]}"}" >"$log" 2>&1
st=$?
short "$log"
echo "CHECK EXIT $st"
exit "$st"
