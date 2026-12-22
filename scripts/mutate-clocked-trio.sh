# Relay gap 1, the clocked rows: EN29, EN30 and R7.12 (relay group C) replayed through whole
# daemons (crates/k5-net/tests/recovery.rs). Each mutation must make the named tests
# fail; unmutated they pass. Run from the repository root on a compute node
# (`bash scripts/mutate-clocked-trio.sh`). The job's git directory is read-only: each file
# is kept aside and put back. The tests run on the daemons' real clock, one at a time.
#   - k5-net-relay: §3's third case opens a relayed path that worked and went to Probing
#     after 10 s, not at once (EN29: the opens within 6.34 s of the restart).
#   - k5-net-path: a relayed path measured while its pair has no traffic, its 5-second
#     measurement due and done (R7.12: no open before the traffic, the path through the
#     restarted hub not measured).
#   - k5-net-path: a Suspect path never goes to Probing, so a path through the crashed hub
#     stays one A may send on (EN30: with no path Validated or Suspect, sending stops).
set -o pipefail
. scripts/lib/mutations.sh
M=crates/k5-net-path/src/manager.rs
R=crates/k5-net-relay/src/member.rs
KEEP=$(mktemp -d)
for f in "$M" "$R"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "$M" "$R"; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # what, cargo test's arguments...
  local what=$1
  shift
  timeout 40m cargo test --locked "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at|^REPLAY" "$KEEP/out" | cut -c1-240 | head -20
  echo "=== $what: test exit $st"
}
mutate() { # name file old new [+ file old new]..., then cargo test's arguments
  local name=$1
  local places=("$2" "$3" "$4")
  shift 4
  while [ "${1:-}" = + ]; do
    places+=(+ "$2" "$3" "$4")
    shift 4
  done
  restore
  mutation_apply "$name" "${places[@]}" || return 0
  echo "=== MUTATION: $name"
  run "MUTATION: $name" "$@"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
REC="-p k5-net --test recovery"
mutate "the third case's open after 10 s, not at once" "$R" '                            due: if worked { since } else { since + PROBING_MS },' '                            due: since + PROBING_MS,' $REC en29_replayed_a_hub_crashes_21_s_after_the_other_restarts_heartbeat_every_2_s -- --test-threads 1
mutate "a relayed path measured while its pair has no traffic" "$M" '                    let measure_due =
                        traffic && p.last_measure.is_none_or(|m| now >= m + MEASURE_MS);' '                    let measure_due = (traffic || matches!(p.via, Via::Relayed(_)))
                        && p.last_measure.is_none_or(|m| now >= m + MEASURE_MS);' + "$M" '                            if traffic {
                                at(p.last_measure.map_or(now, |m| m + MEASURE_MS));' '                            if traffic || matches!(p.via, Via::Relayed(_)) {
                                at(p.last_measure.map_or(now, |m| m + MEASURE_MS));' $REC r7_12_replayed -- --test-threads 1
mutate "a Suspect path never goes to Probing" "$M" '                    if now >= p.suspect_since + (3 * rto).max(SUSPECT_FOR_MIN_MS) {' '                    if false && now >= p.suspect_since + (3 * rto).max(SUSPECT_FOR_MIN_MS) {' $REC en30_replayed_a_hub_crashes_8_s_after_the_other_restarts_heartbeat_every_2_s -- --test-threads 1
restore
run "UNMUTATED" $REC replayed -- --test-threads 1
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
