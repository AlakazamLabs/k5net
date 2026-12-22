# Job 72e, the daemon's arm for the node's Effect::Handshake (interface v2.15): one
# ordinary start, held by K5P's back-off. Each mutation must make a test fail; unmutated
# they pass. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
cp "$D" "$KEEP/dataplane.rs" || exit 9
restore() { cp "$KEEP/dataplane.rs" "$D" || exit 9; }
run() {
  cargo test --locked -p k5-net --no-fail-fast --test real_node -- behind_the_door_a_new_head_starts_one_handshake_and_the_back_off_holds_the_next >"$KEEP/out1" 2>&1
  st=$?
  cargo test --locked -p k5-net --no-fail-fast --test relay -- the_nodes_handshake_is_one_ordinary_start_that_the_back_off_holds >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" -A1 "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st and $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
restore
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutate "v2.15: the start by hand, which the back-off does not hold" $D '        if c.start(peer, now_ms).is_err() {' '        if c.connect_by_hand(peer, now_ms).is_err() {'
mutate "v2.15: no start at all" $D '        if c.start(peer, now_ms).is_err() {' '        if true {'
restore
mutation_finish
