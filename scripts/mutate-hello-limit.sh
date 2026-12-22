# Each mutation of the joiner's limit on J_HELLO (control draft 90, CN163) must make
# the replay of the reference's record fail; unmutated it passes.
set -o pipefail
. scripts/lib/mutations.sh
J=crates/k5-node/src/node/joiner.rs
KEEP=$(mktemp -d)
cp "$J" "$KEEP/joiner.rs" || exit 9
mutate() { # name file old new
  cp "$KEEP/joiner.rs" "$J" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-node --test joiner --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "no limit" "$J" 'j.first_hello.is_some_and(|at| secs >= at + JOIN_WAIT)' 'j.first_hello.is_some_and(|at| false && secs >= at + JOIN_WAIT)'
mutate "a second late" "$J" 'j.first_hello.is_some_and(|at| secs >= at + JOIN_WAIT)' 'j.first_hello.is_some_and(|at| secs > at + JOIN_WAIT)'
mutate "a second early" "$J" 'j.first_hello.is_some_and(|at| secs >= at + JOIN_WAIT)' 'j.first_hello.is_some_and(|at| secs + 1 >= at + JOIN_WAIT)'
mutate "counted from the last J_HELLO" "$J" '            join.first_hello.get_or_insert(secs);' '            join.first_hello = Some(secs);'
mutate "counted from the start of the join, not the first J_HELLO" "$J" 'j.first_hello.is_some_and(|at| secs >= at + JOIN_WAIT)' 'j.first_hello.is_some_and(|at| secs >= at.saturating_sub(1) + JOIN_WAIT)'
cp "$KEEP/joiner.rs" "$J" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node --test joiner --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test node_join_unanswered|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
