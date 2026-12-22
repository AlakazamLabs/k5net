# Each mutation of step 8's two rules at the node (it asks on the member's session alone;
# it forgets the join's principal when the wait begins) must make its tests fail;
# unmutated they pass.
set -o pipefail
. scripts/lib/mutations.sh
J=crates/k5-node/src/node/joiner.rs
KEEP=$(mktemp -d)
cp "$J" "$KEEP/joiner.rs" || exit 9
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/joiner.rs" "$J" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-node --test join --test joiner --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
# Asking on the member's session alone is held twice: the join session is dropped when the
# wait begins, and the ask looks at the member's session only. Either alone changes
# nothing a test can see about the asks, so the first mutation breaks both.
mutate "in the wait it asks on the join session" "$J" '        let on = if matches!(join.stage, JoinStage::Waiting(_)) {
            join.member
        } else {' '        let on = if false {
            join.member
        } else {' + "$J" '        join.session = None;
        out.push(Effect::Forget { peer: principal });' '        out.push(Effect::Forget { peer: principal });'
mutate "the join principal is not forgotten when the wait begins" "$J" '        out.push(Effect::Forget { peer: principal });' '        let _ = principal;'
mutate "the join session is kept when the wait begins" "$J" '        join.session = None;
        out.push(Effect::Forget { peer: principal });' '        out.push(Effect::Forget { peer: principal });'
cp "$KEEP/joiner.rs" "$J" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node --test join --test joiner --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
