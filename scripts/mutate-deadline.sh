# Each mutation of the node's list of the seconds its clock stops at by itself
# (crates/k5-node, Node::step_bound, and Node::next_deadline which asks for the first of
# them) must make the named tests fail; unmutated they pass. The first mutation is the
# fault as it was: the deadline asked for the next `est` save only. The job's git
# directory is read-only: the file is kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N"; }
T="--test deadline"
run() {
  cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/node.rs" "$N" | head -6
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "the deadline asks for the next est save only (the fault as it was)" "$N" '        let mut in_secs = self.step_bound(secs);' '        let mut in_secs = EST_EVERY - secs % EST_EVERY;'
mutate "the signer's heartbeat is not in the list" "$N" '            if let Some(due) = held.signer.heartbeat_due_in() {
                step = step.min(due.max(1));
            }
            let round' '            let round'
mutate "the end of a TIME round and the next ask are not in the list" "$N" '            for at in [round, held.time_again].into_iter().flatten() {
                step = step.min(at.saturating_sub(secs).max(1));
            }' '            let _ = round;'
mutate "a session's next HEAD is not in the list" "$N" '        if let Some(due) = self.heads_due_in(secs) {
            step = step.min(due.max(1));
        }' ''
restore || exit 9
echo "=== RESTORED"
run "RESTORED"
mutation_unmutated "RESTORED" "$st" "$KEEP/out"
mutation_finish
