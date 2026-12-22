# Each mutation of what the roster machine says is next due by its clock
# (k5-roster, Machine::next_due_in) and of the node's taking it into its one list
# (k5-node, Node::step_bound) must make the named test fail; unmutated they pass. Each
# is a deadline nobody asks for: the act is then found at the node's next tick, late.
# The job's git directory is read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
N=crates/k5-node/src/node.rs
R=crates/k5-roster/src/reroot.rs
O=crates/k5-roster/src/notice.rs
KEEP=$(mktemp -d)
cp "$N" "$KEEP/node.rs" && cp "$R" "$KEEP/reroot.rs" && cp "$O" "$KEEP/notice.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/reroot.rs" "$R" && cp "$KEEP/notice.rs" "$O"; }
T="--test group_a --test holder --test node --test deadline"
NAMES='a_pass_ends_at_a_quiet_node_in_its_own_second|a_kept_notice_is_dropped_at_a_quiet_node_600_seconds_after_it_came|a_holders_pass_runs_out_at_a_quiet_node_in_its_own_second|the_leases_run_out_at_a_quiet_node_in_their_own_seconds|cn152_ii_a_newborn|cn155_a_quiet_hub|a_signers_quiet_life'
run() {
  cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test ($NAMES).* (ok|FAILED)$|^test result|^test .* FAILED$" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -6
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "the end of a pass the machine honours is not due" "$O" '        let passes = self.passes.iter().map(|p| p.left);' '        let passes = self.passes.iter().filter(|_| false).map(|p| p.left);'
mutate "a kept notice's 600 seconds are not due" "$O" '        let kept = self.kept.iter().map(|k| KEPT_SECONDS.saturating_sub(k.age));' '        let kept = self.kept.iter().filter(|_| false).map(|k| KEPT_SECONDS.saturating_sub(k.age));'
mutate "the end of a pass the machine holds is not due" "$R" '        .chain(own)
        .min()' '        .chain(own.filter(|_| false))
        .min()'
mutate "a lease's end is not due" "$R" '        .chain(leases)
        .chain(own)' '        .chain(leases.filter(|_| false))
        .chain(own)'
mutate "the node does not take the machine's next second into its list" "$N" '        if let Some(due) = self.machine.as_ref().and_then(|m| m.next_due_in()) {' '        if let Some(due) = self.machine.as_ref().and_then(|m| m.ask_due_in()) {'
restore || exit 9
echo "=== RESTORED"
run "RESTORED"
mutation_unmutated "RESTORED" "$st" "$KEEP/out"
mutation_finish
