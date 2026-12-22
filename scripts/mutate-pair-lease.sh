# The replay of the reference's record of a pair's lease (CN173; control section 6.3
# rules 4 and 6): crates/k5-node/tests/leaserec.rs on node-pair-lease. Each mutation
# must make the replay fail; unmutated it passes. The job's git directory is
# read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
A=crates/k5-roster/src/admit.rs
R=crates/k5-roster/src/reroot.rs
T=crates/k5-roster/src/time.rs
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$A" "$KEEP/admit.rs" && cp "$R" "$KEEP/reroot.rs" && cp "$T" "$KEEP/time.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/admit.rs" "$A" && cp "$KEEP/reroot.rs" "$R" && cp "$KEEP/time.rs" "$T" && cp "$KEEP/node.rs" "$N"; }
run() {
  cargo test --locked -p k5-node --test leaserec --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -4
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the lease is the role of the peer alone" "$A" '    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))' '    Some(own.and_then(of).map_or(peers, |_| peers))'
mutate "the lease is the role of the machine alone" "$A" '    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))' '    Some(own.and_then(of).map_or(peers, |mine| mine))'
mutate "a lease is out one second early" "$T" '            (true, Some(top), Some(est)) => est.saturating_sub(top) <= seconds,' '            (true, Some(top), Some(est)) => est.saturating_sub(top) < seconds,'
mutate "a lease holds one second longer" "$T" '            (true, Some(top), Some(est)) => est.saturating_sub(top) <= seconds,' '            (true, Some(top), Some(est)) => est.saturating_sub(top) <= seconds + 1,'
mutate "the relayed lease is the lease of role 1" "$R" '            relayed_lease: holds(state.leases[5]),' '            relayed_lease: holds(state.leases[0]),'
mutate "a member leases its session with a hub" "$A" '    if f.i_am_hub || listed == Listed::Hub {' '    if f.i_am_hub {'
mutate "a hub leases its sessions with members" "$A" '    if f.i_am_hub || listed == Listed::Hub {' '    if listed == Listed::Hub {'
mutate "the clock of the node does not stop where a lease ends" "$N" '        if let Some(due) = self.machine.as_ref().and_then(|m| m.next_due_in()) {' '        if let Some(due) = self.machine.as_ref().and_then(|m| m.next_due_in()).filter(|_| false) {'
restore || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
