# Control draft 123 (§4.2 "A freeze is saved"; row CN180): a machine saves that it is
# frozen together with the proof, and a restart leaves it frozen as it was.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
L=crates/k5-roster/src/log.rs
N=crates/k5-node/src/node.rs
cp "$L" "$KEEP/log.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/log.rs" "$L" && cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test catchup -- cn180_ a_fork_proof_freezes_the_machine >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "CN180: the freeze is not saved with the log" $L '            frozen: self.frozen,
            carried: self.carried.clone(),' '            frozen: None,
            carried: self.carried.clone(),'
mutate "CN180: a machine that starts frozen raises no alarm" $N '        let frozen = machine.log().frozen().is_some();' '        let frozen = false;'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
