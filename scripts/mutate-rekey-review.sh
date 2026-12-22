# Control §3.4 in k5-roster's approver review: a key replacement (0x04) that ends a
# suspension this device holds says so in the warning block. The mutation must make a
# test of crates/k5-roster/tests/approve.rs fail; unmutated it passes. The file is changed
# in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
A=crates/k5-roster/src/approve.rs
cp "$A" "$KEEP/approve.rs" || exit 9
restore() { cp "$KEEP/approve.rs" "$A" || exit 9; }
run() {
  cargo test --locked -p k5-roster --test approve >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exits $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "a replacement says no suspension it ends" $A '.filter(|n| &n.peer_id == old).map(' '.filter(|n| &n.peer_id == old && false).map('
restore
mutation_finish
