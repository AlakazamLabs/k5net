# Control draft 128 (§5.2 "At a start"; row CN186): a signer's time at a start is the
# highest of its saved value, its machine's est and the time of the last re-root on its
# log.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test keptrec -- cn186_ >"$KEEP/out" 2>&1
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
mutate "CN186: a signer starts from its saved value alone" $N '        let time = saved.max(est).max(reroot);' '        let time = saved;'
mutate "CN186: the est of its machine is left out" $N '        let time = saved.max(est).max(reroot);' '        let time = saved.max(reroot);'
mutate "CN186: the time of the last re-root is left out" $N '        let time = saved.max(est).max(reroot);' '        let time = saved.max(est);'
mutate "CN186: the saved value is left out" $N '        let time = saved.max(est).max(reroot);' '        let time = est.max(reroot);'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
