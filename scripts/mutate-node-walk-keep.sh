# Control 4.1 ("entries fetched in a walk are held in memory only") at the node and in
# the roster's log: nothing is written for an entry kept in a walk back, and a judged
# entry kept beside the chain is written as before. Each mutation must make a test of
# crates/k5-node/tests/walkkeep.rs or crates/k5-roster/tests/limits.rs fail; unmutated
# they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
L=crates/k5-roster/src/log.rs
cp "$N" "$KEEP/node.rs" && cp "$L" "$KEEP/log.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/log.rs" "$L" || exit 9; }
run() {
  { cargo test --locked -p k5-node --no-fail-fast --test walkkeep && cargo test --locked -p k5-roster --no-fail-fast --test limits; } >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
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
mutate "the state is written again for an entry kept in a walk back" $N '                if kept_is_saved {
                    self.write_state(p, out);
                }' '                let _ = kept_is_saved;
                self.write_state(p, out);'
mutate "a judged entry kept beside the chain is not written" $N '                if kept_is_saved {
                    self.write_state(p, out);
                }' '                let _ = kept_is_saved;'
mutate "an entry kept in a walk back counts as saved" $L '        self.kept.iter().any(|k| &k.id == id && k.valid)' '        self.kept.iter().any(|k| &k.id == id)'
restore
mutation_finish
