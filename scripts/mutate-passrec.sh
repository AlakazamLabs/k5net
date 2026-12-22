# The replays of the reference's records of a pass at its holder
# (crates/k5-node/tests/passrec.rs: node-pass-crash-loop, node-pass-holder-side (b), (c);
# and holderrec.rs: node-pass-holder with its times after the restart's start). Each
# mutation must make a replay fail; unmutated they pass. The job's git directory is
# read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
R=crates/k5-roster/src/reroot.rs
O=crates/k5-roster/src/notice.rs
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$R" "$KEEP/reroot.rs" && cp "$O" "$KEEP/notice.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/reroot.rs" "$R" && cp "$KEEP/notice.rs" "$O" && cp "$KEEP/node.rs" "$N"; }
run() {
  cargo test --locked -p k5-node --test passrec --test holderrec --no-fail-fast >"$KEEP/out" 2>&1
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
mutate "a start counts nothing against a pass held" "$R" '            let ran = own.ran.saturating_add(OWN_START_CHARGE);' '            let ran = own.ran;'
mutate "the time of a pass held is not saved on the running minute" "$N" '                if self.machine.as_ref().is_some_and(|m| m.timing()) {' '                if self.machine.as_ref().is_some_and(|m| m.timing() && false) {'
mutate "the holder takes a file approved by a key that is no token of its list" "$O" '        if !two_tokens {
            return Err(Why::Approvals);' '        if false && !two_tokens {
            return Err(Why::Approvals);'
mutate "the holder takes a pass of an epoch that is not that of its last re-root" "$O" '        let epoch_is_mine = pass.epoch == view.epoch;' '        let epoch_is_mine = pass.epoch == view.epoch || true;'
mutate "a pass one second too old is taken" "$O" '            .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE) < top);' '            .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE + 1) < top);'
mutate "a pass file that does not decode is not counted" "$N" '                self.counts.own_pass_files_refused += 1;
' ''
restore || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
