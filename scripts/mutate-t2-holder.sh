# The tier 2 cases of a pass at its holder (vectors/control/tier2/t2-kd-43 to 52; control
# section 10, "The holder's side", drafts 108 to 110). First part: each mutation of
# k5-roster must make k5-roster's case test fail. Second part: each mutation of k5-node
# must make the node's run of the same cases fail (the node is compared with the roster
# machine there, so a mutation of k5-roster would change both alike and show nothing).
# The first lines of a failure say in which case; unmutated both tests pass.
# Usage: mutate-t2-holder.sh [roster|node]   (one part, for a job's time; default both)
# The job's git directory is read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
PART="${1:-both}"
R=crates/k5-roster/src/reroot.rs
O=crates/k5-roster/src/notice.rs
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$R" "$KEEP/reroot.rs" && cp "$O" "$KEEP/notice.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/reroot.rs" "$R" && cp "$KEEP/notice.rs" "$O" && cp "$KEEP/node.rs" "$N"; }
T="-p k5-roster --test kd --no-fail-fast -- the_notice_and_pass_cases_line_for_line"
run() {
  cargo test --locked $T >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|^error(\[|:)|panicked at" "$KEEP/out" | cut -c1-200
  grep -E "^t2-kd-[0-9]+(:|,) " "$KEEP/out" | head -3 | cut -c1-200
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
if [ "$PART" != node ]; then
mutate "a start counts nothing against a pass held" "$R" '            let ran = own.ran.saturating_add(OWN_START_CHARGE);' '            let ran = own.ran;'
mutate "a pass is used before the sum of the start is saved" "$R" '        if self.own_unsaved {
            return Vec::new();
        }' '        if false && self.own_unsaved {
            return Vec::new();
        }'
mutate "a pass is held past its seconds" "$R" '                Ok(pass) if own.ran < u64::from(pass.dur) => true,' '                Ok(pass) if own.ran < u64::from(pass.dur) + 100_000 => true,'
mutate "a seventeenth pass is taken" "$R" '        if self.own_passes.len() >= MAX_OWN_PASSES {' '        if false && self.own_passes.len() >= MAX_OWN_PASSES {'
mutate "a re-root does not drop the passes of the holder" "$R" '        for own in std::mem::take(&mut self.own_passes) {' '        for own in Vec::<OwnPass>::new() {'
mutate "a pass held does not open the own side of the holder" "$R" '            passed: self.notices.passed().contains(peer) || self.own_targets().contains(peer),' '            passed: self.notices.passed().contains(peer),'
mutate "a file that names another holder is taken" "$R" '        if &pass.holder != me {' '        if false && &pass.holder != me {'
mutate "the id of a pass taken from a file is not saved" "$O" '        self.pass_ids.push(own);
        Ok(())' '        Ok(())'
mutate "the holder takes a file while the one list of ids is full" "$O" '        let seen = self.pass_ids.contains(&own);
        if seen || self.pass_ids.len() >= MAX_PASS_IDS {' '        let seen = self.pass_ids.contains(&own);
        if seen {'
mutate "the holder takes a pass of an epoch that is not that of its last re-root" "$O" '        let epoch_is_mine = pass.epoch == view.epoch;' '        let epoch_is_mine = pass.epoch == view.epoch || true;'
mutate "the holder takes a file approved by a key that is no token of its list" "$O" '        if !two_tokens {
            return Err(Why::Approvals);' '        if false && !two_tokens {
            return Err(Why::Approvals);'
restore || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
fi
if [ "$PART" != roster ]; then
# The node through the same cases.
T="-p k5-node --test kd_node --no-fail-fast"
mutate "node: the passes a re-root deletes are counted a second late" "$N" '            // here, in this step, not at the next second.
            self.own_passes_counted();' '            // here, in this step, not at the next second.'
mutate "node: a pass is presented on every new session, not to its targets only" "$N" '                if !targets.contains(&peer)
                    ||' '                if false && !targets.contains(&peer)
                    ||'
mutate "node: the pass is not saved when the file is taken" "$N" '                self.write_state(p, out);
                self.present_passes(out);' '                self.present_passes(out);'
mutate "node: the time of a pass held is not saved on the running minute" "$N" '                if self.machine.as_ref().is_some_and(|m| m.timing()) {' '                if self.machine.as_ref().is_some_and(|m| m.timing() && false) {'
restore || exit 9
echo "=== UNMUTATED NODE"
run "UNMUTATED NODE"
mutation_unmutated "UNMUTATED NODE" "$st" "$KEEP/out"
fi
mutation_finish
