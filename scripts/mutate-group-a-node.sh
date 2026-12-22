# Each mutation of a rule that the reference's group A record covers at a NODE must make
# crates/k5-node/tests/group_a.rs fail; unmutated it passes. The files are changed in
# this job's copy only and put back. The first changes two places: the node says
# nothing while an entry waits for the disk (refresh returns at once), so saying it
# early needs both the early call and that test gone.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
R=crates/k5-roster/src/notice.rs
cp "$N" "$KEEP/node.rs" && cp "$R" "$KEEP/notice.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/notice.rs" "$R" || exit 9; }
run() {
  cargo test --locked -p k5-node --test group_a --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new [+ file old new]...: one place, or more
  restore
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "CN26: what an entry changes is said before it is saved" $N '        self.wait_for_state(pass_on, peer, froze);
        self.write_state(p, out);' '        self.wait_for_state(pass_on, peer, froze);
        self.write_state(p, out);
        self.refresh(out);' + $N '    fn refresh(&mut self, out: &mut Vec<Effect>) {
        if self.state_waits.is_some() {
            return;
        }' '    fn refresh(&mut self, out: &mut Vec<Effect>) {'
mutate "CN93: a notice stamped with the base_epoch a re-root names is refused" $R '        if notice.epoch != view.epoch && Some(notice.epoch) != view.base_epoch {' '        if notice.epoch != view.epoch {'
mutate "CN121: an accepted pass id is not saved" $N '            self.counts.passes_accepted += 1;
            // Its id is saved (step 8): a replay after a restart is dropped too.
            self.write_state(p, out);' '            self.counts.passes_accepted += 1;'
mutate "CN121: a re-root does not end the passes" $R '        out.extend(self.passes.drain(..).map(|p| Noted::PassEnd(p.id)));
        self.pass_ids.clear();' '        self.pass_ids.clear();'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
