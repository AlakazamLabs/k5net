# Job 72d, the daemon's arm for K5P drafts 69, 73 and 74 (promotion, the door's end)
# and the path crate's PN54. Each mutation must make a test fail; unmutated they pass.
# The files are changed in this job's copy only and put back. The three that no test
# of this job saw (node_send acting on the events of its output, the lanes' epoch at
# Promoted, Input::SessionPromoted) are in scripts/mutate-job72f.sh.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
M=crates/k5-net-path/src/manager.rs
cp "$D" "$KEEP/dataplane.rs" && cp "$M" "$KEEP/manager.rs" || exit 9
restore() { cp "$KEEP/dataplane.rs" "$D" && cp "$KEEP/manager.rs" "$M" || exit 9; }
run() {
  cargo test --locked -p k5-net --no-fail-fast --test relay -- a_session_made_while_the_lease_is_out_is_normal_when_it_returns a_door_is_erased_at_both_ends_when_the_suspension_ends >"$KEEP/out1" 2>&1
  st=$?
  cargo test --locked -p k5-net-path --no-fail-fast --test negatives -- pn54_ >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" -A1 "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st and $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
restore
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutate "draft 74: no tick after set_suspended (the handshake owed is not started then)" $D '        c.ep.set_suspended(on);
        c.tick_now(now_ms);' '        c.ep.set_suspended(on);
        c.ep_dirty = true;'
mutate "draft 69: no tick after set_member (Promoted waits for a later output)" $D '        self.tick_now(now_ms);
        if record.hub {' '        if record.hub {'
mutate "draft 73 (N70): no last HEAD on the door before its end" $D '        if door_ends && let Some(head) = self.last_head.clone() {' '        if false && let Some(head) = self.last_head.clone() {'
mutate "PN54: a peer gone keeps its hint" $M '                    actions.push(Action::EraseHint { peer });' ''
restore
mutation_finish
