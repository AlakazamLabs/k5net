# K5P in k5-p: a submitted rotation withdrawn (control §3.4, draft 134) and one applied
# at a start (control §3.4: the old keys are forgotten at a restart), the two calls the
# daemon makes for interface v2.19. Each mutation must make a test of
# crates/k5-p/tests/endpoint.rs fail; unmutated they pass. The files are changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
R=crates/k5-p/src/responder.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$R" "$KEEP/responder.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/responder.rs" "$R" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test endpoint -- withdraw withdrawn applied_at_a_start >"$KEEP/out" 2>&1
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
mutate "the responder is not told of the withdrawal" $E '        self.responder.withdraw_static();
        true' '        true'
mutate "the responder keeps a withdrawn key" $R '    pub fn withdraw_static(&mut self) {
        if self.pending.take().is_some() {' '    pub fn withdraw_static(&mut self) {
        if self.pending.is_some() {'
mutate "a withdrawal with nothing submitted says it withdrew" $E '        if self.rotation.pending.take().is_none() {
            return false;
        }
        self.responder.withdraw_static();' '        if self.rotation.pending.take().is_none() {
            return true;
        }
        self.responder.withdraw_static();'
mutate "applied at a start, the old key is kept" $E '        if !self.apply_rotation(0) {
            return false;
        }
        self.forget_own_previous();' '        if !self.apply_rotation(0) {
            return false;
        }'
mutate "applied at a start, the old key's sessions stay" $E '        for peer in with {
            self.erase_told(&peer, "oldkey");
        }' '        for peer in with {
            let _ = peer;
        }'
mutate "applied at a start, a handshake in flight goes on" $E '                attempt.old_until = self.rotation.previous_until;' '                let _ = &attempt;'
restore
mutation_finish
