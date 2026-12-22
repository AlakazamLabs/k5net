# K5P draft 82 in k5-p: DEAD_AFTER fires once for a run of unanswered sends, and
# REKEY_AFTER asks for one handshake for a session (§5, row N85); and row N86 of draft
# 83 (a give-up, and a control-only session the peer's handshake gave). Each mutation must
# make a test fail; unmutated they pass. The files are changed in this job's copy only
# and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
S=crates/k5-p/src/session.rs
H=crates/k5-p/src/handle.rs
I=crates/k5-p/src/initiator.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$S" "$KEEP/session.rs" && cp "$H" "$KEEP/handle.rs" && cp "$I" "$KEEP/initiator.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/session.rs" "$S" && cp "$KEEP/handle.rs" "$H" && cp "$KEEP/initiator.rs" "$I" || exit 9; }
run() {
  # The whole clocked target, with the hooks: the rows on the clock, old and new.
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked >"$KEEP/out1" 2>&1
  st=$?
  # The two marks at the session itself (the library's own tests, built without hooks).
  cargo test --locked -p k5-p --no-fail-fast --lib -- a_run_that_is_over >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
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
mutate "N85: DEAD_AFTER fires again after a handshake that gave a control-only session" $S '        if current.owes_handshake(now_ms) {
            current.activity.run_over();' '        if false {
            current.activity.run_over();'
mutate "N85: the run is over at any control-only session, dead or not" $S '        if current.owes_handshake(now_ms) {
            current.activity.run_over();' '        if true {
            current.activity.run_over();'
mutate "N85: the deadline of a run that is over is still given" $E '                            .and_then(Session::owes_handshake_at)' '                            .and_then(Session::dead_at)'
mutate "N85: REKEY_AFTER renews a session at every instant" $S '        if current.rekey_due(now_ms) {
            current.renewed = true;' '        if false {
            current.renewed = true;'
mutate "N85: the deadline of a session renewed once is still given" $S '            })
            .filter(|s| !s.renewed())
            .map(Session::rekey_at)' '            })
            .map(Session::rekey_at)'
mutate "draft 82: a control-only session ends no run and no renewal" $E '                state.sessions.gave_control_only(now_ms);' '                let _ = now_ms;'
mutate "draft 82: a session whose run is over is no longer dead" $S '    pub fn looks_dead(&self, now_ms: u64) -> bool {
        !self.activity.is_erased()
            && self
                .activity
                .unanswered_since()' '    pub fn looks_dead(&self, now_ms: u64) -> bool {
        !self.activity.is_erased()
            && self
                .activity
                .run_since()'
mutate "draft 82: a run that is over never begins again" $H '    pub(crate) fn run_over(&self) {
        self.run.store(NONE, Ordering::Relaxed);' '    pub(crate) fn run_over(&self) {
        self.run.store(enc(1 << 60), Ordering::Relaxed);'
mutate "draft 82: a packet that authenticates does not end the run" $H '        if self.run.load(Ordering::Relaxed) != NONE {
            self.run.store(NONE, Ordering::Relaxed);' '        if false {
            self.run.store(NONE, Ordering::Relaxed);'
mutate "N86 (b): a control-only session the peer's handshake gave ends the run" $E '            state.dead_attempts = false;
            state.initiator.peer_is_there();
        }
        if kind == Kind::Normal' '            state.dead_attempts = false;
            state.initiator.peer_is_there();
            if kind == Kind::ControlOnly {
                state.sessions.gave_control_only(now_ms);
            }
        }
        if kind == Kind::Normal'
mutate "N86 (a): the next attempt does not wait after a give-up" $I '        self.not_before_ms = now_ms + base + extra;' '        self.not_before_ms = now_ms;
        let _ = (base, extra);'
mutate "CQ-82-1: a give-up owes a DEAD_AFTER attempt though the run is over" $E '        if state.sessions.current_owes_handshake(now_ms)
            && state.initiator.not_before() > 0
            && !state.join_over' '        if state.sessions.current_looks_dead(now_ms)
            && state.initiator.not_before() > 0
            && !state.join_over'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutation_finish
