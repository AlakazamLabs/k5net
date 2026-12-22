# K5P drafts 69 and 73 in k5-p: a control-only session whose lease returns is normal
# (N69), the door is erased when the suspension ends (N70), a promotion and the pair key
# (N76). Each mutation must make a test named for its row fail; unmutated they pass.
# The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
S=crates/k5-p/src/session.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$S" "$KEEP/session.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/session.rs" "$S" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test endpoint --test clocked -- n69_ n70_ n76_ >"$KEEP/out" 2>&1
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
mutate "N69: no promotion" $E '                self.promote(&peer);' ''
mutate "N69: the promoted session is not made current" $S '        if self.current.is_some() && self.current_no > self.control_only_no {
            // The current session is newer than it:' '        if true {
            // The current session is newer than it:'
mutate "N69: the promoted session still carries no data" $S '        let mut session = self.control_only.take()?;
        session.kind = Kind::Normal;' '        let mut session = self.control_only.take()?;'
mutate "N69 (c): the older session is erased, not made previous" $S '        if let Some(old) = self.current.take() {
            self.make_previous(old, now_ms);
        }
        session.set_current(true);' '        let _ = self.current.take();
        session.set_current(true);'
mutate "N69 (c): the promoted session goes behind the older one" $S '        if self.current.is_some() && self.current_no > self.control_only_no {
            // The current session is newer than it:' '        if self.current.is_some() {
            // The current session is newer than it:'
mutate "N69: the layer above is never told" $E '    fn hand_over(&mut self, out: &mut Output) {
        out.events.append(&mut self.owed);' '    fn hand_over(&mut self, out: &mut Output) {
        let _ = out;'
mutate "N70: a door is promoted at the member" $E '        if state.behind || admit_of(state, i_am_hub, self.suspended) != Admit::Yes {' '        if admit_of(state, i_am_hub, self.suspended) != Admit::Yes {'
mutate "N70: the hub keeps the door when the suspension ends" $E '            } else if suspension_over {' '            } else if false {'
mutate "N70: the member keeps its end of the door" $E '        let over = self.suspended && !suspended;' '        let over = false;'
mutate "N70: no handshake at the member" $E '                state.handshake_owed = Some(self.clock_ms);' '                state.handshake_owed = None;'
mutate "N70: the handshake the member owes is no deadline" $E '                    retry,
                    owed,' '                    retry,'
mutate "N70: the member's handshake waits for a second tick" $E '        if state.handshake_owed.is_some_and(|at| now_ms >= at) {' '        if state.handshake_owed.is_some_and(|at| now_ms > at) {'
mutate "N69 (c): the promotion is timed by the last packet, not by the instant given" $E '    pub fn clock(&mut self, now_ms: u64) {
        self.clock_ms = self.clock_ms.max(now_ms);' '    pub fn clock(&mut self, now_ms: u64) {
        let _ = now_ms;'
mutate "N76: a new mark at the promotion" $E '            state.note_alone(now_ms);
        }
        self.owed.append(&mut out.events);' '            state.note_alone(now_ms);
        }
        if let Some(state) = self.peers.get_mut(peer)
            && let Some(meta) = state.metas.get(&index)
            && let Machine::O(o) = &mut state.machine
        {
            let info = meta.info;
            let named = meta.named;
            let _ = o.on_established(&info, named.as_ref(), now_ms);
        }
        self.owed.append(&mut out.events);'
mutate "N76 (c): the restricted session is kept at the promotion" $E '        // §8.5: a normal session with the peer has become Established here.
        if Slot::RESTRICTED' '        // §8.5: a normal session with the peer has become Established here.
        if false && Slot::RESTRICTED'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
