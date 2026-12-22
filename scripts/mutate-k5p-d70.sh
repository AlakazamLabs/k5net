# K5P drafts 70 and 71 in k5-p: O's 5 s mark (N71), the schedule of bk and rk (N72), the
# index drawn first (N73), DEAD_AFTER on a joiner's join session (N74). Each mutation
# must make the test named for its row fail; unmutated they pass. The files are changed
# in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
X=crates/k5-p/src/exchange.rs
R=crates/k5-p/src/responder.rs
S=crates/k5-p/src/session.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$X" "$KEEP/exchange.rs" && cp "$R" "$KEEP/responder.rs" && cp "$S" "$KEEP/session.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/exchange.rs" "$X" && cp "$KEEP/responder.rs" "$R" && cp "$KEEP/session.rs" "$S" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test endpoint --test exchange --test responder -- n71_ n72_ n73_ n74_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error\[" "$KEEP/out" | cut -c1-200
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
mutate "N71: the key's age is read when the timer runs, not at the mark" $X '                && self.store.wants_refresh(ASK_AFTER_MS, mark)
                && let Some(on) = pick(best)' '                && self.store.wants_refresh(ASK_AFTER_MS, now_ms)
                && let Some(on) = pick(best)'
mutate "N71: the mark is read again later in the session" $X '            self.mark_read = true;
            if self.state.is_none()' '            if self.state.is_none()'
mutate "N71: the 5 s mark is a deadline whatever the age of the key" $X '        self.store.wants_refresh(ASK_AFTER_MS, mark).then_some(mark)' '        Some(mark)'
mutate "N72: a machine that missed several rotations makes one" $E '        while self.responder.rotation_due(now_ms) {' '        if self.responder.rotation_due(now_ms) {'
mutate "N72: a packet is taken before the rotation due at its instant" $E '        // previous static key'"'"'s 24 hours.
        self.rotations(now_ms, entropy);' '        // previous static key'"'"'s 24 hours.'
mutate "N72: the next rotation is no deadline" $E '            .chain(Some(self.responder.next_rotation_ms()))' ''
mutate "N72: the window of a key ends a millisecond late" $R '        now_ms >= self.next_rotation_ms()' '        now_ms > self.next_rotation_ms()'
mutate "N73: the ephemeral values of an INIT are drawn before its index is known unused" $E '        let (first, made) = entropy.init_index();' '        let (first, made) = entropy.init_index();
        let made = Some(made.unwrap_or_else(|| entropy.init_secrets()));'
mutate "N73: the ephemeral values of a RESP are drawn before its index is known unused" $E '        let (first, made) = self.entropy.resp_index();' '        let (first, made) = self.entropy.resp_index();
        let made = Some(made.unwrap_or_else(|| self.entropy.resp_secrets()));'
mutate "N74: DEAD_AFTER is for the current session only" $S '        self.current.as_ref().or_else(|| {
            self.get(Slot::RestrictedMine)
                .filter(|s| s.kind == Kind::Join)
        })' '        self.current.as_ref()'
mutate "N74: DEAD_AFTER is still a deadline after J_DONE" $E '                let retry = (idle && !state.join_over)' '                let retry = idle'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
