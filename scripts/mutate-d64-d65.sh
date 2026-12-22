# K5P drafts 64 and 65 in k5-p: each mutation of a rule must make the test named for
# it fail (crates/k5-p/tests/endpoint.rs, rows N65, N66 and N67); unmutated they pass.
# The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
FILES="crates/k5-p/src/session.rs crates/k5-p/src/endpoint.rs crates/k5-p/src/responder.rs"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")"; cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() {
  cargo test --locked -p k5-p --features test-hooks --test endpoint --test clocked --no-fail-fast -- n65_ n66_ n67_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
S=crates/k5-p/src
mutate "draft 64: a replaced join session is erased, not kept as previous" $S/session.rs '                    let to_previous = old.kind == Kind::Join && joins;' '                    let to_previous = false;'
mutate "draft 64: a previous join session is renewed by age" $S/session.rs '                || (slot.is_restricted() && s.kind == Kind::Join);' '                || s.kind == Kind::Join;'
mutate "draft 64: a joiner starts a join handshake after a J_DONE" $S/endpoint.rs '            meta.join_done = true;
            state.join_over = true;' '            meta.join_done = true;'
mutate "draft 65: an initiator refuses the attempt when its index is in use" $S/endpoint.rs '        let Some(index) = unused_index(&self.by_index, first, entropy) else {
            self.counters.randomness_broken_last_ms = Some(now_ms);
            self.counters.randomness_broken += 1;
            return Err(Refused::Busy);
        };' '        let index = first;
        if self.by_index.contains_key(&index) {
            return Err(Refused::Busy);
        }'
mutate "draft 65: a responder sends a RESP under an index in use" $S/endpoint.rs '        let Some(sender_index) = unused_index(self.by_index, first, self.entropy) else {
            *self.last = Some(self.now_ms);
            *self.broken += 1;
            return None;
        };' '        let sender_index = first;'
mutate "K5P 4.5 step 5: a CONF under an index in use makes a session" $S/responder.rs '            if index_in_use(opened.responder_index) {' '            if false && index_in_use(opened.responder_index) {'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
