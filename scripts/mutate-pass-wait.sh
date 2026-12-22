# Control 10 step 2 (draft 95) at the node: a pass waits while its entries are fetched.
# Each mutation must make cn56 or cn165 fail (crates/k5-node/tests/group_a.rs);
# unmutated they pass. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/node.rs" || exit 9
run() {
  cargo test --locked -p k5-node --test group_a --no-fail-fast -- cn56_ cn165_ a_waiting_pass_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  cp "$KEEP/node.rs" "$F" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "no fetch at all: the pass waits and nobody is asked" "$F" '            self.behind(pass.epoch.max(pass.heartbeat.epoch).max(above), peer, out);' '            let _ = above;'
mutate "a second pass is kept beside the first: the first stays, the second is dropped" "$F" '            // One a session: a second takes the first'"'"'s place, and the first is refused.
' '            if self.pass_waits.contains_key(&(peer, session)) {
                self.counts.passes_waited += 1;
                self.counts.passes_refused += 1;
                return;
            }
'
mutate "no 600 second end: a waiting pass waits for ever" "$F" '            .retain(|_, waiting| secs < waiting.since + PASS_WAIT);' '            .retain(|_, waiting| secs < waiting.since + PASS_WAIT || true);'
mutate "judged before its head is on the chain" "$F" '        if lacks_head && pass.holder == peer && self.may_ask(&peer) {' '        if false && lacks_head && pass.holder == peer && self.may_ask(&peer) {'
mutate "a refused entry of the holder does not refuse its waiting pass" "$F" '                self.counts.entries_refused += 1;
                self.pass_waits_refused(peer);' '                self.counts.entries_refused += 1;'
mutate "a waiting pass outlives its session" "$F" '        if self.pass_waits.remove(&(peer, session)).is_some() {
            self.counts.passes_refused += 1;
        }' '        let _ = &self.pass_waits;'
mutate "the head of a waiting pass is not asked for by name" "$F" '            self.ask_by_name(peer, pass.head, out);
            return;' '            return;'
cp "$KEEP/node.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
