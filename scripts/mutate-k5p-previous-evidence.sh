# K5P draft 94 (§5 `KEEP_PREVIOUS`, `DEAD_AFTER`; rows N94, N95, N97): a previous session
# that the peer initiated, replaced by one this machine initiated, begins its 10 s only
# once a non-empty packet has authenticated on a newer session; at a hub DEAD_AFTER starts
# no handshake toward a machine that is not a hub. Draft 100 (N99): a non-empty packet on
# a newer session counts only 5 s or more after the previous session became Established.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
S=crates/k5-p/src/session.rs
H=crates/k5-p/src/handle.rs
E=crates/k5-p/src/endpoint.rs
cp "$S" "$KEEP/session.rs" && cp "$H" "$KEEP/handle.rs" && cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/session.rs" "$S" && cp "$KEEP/handle.rs" "$H" && cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked -- n94_ n95_ n97_ n99_ >"$KEEP/out" 2>&1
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
mutate "draft 94: no previous session waits for the peer" $S '            if old.role == Role::Responder && new.role == Role::Initiator {
                new.activity
                    .add_older(old.activity.superseded_cell(), old.sight_from_ms());
            } else {' '            if false {
                new.activity
                    .add_older(old.activity.superseded_cell(), old.sight_from_ms());
            } else {'
mutate "draft 100: a packet on a newer session counts at once" $S '        self.created_ms + crate::initiator::AWAIT_ACK_MS' '        self.created_ms'
mutate "draft 100: after the 5 s no packet on a newer session counts" $H '            if now_ms < *not_before {
                return true;
            }' '            if now_ms < *not_before || true {
                return true;
            }'
mutate "draft 94: an empty packet counts as the peer using the newer session" $H '    pub(crate) fn note_heard(&self, now_ms: u64) {' '    pub(crate) fn note_heard(&self, now_ms: u64) {
        self.note_non_empty(now_ms);'
mutate "draft 94: a hub starts a handshake at DEAD_AFTER toward a member" $E '        let hub_to_member = self.me.hub && !state.member.hub;' '        let hub_to_member = false;'
mutate "draft 97: at a hub the run is not over when DEAD_AFTER fires" $S '            session.activity.run_over();
            return true;
        }
        false' '            return true;
        }
        false'
mutate "draft 97: a hub keeps its cookies when DEAD_AFTER fires" $E '            // same: the cookies held for the peer addresses go (§4.6, §9.1 draft 97).
            state.initiator.forget_cookies();' '            // same: the cookies held for the peer addresses go (§4.6, §9.1 draft 97).'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
