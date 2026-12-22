# Each mutation of a rule that the reference's group A record covers at the SIGNER must
# make crates/k5-signer/tests/group_a.rs fail; unmutated it passes. (CN93's signer side
# has its own: scripts/mutate-signer-base-epoch.sh.) The file is changed in this job's
# copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-signer/src/lib.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/lib.rs" || exit 9
run() {
  cargo test --locked -p k5-signer --test group_a --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  cp "$KEEP/lib.rs" "$F" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "CN119: a re-root may leave out a lifted id" "$F" '                        .any(|id| !state.lifted.contains(id))' '                        .any(|id| false && !state.lifted.contains(id))'
mutate "C9.2: an invite of another network is co-signed" "$F" '        if invite.network_id != log.network_id() {
            return Err(InviteRefusal::Network);' '        if false && invite.network_id != log.network_id() {
            return Err(InviteRefusal::Network);'
mutate "C9.2: any member may issue an invite" "$F" '            .any(|m| m.peer_id == invite.issuer && m.role == 1)' '            .any(|m| m.peer_id == invite.issuer)'
mutate "C9.2: an address inside the /64 of a member is free" "$F" 'm.v6[..8] == invite.v6[..8])' 'm.v6 == invite.v6)'
mutate "C9.2: an invite one epoch above the head is co-signed" "$F" '        if invite.epoch > log.head_epoch() {' '        if invite.epoch > log.head_epoch() + 1 {'
mutate "C9.2: a signer that has not caught up co-signs an invite" "$F" '        if !self.caught_up || self.key_changed {
            return Err(InviteRefusal::NotCaughtUp);' '        if false && !self.caught_up {
            return Err(InviteRefusal::NotCaughtUp);'
mutate "C5.18: a re-root naming another key does not stop the signer" "$F" '        let changed = self.active() != before;' '        let changed = false;'
cp "$KEEP/lib.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
