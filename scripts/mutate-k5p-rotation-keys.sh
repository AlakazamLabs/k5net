# K5P §2, control §3.4: which static key a rotated machine initiates with, and what a
# session says of the key it was made with.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test endpoint -- a_give_up_toward_a_peer_that_has_the_entry toward_a_peer_that_is_behind a_session_says_whether a_first_contact_after_a_rotation after_a_rotation_the_exchange an_old_key_session_this_machine_did_not_begin >"$KEEP/out" 2>&1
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
mutate "the old key comes back after any give-up" $E '            behind && !state.other_key_next' '            behind != state.other_key_next'
mutate "a peer that is behind is never tried with the new key" $E '            behind && !state.other_key_next' '            behind'
mutate "a session never says it was made with a previous key" $E '        state.metas.get(&index).map(|meta| meta.old_key)' '        state.metas.get(&index).map(|_| false)'
mutate "no new handshake when an old-key handshake shows the peer has the entry" $E '        if renew {
            // A new handshake at once' '        if renew && false {
            // A new handshake at once'
mutate "the new handshake waits out the back-off" $E '                state.initiator.start_is_owed();
            }
            hook!(why("newkey"));' '            }
            hook!(why("newkey"));'
mutate "a new handshake after every old-key session, whoever began it" $E '                    .is_some_and(|meta| meta.old_key && meta.role == Role::Initiator)' '                    .is_some_and(|meta| meta.old_key)'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
