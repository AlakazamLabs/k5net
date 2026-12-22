# Control §8.1's table (drafts 97 and 111, CN176) at the issuer: a 5 that answers a
# repeat of its own INVITE is held, whichever of the hub's two answers comes first; a
# request answered is not sent again, and a second 7 changes nothing; an answer to an
# INVITE copy that comes after the withdrawal's 7 changes nothing (draft 113, CN177). Each mutation must
# make a test fail; unmutated they pass. The file is changed in this job's copy only and put
# back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
F=crates/k5-node/src/node/issuer.rs
cp "$F" "$KEEP/issuer.rs" || exit 9
restore() { cp "$KEEP/issuer.rs" "$F" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test join_ref -- cn176 cn177_ an_invite_and_its_end_are_sent_again_and_a_5_for_a_repeat_is_held >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" -A1 "$KEEP/out" | cut -c1-200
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
restore
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "a 5 is held only while the repeat is out (the rule before)" $F '        let code = if code == 5 && issued.repeated.contains(&peer) {' '        let code = if code == 5 && repeated_now {'
mutate "the hubs resent to are not remembered" $F '        if repeated_now && !issued.repeated.contains(&peer) {
            issued.repeated.push(peer);
        }' ''
mutate "CN176 (b): the end's request is not let go at its first answer" $F '        self.again_done(AgainOf::InviteEnd(invite_id), Some(peer));
        let Some(issued) = self' '        let Some(issued) = self'
mutate "CN177: a late 0 or 5 undoes the withdrawal" $F '        if ended && matches!(code, 0 | 5) {' '        if false && ended && matches!(code, 0 | 5) {'
restore
mutation_finish
