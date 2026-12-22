# Control drafts 96 and 97 at the node: which requests are sent again. Each mutation
# must make the test named for its rule fail; unmutated they pass. The files are changed
# in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
I=crates/k5-node/src/node/issuer.rs
J=crates/k5-node/src/node/joiner.rs
cp "$N" "$KEEP/node.rs" && cp "$I" "$KEEP/issuer.rs" && cp "$J" "$KEEP/joiner.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/issuer.rs" "$I" && cp "$KEEP/joiner.rs" "$J" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test joiner --test hub --test join_ref --test held --test invites -- cn166_ cn167_ cn170_ the_references a_request_of_its_own an_invite_and_its_end re_root >"$KEEP/out" 2>&1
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
mutate "J_REVEAL is never sent again" $J '            && secs >= at + after
        {
            join.reveal_again += 1;' '            && false
            && secs >= at + after
        {
            join.reveal_again += 1;'
mutate "J_REVEAL is sent a fourth time again" $J 'const REVEAL_AGAIN: [u64; 3] = [1, 3, 7];' 'const REVEAL_AGAIN: [u64; 4] = [1, 3, 7, 15];'
mutate "a request of its own is not sent again" $N '                // Its own request: sent again under §8 while no result has come.
                self.again_add(AgainOf::Request(id), peer, ctype, body);' '                // Its own request: sent again under §8 while no result has come.'
mutate "a request it passes on is sent again by it" $N '            if from.is_none() {
                // Its own request: sent again under §8 while no result has come.' '            if from.is_none() || true {
                // Its own request: sent again under §8 while no result has come.'
mutate "a result does not end the sending again" $N '                    self.again_done(AgainOf::Request(id), None);
' ''
mutate "an INVITE is not sent again" $I '            self.again_add(AgainOf::Invite(decoded.invite_id), *peer, ctype, &body);
' ''
mutate "a 5 that answers a repeat is a refusal" $I '        let code = if code == 5 && issued.repeated.contains(&peer) {' '        let code = if false && code == 5 && issued.repeated.contains(&peer) {'
mutate "every 5 is held" $I '        let code = if code == 5 && issued.repeated.contains(&peer) {' '        let code = if code == 5 {'
mutate "an INVITE_END is not sent again" $I '            self.again_add(AgainOf::InviteEnd(invite_id), peer, INVITE_END, body);
' ''
mutate "a named re-root is asked for once" $N '                (secs >= *at + after).then(|| {' '                (false && secs >= *at + after).then(|| {'
mutate "a named re-root is asked for a fourth time" $N 'const REROOT_AGAIN: [u64; 2] = [1, 3];' 'const REROOT_AGAIN: [u64; 3] = [1, 3, 5];'
mutate "a hub's HEAD starts no GET_HELD" $N '        self.held_head(peer, out);
' ''
mutate "a HEAD within 7 seconds of a GET_HELD starts an ask" $N '            .is_some_and(|(sent, _)| now <= sent + span)' '            .is_some_and(|(sent, _)| false && now <= sent + span)'
mutate "the quiet time after a GET_HELD is 6 seconds" $N '            .is_some_and(|(sent, _)| now <= sent + span)' '            .is_some_and(|(sent, _)| now < sent + span)'
mutate "a GET_HELD repeat is not among the seconds the node asks for" $N '        let again = self.held_due().map(|at| at.saturating_sub(secs));' '        let again = self.held_due().map(|at| at.saturating_sub(secs)).filter(|_| false);'
mutate "a request sent again is not among the seconds the node asks for" $N '        if let Some(due) = self.again_due() {
            step = step.min(due.saturating_sub(secs).max(1));
        }' ''
mutate "the hub does not remember who withdrew an invite" $N '.then_some((held.invite_id, held.issuer));' '.then_some((held.invite_id, held.issuer)).filter(|_| false);'
mutate "any member's repeat of a withdrawal is answered 7" $N '            .any(|(_, by)| by.as_ref() == Some(&(invite_id, peer)));' '            .any(|(_, by)| by.as_ref().is_some_and(|(id, _)| *id == invite_id));'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
