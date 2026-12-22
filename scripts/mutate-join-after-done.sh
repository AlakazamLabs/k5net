# Each mutation of the joiner's step after J_DONE (control draft 91, CN164), of the
# join's clock (the daemon's) and of step 8's member session where it comes up
# restricted (K5P draft 105: a joiner is behind the hub) must make its tests fail;
# unmutated they pass.
set -o pipefail
. scripts/lib/mutations.sh
J=crates/k5-node/src/node/joiner.rs
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$J" "$KEEP/joiner.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/joiner.rs" "$J" && cp "$KEEP/node.rs" "$N"; }
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-node --test join --test joiner --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a session that ends after J_DONE begins no wait" "$J" '                    Some(JoinStage::Done(_)) => {' '                    Some(JoinStage::Failed(_)) => {'
mutate "the stop after J_DONE is told as a refusal" "$J" '                let orphaned = join.after_done;' '                let orphaned = false;'
mutate "the wait after J_DONE is not marked" "$J" '                            join.after_done = true;' '                            join.after_done = false;'
mutate "the node asks for no time for a join" "$N" '        let join = self.join_wants_time().then_some((secs + 1) * 1000);' '        let join: Option<u64> = None;'
mutate "a wait asks for no time" "$J" '            JoinStage::Code(_) | JoinStage::Done(_) | JoinStage::Waiting(_) => true,' '            JoinStage::Code(_) | JoinStage::Done(_) => true,
            JoinStage::Waiting(_) => false,'
mutate "a restricted session is not taken as the member session of step 8" "$J" '                    join.member = Some((*peer, *session));
                    join.member_restricted = *kind == SessionKind::Restricted;' '                    if *kind != SessionKind::Restricted {
                        join.member = Some((*peer, *session));
                    }
                    join.member_restricted = false;'
mutate "the running node holds the restricted member session of step 8 as a normal one" "$J" '            if member_restricted {' '            if false && member_restricted {'
restore || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node --test join --test joiner --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test cn164|^test a_joiner_asks|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
