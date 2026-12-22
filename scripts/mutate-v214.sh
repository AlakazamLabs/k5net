# Each mutation of interface v2.14's node half (hub_guard on the console's Submit, the
# policy's suspended flag, a joiner's step 8) must make its tests fail; unmutated they
# pass. The job's git directory is read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
N=crates/k5-node/src/node.rs
J=crates/k5-node/src/node/joiner.rs
KEEP=$(mktemp -d)
cp "$N" "$KEEP/node.rs" && cp "$J" "$KEEP/joiner.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/joiner.rs" "$J"; }
T="--test ksnode --test signer --test policy --test join --test joiner"
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -4
  cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a hub binding inside the guard is co-signed at the bare console" "$N" '            (true, true) => Via::Confirmed,' '            (true, _) => Via::Confirmed,'
mutate "the second yes is taken for a body the guard does not hold" "$N" '            (false, false) => Via::Console,' '            (false, _) => Via::Console,'
mutate "the policy never marks a member suspended" "$N" '                suspended: suspended.contains(&m.peer_id),' '                suspended: false,'
mutate "a join session that ends after J_REVEAL begins no wait" "$J" '                    Some(JoinStage::Code(_)) => self.join_wait(out),' '                    Some(JoinStage::Code(_)) => {}'
mutate "silence after J_REVEAL begins no wait" "$J" '            JoinStage::Code(_) if join.revealed.is_some_and(|at| secs >= at + JOIN_WAIT) => {' '            JoinStage::Code(_) if false && join.revealed.is_some_and(|at| secs >= at + JOIN_WAIT) => {'
mutate "a join session that ends before J_REVEAL does not stop the join" "$J" '                    Some(JoinStage::Signing | JoinStage::Hello) => {' '                    Some(JoinStage::Signing) => {'
mutate "the hub tried as a member is not forgotten when the wait ends" "$J" '            join.member = None;
            out.push(Effect::Forget { peer: hub });' '            join.member = None;'
mutate "the log is not asked for on the member session" "$J" '            join.member
        } else {
            join.member.or(join.session)
        };' '            join.session
        } else {
            join.session
        };'
restore || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test case_15|^test cn162|^test the_policy_says|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
