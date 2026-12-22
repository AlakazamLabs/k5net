# Control 5.1, draft 130 (rows CN189, CN190): a HEAD that named a head above the signers
# own counts from its arrival once the signer has applied that head; a head the signer
# holds as a held re-root is not waited for and not counted against the hub; a head the
# machine holds by now is no longer waited for.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
S=crates/k5-signer/src/lib.rs
N=crates/k5-node/src/node.rs
cp "$S" "$KEEP/lib.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/lib.rs" "$S" && cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test sigend -- cn189_ cn190_ a_head_the_machine >"$KEEP/out" 2>&1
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
mutate "CN189: a HEAD that named a newer head is not remembered" $S '        state.named = Some((head, since));
        if holds {' '        if holds {
            state.named = Some((head, since));
        }
        if holds {'
mutate "CN189: the seconds since a HEAD do not run" $S '                *secs = secs.saturating_add(1);' '                *secs = secs.saturating_add(0);'
mutate "CN190: a held re-root a hub names is waited for" $S '                .retain(|(id, _)| !log.holds(id) && !held.contains(id));' '                .retain(|(id, _)| !log.holds(id));'
mutate "a head the machine holds by now stays on the list" $S '                .retain(|(id, _)| !log.holds(id) && !held.contains(id));' '                .retain(|_| true);'
mutate "CN189: the end of a GET_HELD answer counts as a HEAD that has just come" $N '        let since = now.saturating_sub(held.heads_secs.get(&hub).copied().unwrap_or(now));' '        let since = 0;'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
