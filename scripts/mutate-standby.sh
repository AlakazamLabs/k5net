# The standby key's side of a switch (control 4.3, 5.3) in k5-signer: each mutation
# must make crates/k5-signer/tests/standby.rs fail; unmutated it passes. The file is
# changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-signer/src/lib.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/lib.rs" || exit 9
run() {
  cargo test --locked -p k5-signer --test standby --no-fail-fast >"$KEEP/out" 2>&1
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
mutate "a second re-root is signed for one prev" "$F" '            .any(|pos| pos.prev == entry.body.prev)
        {
            return Err(StandbyRefusal::PrevSigned);' '            .any(|pos| false && pos.prev == entry.body.prev)
        {
            return Err(StandbyRefusal::PrevSigned);'
mutate "the same body again is signed anew" "$F" '            return Ok(position.signed.clone().map(|stored| StandbySigned {
                entry_id: id,
                entry: stored,
                again: true,
            }));' '            let _ = position;
            return Ok(None);'
mutate "a saved prev that was not signed does not count" "$F" '            .any(|pos| pos.prev == entry.body.prev)' '            .any(|pos| pos.prev == entry.body.prev && pos.signed.is_some())'
mutate "a re-root naming another key active is signed" "$F" '        if &state.signer != mine {' '        if false && &state.signer != mine {'
mutate "a key that is not the base standby is taken" "$F" '        if &base.standby != mine {' '        if false && &base.standby != mine {'
mutate "any gen is taken" "$F" '        if base.signer_gen.checked_add(1) != Some(state.signer_gen) {' '        if false && base.signer_gen.checked_add(1) != Some(state.signer_gen) {'
mutate "an old signer key may be the next standby" "$F" '        if state.standby == base.signer {' '        if false && state.standby == base.signer {'
cp "$KEEP/lib.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
