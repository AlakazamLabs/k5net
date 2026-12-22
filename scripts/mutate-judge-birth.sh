# Entry 0 is judged whole (control 2.2; k5roster::log::judge_birth), at every start.
# Each mutation must make the roster's test fail (crates/k5-roster/tests/birth.rs) AND
# the node's two (a joiner, a start from files): "roster exit 101, node exit 101" on
# every mutation's line. Unmutated they pass: "roster exit 0, node exit 0". The file is
# changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-roster/src/log.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/log.rs" || exit 9
run() {
  cargo test --locked -p k5-roster --test birth --no-fail-fast >"$KEEP/roster" 2>&1
  a=$?
  cargo test --locked -p k5-node --test join --test node --no-fail-fast -- an_entry_0_whose_signatures a_saved_entry_0_whose_signatures >"$KEEP/node" 2>&1
  b=$?
  cat "$KEEP/roster" "$KEEP/node" | grep -E "^test [a-z0-9_]* \.\.\. (ok|FAILED)$|^error" | cut -c1-200
  echo "=== $1: roster exit $a, node exit $b"
}
mutate() { # name file old new
  cp "$KEEP/log.rs" "$F" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1" every
  mutation_saw "$a" "$KEEP/roster"
  mutation_saw "$b" "$KEEP/node"
  mutation_end
}
mutate "entry 0 is not judged at a start" "$F" '            judge_birth(p, first)?;' '            let _ = first;'
mutate "its approvals are not counted against its tokens" "$F" '    if approved.len() != entry.approvals.len() || approved != tokens {' '    if approved.len() != entry.approvals.len() {'
mutate "its approvals are not verified" "$F" '    entry
        .verify_approvals(p, &state.admin)
        .map_err(|_| Why::Approvals)?;
    if entry.device_sig.is_some() {' '    if entry.device_sig.is_some() {'
mutate "its co-signature is not checked" "$F" '    entry
        .verify_cosign(&state.signer)
        .map_err(|_| Why::CoSignature)?;
    Ok(*state)' '    Ok(*state)'
mutate "the standby key may co-sign it" "$F" '        .verify_cosign(&state.signer)
        .map_err(|_| Why::CoSignature)?;
    Ok(*state)' '        .verify_cosign(&state.signer)
        .or_else(|_| entry.verify_cosign(&state.standby))
        .map_err(|_| Why::CoSignature)?;
    Ok(*state)'
mutate "a device signature is let through" "$F" '    if entry.device_sig.is_some() {
        return Err(Why::DeviceSignature);
    }
    entry
        .verify_cosign' '    entry
        .verify_cosign'
cp "$KEEP/log.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, roster" "$a" "$KEEP/roster"
mutation_unmutated "UNMUTATED, node" "$b" "$KEEP/node"
mutation_finish
