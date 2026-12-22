# The signer's test of a re-root's base_epoch (control 4.3): with the exemption for a
# chain with no re-root put back, crates/k5-signer/tests/base_epoch.rs must fail;
# unmutated it passes. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-signer/src/lib.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/lib.rs" || exit 9
run() {
  cargo test --locked -p k5-signer --test base_epoch --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  cp "$KEEP/lib.rs" "$F" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a signer with no re-root takes any base_epoch" "$F" '                    if base_epoch != log.last_reroot_epoch() {
' '                    if base_epoch != log.last_reroot_epoch()
                        && log.last_reroot() != log.network_id()
                    {
'
cp "$KEEP/lib.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
