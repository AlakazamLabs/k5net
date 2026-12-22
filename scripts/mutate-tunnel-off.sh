# `tunnel off` is the signer's machine's alone (config.rs's check): with the role test
# taken away, the config test tunnel_off_is_for_the_signer_only must fail; unmutated it
# passes.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-net/src/config.rs
KEEP=$(mktemp -d)
cp "$C" "$KEEP/config.rs" || exit 9
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/config.rs" "$C" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-net --lib config::tests --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked" "$KEEP/out" | cut -c1-220 | head -12
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "tunnel off allowed with any role" "$C" '    if !c.tunnel && c.role != Role::Signer {' '    if !c.tunnel && c.role != Role::Signer && false {'
cp "$KEEP/config.rs" "$C" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-net --lib config::tests --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test config::tests::tunnel|^test result" "$KEEP/out" | cut -c1-220
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
