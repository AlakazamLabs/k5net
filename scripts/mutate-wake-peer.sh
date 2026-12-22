# A lane's wake socket takes datagrams from the one wake sender alone (dataplane.rs's
# wake_socket connects to it): with the connect taken away, the test
# a_wake_socket_takes_bytes_from_its_sender_alone must fail; unmutated it passes.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-net/src/dataplane.rs
KEEP=$(mktemp -d)
cp "$C" "$KEEP/dataplane.rs" || exit 9
T=dataplane::tests::a_wake_socket_takes_bytes_from_its_sender_alone
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/dataplane.rs" "$C" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-net --lib "$T" --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked" "$KEEP/out" | cut -c1-220 | head -12
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the wake socket takes any sender" "$C" '    w.connect(from)?;' '    let _ = from;'
cp "$KEEP/dataplane.rs" "$C" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-net --lib "$T" --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test dataplane::tests::a_wake|^test result" "$KEEP/out" | cut -c1-220
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
