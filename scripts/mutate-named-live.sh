# `k5net ping`, `connect` and `trace` name a roster peer as they name a static one
# (daemon.rs's named takes the data loop's live peers too): with the live peers left
# out, the test a_roster_peer_is_named_like_a_static_one must fail; unmutated it passes.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-net/src/daemon.rs
KEEP=$(mktemp -d)
cp "$C" "$KEEP/daemon.rs" || exit 9
T=daemon::tests::a_roster_peer_is_named_like_a_static_one
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/daemon.rs" "$C" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-net --lib "$T" --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked" "$KEEP/out" | cut -c1-220 | head -12
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the live peers left out" "$C" '    for (id, inner) in live {' '    for (id, inner) in live.into_iter().take(0) {'
cp "$KEEP/daemon.rs" "$C" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-net --lib "$T" --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test daemon::tests::a_roster|^test result" "$KEEP/out" | cut -c1-220
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
