# The load rule counted at step 5 (only INITs that step 5 and 6 found good, which is
# where the gate enters one in its filter) must make the replay of the reference's N63
# fail; unmutated it passes. K5P draft 62, §4.6.
set -o pipefail
. scripts/lib/mutations.sh
G=crates/k5-p/src/gate.rs
KEEP=$(mktemp -d)
cp "$G" "$KEEP/gate.rs" || exit 9
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/gate.rs" "$G" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-p --test endpoint --test gate --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|differs from the vector|panicked" "$KEEP/out" | cut -c1-220 | head -12
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the load rule counts at step 5" "$G" '        self.passed.push_back(now_ms);
        self.counters.opened += 1;
' '        self.counters.opened += 1;
' + "$G" '    fn enter(&mut self, facts: &InitFacts, principal: &[u8; 16], now_ms: u64) {
' '    fn enter(&mut self, facts: &InitFacts, principal: &[u8; 16], now_ms: u64) {
        self.passed.push_back(now_ms);
'
cp "$KEEP/gate.rs" "$G" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-p --test endpoint --test gate --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test n63|^test result" "$KEEP/out" | cut -c1-220
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
