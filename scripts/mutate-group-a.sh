# Each mutation of a rule that the reference's group A record covers (k5-control and
# k5-roster) must make the group A tests fail; unmutated they pass.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
FILES="crates/k5-control/src/sig.rs crates/k5-control/src/state.rs crates/k5-control/src/entry.rs crates/k5-control/src/apply.rs crates/k5-roster/src/log.rs crates/k5-roster/src/notice.rs"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")"; cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() {
  cargo test --locked -p k5-control -p k5-roster --test group_a --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
C=crates/k5-control/src; R=crates/k5-roster/src
mutate "C1.1: a high-s P-256 signature verifies" $C/sig.rs '    if signature[32..] > P256_HALF_ORDER[..] {' '    if false && signature[32..] > P256_HALF_ORDER[..] {'
mutate "C1.2: one good half of a hybrid signature is enough" $C/sig.rs '    if ed_ok && mldsa_ok {' '    if ed_ok || mldsa_ok {'
mutate "C3: a state with no standby is read" $C/state.rs '        if c.u8()? != 1 {
            return Err(Malformed::Standby);' '        if c.u8()? > 1 {
            return Err(Malformed::Standby);'
mutate "C3: a member may have the network or the broadcast address" $C/state.rs 'let network_or_broadcast = v4 == net || v4 == net | !mask;' 'let network_or_broadcast = false;'
mutate "CN114: two pairs for one vetoed key are let through" $C/entry.rs 'last.vetoed >= veto.vetoed' 'last.vetoed > veto.vetoed'
mutate "CN114: a key may veto itself" $C/entry.rs '                        || veto.by == veto.vetoed
' ''
mutate "C2.24: a binding at any counter is taken" $C/apply.rs '            if current.checked_add(1) != Some(*counter) {' '            if false && current.checked_add(1) != Some(*counter) {'
mutate "C2.17: a hub is removed with remove_need tokens" $R/log.rs '            if hub || guarded {' '            if guarded {'
mutate "C2.17: a routine change always needs two tokens" $R/log.rs '    let routine = usize::from(state.policy.routine_need);' '    let routine = 2 + 0 * usize::from(state.policy.routine_need);'
mutate "CN117: a skipped epoch does not freeze" $R/log.rs '        } else if self.frozen.is_none() {
            self.frozen = Some(*parent);
            out.push(Outcome::Freeze(*parent));' '        } else if self.frozen.is_none() {
            out.push(Outcome::Freeze(*parent));'
mutate "CN36: a notice stamped with the base_epoch ends at the re-root" $R/notice.rs '        (n.epoch == view.epoch || Some(n.epoch) == view.base_epoch)' '        (n.epoch == view.epoch)'
mutate "CN36: a kept notice lives 601 seconds" $R/notice.rs 'pub const KEPT_SECONDS: u64 = 600;' 'pub const KEPT_SECONDS: u64 = 601;'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
