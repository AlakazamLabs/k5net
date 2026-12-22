# Interface v2.20 in k5-node: this machine's own device-key replacement (control §3.4,
# change 0x04, draft 136, CN196). Each mutation must make a test of
# crates/k5-node/tests/device.rs fail; unmutated they pass. The files are changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
V=crates/k5-node/src/node/device.rs
N=crates/k5-node/src/node.rs
B=crates/k5-node/src/node/binding.rs
cp "$V" "$KEEP/device.rs" && cp "$N" "$KEEP/node.rs" && cp "$B" "$KEEP/binding.rs" || exit 9
restore() { cp "$KEEP/device.rs" "$V" && cp "$KEEP/node.rs" "$N" && cp "$KEEP/binding.rs" "$B" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test device >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "CN196 (a): the next key in the roster is not said" $V '        if let Some(next) = self.next_me.filter(|next| listed(next)) {' '        if let Some(next) = self.next_me.filter(|next| listed(next) && false) {'
mutate "CN196 (a): said at every step" $V '        if self.device_said || self.stage != Stage::Running || self.state_waits.is_some() {' '        if self.stage != Stage::Running || self.state_waits.is_some() {'
mutate "CN196 (a): said before the state is on the disk" $V '        if self.device_said || self.stage != Stage::Running || self.state_waits.is_some() {' '        if self.device_said || self.stage != Stage::Running {'
mutate "CN196 (b): a start says it after its Admits" $N '        // A device key replaced while the machine was down, or before the daemon made it
        // its own: said before this step'"'"'s `Admit`s (interface v2.20).
        self.device_step(out);' '        // (not said at the restore)'
mutate "CN196 (c): a key it does not hold raises no alarm" $V '            .is_some_and(|seen| seen.replaced_in(state))' '            .is_some_and(|seen| seen.replaced_in(state) && false)'
mutate "CN196 (d): a binding kept for the old peer_id is restored" $B '        if kept.peer_id != self.me {' '        if kept.peer_id != self.me && false {'
mutate "v2.20: the Forgets of a step are not said first" $N '        to_say.sort_by_key(|(_, admit)| *admit != Admit::No);' ''
restore
mutation_finish
