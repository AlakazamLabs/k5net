# Control 5.1 with 3.4 (CN196 (d), CN197): what the signer keeps of a machine's last binding
# follows the machine across a device-key replacement: its own hour, and a hub's place
# in the wait between two hubs' bindings.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
S=crates/k5-signer/src/lib.rs
cp "$S" "$KEEP/lib.rs" || exit 9
restore() { cp "$KEEP/lib.rs" "$S" || exit 9; }
run() {
  cargo test --locked -p k5-signer --no-fail-fast --test ks -- device_key one_binding_a_machine >"$KEEP/out" 2>&1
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
mutate "a member replacement leaves its last binding under the old peer_id" $S '            Ok(Change::ReplaceMemberKey(old, new)) => self.same_machine(&old, new.peer_id),' '            Ok(Change::ReplaceMemberKey(_, _)) => {}'
mutate "a hub replacement leaves its last binding under the old peer_id" $S '            Ok(Change::ReplaceHubKey(old, new)) => self.same_machine(&old, new.peer_id),' '            Ok(Change::ReplaceHubKey(_, _)) => {}'
mutate "the machine own hour is not carried" $S '        for (who, _) in &mut self.records.bindings {
            if who == old {
                *who = new;
            }
        }' '        let _ = &self.records.bindings;'
mutate "the hubs wait is not carried" $S '        for (hub, _) in &mut self.records.hub_bindings {
            if hub == old {
                *hub = new;
            }
        }' '        let _ = &self.records.hub_bindings;'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
