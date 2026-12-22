# k5-p's remove_member after a device-key replacement (control §3.4, change 0x04): the
# static key stops naming the removed member only while it still names it, so the new
# peer_id's record, given first, keeps it. The mutation must make the test fail;
# unmutated it passes. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test endpoint -- a_replaced_device_keys_new_peer_id_keeps_its_static_key_whichever_comes_first >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at|^  [a-z].*\(new peer_id" "$KEEP/out" | cut -c1-200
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
mutate "remove_member drops the static key whichever member it names" $E '            if self.by_static.get(&state.member.static_key) == Some(peer) {
                self.by_static.remove(&state.member.static_key);
            }' '            self.by_static.remove(&state.member.static_key);'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
