# Interface v2.20's Binding file read in the form v2.19 wrote (no peer_id): a binding a
# v2.19 machine began, kept across the upgrade, is this machine's at the time, or the
# built body's peer_id, and is written again in the v2.20 form at once. Each mutation
# must make a test fail; unmutated they pass. The files are changed in this job's copy
# only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
F=crates/k5-node/src/files.rs
B=crates/k5-node/src/node/binding.rs
cp "$F" "$KEEP/files.rs" && cp "$B" "$KEEP/binding.rs" || exit 9
restore() { cp "$KEEP/files.rs" "$F" && cp "$KEEP/binding.rs" "$B" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test binding --test device -- a_binding_kept_by_v2_19_is_read_as_this_machines_at_the_time a_v2_19_binding_is_pinned_to_the_peer_id_that_read_it >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" "$KEEP/out" | cut -c1-200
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
mutate "a start reads the v2.20 form alone" $B '            |b| files::read_binding_at(p, b, &me),' '            |b| files::read_binding(p, b).map(|b| (b, false)),'
mutate "a v2.19 file is not written again in the v2.20 form" $B '        if v2_19 {
            self.write_binding(p, out);
        }' '        if v2_19 {}'
mutate "the v2.19 form's built body does not name the peer_id" $F '            Ok(k5control::entry::Change::Binding { peer_id, .. }) => b.peer_id = peer_id,' '            Ok(k5control::entry::Change::Binding { .. }) => {}'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
