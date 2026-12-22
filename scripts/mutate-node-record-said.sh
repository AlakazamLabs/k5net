# k5-node says Admit again when the record it carries changes while the answer stands
# (control §3.4: every other machine uses the new record from the moment it accepts the
# entry): a peer's binding, a hub's changed address.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test record_said >"$KEEP/out" 2>&1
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
mutate "a changed record is not said again" $N '                    && Self::record(state, peer)
                        .is_some_and(|r| self.said_records.get(peer) != Some(&r))' '                    && false'
mutate "the record said is not kept: every entry says every peer again" $N '                self.said_records.insert(peer, record.clone());
                out.push(Effect::Admit {
                    peer,
                    record,
                    suspended: admit == Admit::Door,' '                out.push(Effect::Admit {
                    peer,
                    record,
                    suspended: admit == Admit::Door,'
mutate "the records are compared at the first head only" $N '        if self.records_head != Some(head) {' '        if self.records_head.is_none() {'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
