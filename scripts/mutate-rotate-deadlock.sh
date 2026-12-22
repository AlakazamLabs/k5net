# Review H3 in the daemon: next keys that no binding names. A stop between `rotate`'s
# write of the key file and the node's of its binding, or an erase whose write failed,
# left next keys that held every later rotation pending for good. They are erased at the
# node's Ready and by `rotate --cancel`, never while the node holds a binding or the
# roster names them, and a failed erase no longer puts them back. Each mutation must make
# a test fail; unmutated they pass. The files are changed in this job's copy only and
# put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
K=crates/k5-net/src/keyfile.rs
R=crates/k5-net/src/node/run.rs
M=crates/k5-net/src/node/mod.rs
for f in $K $R $M; do cp "$f" "$KEEP/$(echo "$f" | tr / _)" || exit 9; done
restore() { for f in $K $R $M; do cp "$KEEP/$(echo "$f" | tr / _)" "$f" || exit 9; done; }
run_lib() {
  cargo test --locked -p k5-net --lib -- rotat next_key erase withdraw keys_of >"$KEEP/out1" 2>&1
  st1=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out1" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out1") tests ok)"
  echo "=== $1: lib test exit $st1"
}
run_real() {
  cargo test --locked -p k5-net --test real_node -- --exact next_keys_a_stop_left_are_erased_when_the_real_node_is_ready >"$KEEP/out2" 2>&1
  st2=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out2" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out2") tests ok)"
  echo "=== $1: real-node test exit $st2"
}
mutate() { # name file old new: the lib's tests
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run_lib "MUTATION: $1"
  mutation_verdict "$1" "$st1" "$KEEP/out1"
}
mutate_real() { # name file old new: the test through the real node
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run_real "MUTATION: $1"
  mutation_verdict "$1" "$st2" "$KEEP/out2"
}
restore
run_lib UNMUTATED
mutation_unmutated "UNMUTATED, lib" "$st1" "$KEEP/out1"
run_real UNMUTATED
mutation_unmutated "UNMUTATED, real node" "$st2" "$KEEP/out2"
mutate "a failed erase puts the next keys back" $K '        if self.key.next.take().is_none() {
            return Ok(false);
        }
        self.write().map(|()| true)' '        let Some(next) = self.key.next.take() else {
            return Ok(false);
        };
        if let Err(e) = self.write() {
            self.key.next = Some(next);
            return Err(e);
        }
        Ok(true)'
mutate "nothing is erased at Ready" $R '                // Next keys that nothing will end, left by a stop or a failed erase.
                self.erase_orphan_keys(now);' '                // Next keys that nothing will end, left by a stop or a failed erase.'
mutate "rotate --cancel goes to the node with keys no binding names" $R '                } if self.orphan_keys().is_some() => {' '                } if false && self.orphan_keys().is_some() => {'
mutate "keys the roster names are erased" $R '            Some(named) if named == s => None,' '            Some(named) if named == s && false => None,'
mutate "a binding file read at the start is taken as none" $R '                        self.binding_held = Some(!matches!(result, Err(Missing::NotFound)));' '                        self.binding_held = Some(false);'
mutate "the node's binding is not asked" $R '        if self.binding_held != Some(false) {
            return None;
        }' '        if self.binding_held.is_none() && false {
            return None;
        }'
mutate "a binding the node deletes is still held" $R '            Effect::Delete { what, file } => {
                if file == FileId::Binding {
                    self.binding_held = Some(false);' '            Effect::Delete { what, file } => {
                if file == FileId::Binding {
                    self.binding_held = Some(true);'
mutate "a binding the node writes is not held" $R '            Effect::Write { what, file, bytes } => {
                if file == FileId::Binding {
                    self.binding_held = Some(true);' '            Effect::Write { what, file, bytes } => {
                if file == FileId::Binding {
                    self.binding_held = Some(false);'
mutate "the erase that failed says the keys are erased at the next write" $R 'they are no longer answered on and no rotation is pending, but the key file keeps them until its next write, which leaves them out (a start before that erases them)' 'they are no longer answered on, and are erased at the next write'
mutate "keys no binding names are erased with an alarm" $R '            _ => log::info(
                "rotation-keys-unbound",' '            _ => self.alarm(&Alarm::Other("rotation keys erased".into())),
            #[allow(unreachable_patterns)]
            _ => log::info(
                "rotation-keys-unbound",'
mutate_real "the real node names no roster" $M '    fn static_of(&self, peer: &PeerId) -> Option<Option<[u8; 32]>> {
        self.machine().map(|m| {' '    fn static_of(&self, peer: &PeerId) -> Option<Option<[u8; 32]>> {
        self.machine().filter(|_| false).map(|m| {'
restore
mutation_finish
