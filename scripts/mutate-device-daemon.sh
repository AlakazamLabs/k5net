# Interface v2.20 in the daemon: this machine's own device-key replacement (control §3.4,
# change 0x04). The key file under the new peer_id, the switch and its restart status,
# the start that finishes a promotion a stop cut in two, and the restart through real
# nodes. Each mutation must make a test fail; unmutated they pass. The files are changed
# in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
K=crates/k5-net/src/keyfile.rs
R=crates/k5-net/src/node/run.rs
S=crates/k5-net/src/run.rs
Q=crates/k5-net/src/tools/rekey.rs
for f in $K $R $S $Q; do cp "$f" "$KEEP/$(echo "$f" | tr / _)" || exit 9; done
restore() { for f in $K $R $S $Q; do cp "$KEEP/$(echo "$f" | tr / _)" "$f" || exit 9; done; }
run() {
  cargo test --locked -p k5-net --lib -- device replace rekey rename >"$KEEP/out1" 2>&1
  st1=$?
  cargo test --locked -p k5-net --test real_node -- --exact a_members_device_key_replacement_restarts_it_as_its_new_peer_id a_next_device_key_made_after_the_start_is_taken_up_by_a_restart >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st1, $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st1" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED, lib" "$st1" "$KEEP/out1"
mutation_unmutated "UNMUTATED, real nodes" "$st2" "$KEEP/out2"
mutate "the key file keeps the old peer_id's pair keys" $K '        self.key.pairs.clear();' ''
mutate "the switch does not ask for the next key's peer_id" $R '        let ready = self.next_me == Some(new) && self.sign_dir.is_some() && self.keys.is_some();' '        let ready = self.sign_dir.is_some() && self.keys.is_some();'
mutate "the next device key is not made the device key" $R '        if let Err(e) = promote_next_device_key(&dir) {' '        if let Err(e) = Ok::<(), std::io::Error>(()) {'
mutate "the process ends with status 0, not the restart status" $R '            (self.exit)(code);' '            (self.exit)(0);'
mutate "a start does not finish a promotion a stop cut in two" $S '    if next != Some(file.peer_id) {' '    if next != Some(file.peer_id) || true {'
mutate "the switch stays up after a failed rename, as the removed identity" $R '            log::info("device-key-replaced", &[("what", &what)]);
            self.exit(crate::run::RESTART_STATUS);
            return;' '            log::info("device-key-replaced", &[("what", &what)]);
            return;'
mutate "a next key made after the start is never taken up by a restart" $R '        log::info("device-key-next-not-given", &[("what", &what)]);
        self.exit(crate::run::RESTART_STATUS);' '        log::info("device-key-next-not-given", &[("what", &what)]);'
mutate "rekey request goes on with a daemon not given the key" $Q '    if status.contains(&want) {' '    if !want.is_empty() {'
restore
mutation_finish
