# Interface v2.19 in the daemon: this machine's own rotation (control §3.4, drafts 133
# and 134). The key file's next keys, the node loop's rotation, the data loop's
# start, the schedule, the setting and the command line. Each mutation must make a test
# fail; unmutated they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
K=crates/k5-net/src/keyfile.rs
R=crates/k5-net/src/node/run.rs
D=crates/k5-net/src/dataplane.rs
C=crates/k5-net/src/config.rs
L=crates/k5-net-ctl/src/cli.rs
for f in $K $R $D $C $L; do cp "$f" "$KEEP/$(echo "$f" | tr / _)" || exit 9; done
restore() { for f in $K $R $D $C $L; do cp "$KEEP/$(echo "$f" | tr / _)" "$f" || exit 9; done; }
run() {
  cargo test --locked -p k5-net --lib -- rotat schedule next_key rotate_days >"$KEEP/out1" 2>&1
  st1=$?
  cargo test --locked -p k5-net --features dev-static-peers --test dataplane -- next_keys >"$KEEP/out2" 2>&1
  st2=$?
  cargo test --locked -p k5-net-ctl --lib -- rotate >"$KEEP/out3" 2>&1
  st3=$?
  cat "$KEEP/out1" "$KEEP/out2" "$KEEP/out3" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st1, $st2, $st3"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st1" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_saw "$st3" "$KEEP/out3"
  mutation_end
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED, lib" "$st1" "$KEEP/out1"
mutation_unmutated "UNMUTATED, dataplane" "$st2" "$KEEP/out2"
mutation_unmutated "UNMUTATED, command line" "$st3" "$KEEP/out3"
mutate "a second rotation's keys replace the pending ones" $K '        if self.key.next.is_some() {' '        if self.key.next.is_some() && false {'
mutate "a binding of another key promotes the next keys" $K '        if self.key.next.as_ref().map(|n| n.static_public(p)) != Some(*s) {' '        if self.key.next.is_none() {'
mutate "a refused rotation keeps its new keys" $R '        if matches!(answer, Answer::Refused(_)) {
            self.erase_next_keys(now);' '        if matches!(answer, Answer::Refused(_)) && false {
            self.erase_next_keys(now);'
mutate "an ended rotation keeps its new keys" $R '        log::info("rotation-over", &[("new_static", &hex::encode(s))]);
        self.erase_next_keys(now);' '        log::info("rotation-over", &[("new_static", &hex::encode(s))]);'
mutate "an applied rotation is taken as a start's" $R '        let at_start = self.mirror.ready.is_none();' '        let at_start = true;'
mutate "a loop made with next keys does not answer the new key" $D '        if let Some(next) = &key.next {' '        if let Some(next) = key.next.as_ref().filter(|_| false) {'
mutate "the schedule waits twice its days" $R '        u64::from(self.days) * 86_400_000' '        u64::from(self.days) * 2 * 86_400_000'
mutate "rotate-days takes 0" $C '        "rotate-days" => c.rotate_days = number(v, 7u16, 365)?,' '        "rotate-days" => c.rotate_days = number(v, 0u16, 365)?,'
mutate "the command line has no --cancel" $L '            "--cancel" => words.push("--cancel"),' '            "--cancel" => {}'
restore
mutation_finish
