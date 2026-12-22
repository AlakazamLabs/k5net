# Interface v2.19 in k5-node: this machine's own binding (control §3.4, drafts 133 and
# 134, CN192 to CN195). Each mutation must make a test of crates/k5-node/tests/binding.rs fail;
# unmutated they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
B=crates/k5-node/src/node/binding.rs
N=crates/k5-node/src/node.rs
F=crates/k5-node/src/files.rs
cp "$B" "$KEEP/binding.rs" && cp "$N" "$KEEP/node.rs" && cp "$F" "$KEEP/files.rs" || exit 9
restore() { cp "$KEEP/binding.rs" "$B" && cp "$KEEP/node.rs" "$N" && cp "$KEEP/files.rs" "$F" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test binding >"$KEEP/out" 2>&1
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
mutate "CN192 (b): code 7 waits 60 seconds" $B '            7 | 9 | 10 => Wait::Secs(AGAIN_LATE),' '            7 | 9 | 10 => Wait::Secs(AGAIN_SOON),'
mutate "CN192 (a): code 1 waits 60 seconds and is not built again" $B '            1 => Wait::Head(Some(AGAIN_SOON)),' '            1 => Wait::Secs(AGAIN_SOON),'
mutate "CN192 (c): code 8 waits an hour" $B '            8 => Wait::Secs(AGAIN_SOON),' '            8 => Wait::Secs(AGAIN_LATE),'
mutate "codes 2, 3 and 4 are sent again after 60 seconds" $B '                Wait::Head(None)
            }
        };
        pending.dirty = true;' '                Wait::Secs(AGAIN_SOON)
            }
        };
        pending.dirty = true;'
mutate "code 1 is not built again 60 seconds after the answer" $B '            Wait::Head(Some(left)) => moved || left == 0,' '            Wait::Head(Some(left)) => moved || left == u64::MAX,'
mutate "a head that moved during a wait is not built on" $B '        if built_on != Some(head) || matches!(pending.kept.wait, Wait::Head(_)) {' '        if built_on.is_none() || matches!(pending.kept.wait, Wait::Head(_)) {'
mutate "no answer: the wait runs while the repeats are out" $B '            Wait::Answer(left) if !out_still => *left = left.saturating_sub(step),' '            Wait::Answer(left) if !out_still || out_still => *left = left.saturating_sub(step),'
mutate "submitted before its file is on the disk" $B '        // Built on this head, signed, and on the disk: submitted.
        if pending.saving.is_some() {
            return;
        }' '        // Built on this head, signed, and on the disk: submitted.'
mutate "CN193 (a): the stop does not save the wait" $N '                if self.binding.is_some() {
                    self.write_binding(p, &mut out);
                }' '                if self.binding.is_some() && false {
                    self.write_binding(p, &mut out);
                }'
mutate "a crash: the wait is not saved each minute" $N '                if self.binding_counting() {' '                if self.binding_counting() && false {'
mutate "CN193 (a): the kept binding is not restored" $N '        self.binding_restore(p, kept, out);' '        drop(kept);'
mutate "CN193 (c): a removed machine keeps its binding" $B '            None => {
                // Gone from the roster: nothing more of it goes, §8'"'"'s repeats included.' '            None => {
                return false;'
mutate "a removed machine's binding repeats go on" $B '                if let Some(id) = built_id {
                    self.again_done(AgainOf::Request(RequestId::Entry(id)), None);
                }
                self.binding = None;' '                let _ = built_id;
                self.binding = None;'
mutate "CN195: a code 0 is a dead end" $B '            Wait::Cosigned => moved,' '            Wait::Cosigned => false,'
mutate "the signer's own binding skips the catch-up check" $B '            self.submit_in(p, bytes, id, Via::Network, None, out)' '            self.submit_in(p, bytes, id, Via::Console, None, out)'
mutate "OwnBinding after the file's Delete" $B '                self.binding = None;
                out.push(Effect::OwnBinding { epoch, s });' '                self.binding = None;
                self.delete_binding(out);
                out.push(Effect::OwnBinding { epoch, s });'
mutate "a start says the applied binding after its Admits" $N '        self.binding_restore(p, kept, out);
        self.binding_ended(out);' '        self.binding_restore(p, kept, out);'
mutate "code 10 counted as unlisted" $N '!matches!(code, 0..=4 | 7..=10),' '!matches!(code, 0..=4 | 7..=9),'
mutate "Rotate does not build at once" $B '        if let Err(why) = apply(p, machine.log().state(), &change) {' '        if let Some(why) = None::<&str> {'
mutate "not submitted is said every minute" $B '            .is_some_and(|b| unsent && !std::mem::replace(&mut b.unsent_said, true));' '            .is_some_and(|b| unsent || b.unsent_said);'
mutate "CN193 (b): a live withdrawn body is erased at once" $B '        let live = pending.kept.sent_on.is_some() && pending.kept.sent_on == head;' '        let live = false;'
mutate "CN193 (b): a withdrawn binding never ends" $B '                    && pending.kept.sent_on != Some(log.head()) =>' '                    && pending.kept.sent_on != Some(log.head())
                    && false =>'
mutate "a withdrawal owed an answer is not answered when the binding is applied" $B '        let owed = pending.cancel_wait.map(|(id, _)| id);' '        let owed = pending.cancel_wait.map(|(id, _)| id).filter(|_| false);'
mutate "a withdrawn binding ends before its mark is on the disk" $B '                    && pending.cancel_wait.is_none()
                    && pending.kept.sent_on' '                    && pending.kept.sent_on'
mutate "the withdrawal is answered before its mark is on the disk" $N '                // Answered when the withdrawn mark'"'"'s write lands (draft 134).
                None => return,' '                None => Answer::Done("withdrawn".into()),'
mutate "a withdrawn binding is still submitted" $B '        if self.binding_ended(out) || self.binding.as_ref().is_some_and(|b| b.kept.withdrawn) {' '        if self.binding_ended(out) {'
mutate "the repeats go on after a withdrawal" $B '        if let Some(built) = pending.built_id {
            self.again_done(AgainOf::Request(RequestId::Entry(built)), None);
        }' '        let _ = pending.built_id;'
mutate "CN194 (d): the withdrawn mark is not kept" $F '    out.push(u8::from(b.withdrawn));' '    out.push(0);'
mutate "the head a body was sent on is not kept" $B '        if !unsent && let Some(b) = self.binding.as_mut() {
            b.kept.sent_on = b' '        if false && let Some(b) = self.binding.as_mut() {
            b.kept.sent_on = b'
mutate "two bindings at a time" $B '        if let Some(pending) = &self.binding {
            return Answer::Refused(format!(' '        if let Some(pending) = self.binding.as_ref().filter(|_| false) {
            return Answer::Refused(format!('
mutate "the applied binding is not seen" $B '                    && counter == pending.kept.counter =>' '                    && counter == pending.kept.counter + 1 =>'
mutate "a device key not its own signs the binding" $B '            .filter(|secret| Some(secret.public()) == device.as_ref())' '            .filter(|secret| Some(secret.public()) == device.as_ref() || true)'
mutate "the binding's counter is the record's own" $B '        let Some(counter) = counter.checked_add(1) else {' '        let Some(counter) = counter.checked_add(0) else {'
mutate "a key the roster names begins a binding" $B '        if old_s == s || old_ek == ek_s {' '        if old_s == s && old_ek == ek_s && false {'
restore
mutation_finish
