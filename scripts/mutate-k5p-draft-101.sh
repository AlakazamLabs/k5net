# K5P draft 101 (§2, §4.4, §4.5 step 4, §8.4, §9.1; N100): a rotation and a contact that
# cross. The biscuit's bit 2 and the session answered under a submitted key; the
# handshake a first contact is owed at an apply; a handshake under way when the peer's
# static keys change.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
R=crates/k5-p/src/responder.rs
W=crates/k5-p/src/wire.rs
cp "$E" "$KEEP/endpoint.rs" || exit 9
cp "$R" "$KEEP/responder.rs" || exit 9
cp "$W" "$KEEP/wire.rs" || exit 9
restore() {
  cp "$KEEP/endpoint.rs" "$E" || exit 9
  cp "$KEEP/responder.rs" "$R" || exit 9
  cp "$KEEP/wire.rs" "$W" || exit 9
}
run() {
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked --test wire -- n100_ biscuit_plain_round_trip withdrawn the_withdrawal > "$KEEP/out" 2>&1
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
mutate "the biscuit never says the INIT was addressed to a submitted key" $R '            previous_static,
            submitted_static,
            behind_on_roster,
        };
        let rmk: Secret' '            previous_static,
            submitted_static: false,
            behind_on_roster,
        };
        let rmk: Secret'
mutate "bit 2 is not written into the biscuit" $W '            | (u8::from(self.submitted_static) << 2)
            | (u8::from(self.behind_on_roster) << 3);' '            | (u8::from(false) << 2)
            | (u8::from(self.behind_on_roster) << 3);'
mutate "a biscuit with both bits set is taken" $W '        if p[1] & !15 != 0 || p[1] & 6 == 6 {' '        if p[1] & !15 != 0 {'
mutate "a session answered under a submitted key is not marked" $E '            opened.biscuit.submitted_static && self.responder.submitted() != Submitted::Applied;' '            false && self.responder.submitted() != Submitted::Applied;'
mutate "R starts an exchange in a session answered under a submitted key" $E '            !meta.door && !self.behind && !meta.old_key && !meta.submitted && !self.behind_in(meta)' '            !meta.door && !self.behind && !meta.old_key && !self.behind_in(meta)'
mutate "pair-key frames are taken in a session answered under a submitted key" $E '            .map(|m| (m.info, m.old_key || m.submitted || state.behind_in(m)))' '            .map(|m| (m.info, m.old_key || state.behind_in(m)))'
mutate "at its apply the session answered under the submitted key becomes a previous-key one" $E '                if meta.submitted {
                    meta.submitted = false;
                    now_current = true;
                } else {
                    meta.old_key = true;
                }' '                if meta.submitted {
                    meta.submitted = false;
                    now_current = true;
                }
                meta.old_key = true;'
mutate "the session stays barred after the apply" $E '                if meta.submitted {
                    meta.submitted = false;
                    now_current = true;' '                if meta.submitted {
                    now_current = true;'
mutate "the exchange is not started in the step of the apply" $E '            if now_current && let Machine::R(r) = &mut state.machine {
                r.start_now();' '            if now_current && let Machine::R(r) = &mut state.machine {
                let _ = &r;'
mutate "a peer apply starts no handshake for a first contact" $E '                    if (gave_up && state.wants) || stalled {' '                    if gave_up && state.wants {'
mutate "a standing want is not tried again at once" $E '                    if (gave_up && state.wants) || stalled {' '                    if stalled {'
mutate "the machine own apply starts no handshake" $E '            if shown && !self.me.hub && state.first_contact_stalled(self.clock_ms) {' '            if false && shown && !self.me.hub && state.first_contact_stalled(self.clock_ms) {'
mutate "the rotated machine starts toward a peer that is behind too" $E '            if shown && !self.me.hub && state.first_contact_stalled(self.clock_ms) {' '            if !self.me.hub && state.first_contact_stalled(self.clock_ms) {'
mutate "the handshake at an apply is held by the back-off" $E '                state.initiator.start_is_owed();
                hook!(why("apply"));
                let _ = self.start_attempt(p, peer, now_ms, entropy, out);
            }
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // A standing want (§9.1, draft 41)' '                hook!(why("apply"));
                let _ = self.start_attempt(p, peer, now_ms, entropy, out);
            }
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        // A standing want (§9.1, draft 41)'
mutate "a handshake whose CONF is out is given up too" $E '                if state.awaiting.is_some() {
                    // §9.1 (draft 101)' '                if false {
                    // §9.1 (draft 101)'
mutate "a handshake with no RESP goes on" $E '                if state.awaiting.is_some() {
                    // §9.1 (draft 101)' '                if state.attempt.is_some() {
                    // §9.1 (draft 101)'
mutate "the rule is not looked at when the CONF-out handshake is Established" $E '        if stalled && !renew {' '        if false && stalled && !renew {'
mutate "a stalled first contact counts a restricted session made with current keys" $E '            if !meta.old_key {
                return false;
            }
            any = true;' '            any = true;'
mutate "a CONF after the withdrawal makes a session an exchange runs in" $E '            opened.biscuit.submitted_static && self.responder.submitted() != Submitted::Applied;' '            opened.biscuit.submitted_static && self.responder.submitted() == Submitted::Held;'
mutate "a withdrawn key is remembered as applied" $R '            self.submitted_ended = Some(Submitted::Withdrawn);' '            self.submitted_ended = Some(Submitted::Applied);'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
