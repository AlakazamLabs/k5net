# K5P drafts 72, 74, 75 and 76 in k5-p: the member's end of the door (N75), the door's
# limits on every session with a hub and their erasure when the suspension ends (N77,
# N78), a suspended machine and the members that are not hubs (N79), and which session
# carries a control frame (N80, N81). Each mutation must make a test fail; unmutated
# they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
S=crates/k5-p/src/session.rs
C=crates/k5-p/src/ctypes.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$S" "$KEEP/session.rs" && cp "$C" "$KEEP/ctypes.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/session.rs" "$S" && cp "$KEEP/ctypes.rs" "$C" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test endpoint --test clocked --test ctypes -- n75_ n77_ n78_ n79_ n80_ n81_ n82_ door suspended >"$KEEP/out1" 2>&1
  st=$?
  # The order of the two sessions made with a pair key, at the slots themselves (no
  # hooks: that target is built without them).
  cargo test --locked -p k5-p --no-fail-fast --test session -- never_displaces >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st and $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
mutate "N75: the member's end sends no request for entries" $C '            Door::MemberSends => !i_am_hub && direction == Direction::Out,' '            Door::MemberSends => false,'
mutate "N75: a hub's end of the door takes a request for entries" $C '            Door::MemberSends => !i_am_hub && direction == Direction::Out,' '            Door::MemberSends => true,'
mutate "N75: the member's end is judged as the hub's end" $E '        Some(if behind {
            (Carrier::SuspendedDoor, false)' '        Some(if behind {
            (Carrier::SuspendedDoor, true)'
mutate "N75: a session the member makes behind the door is no door" $E '
                let behind = state.behind && !join;' '
                let behind = false;'
mutate "N77 (b): a session the hub starts is no door at the member" $E '
        let behind = state.behind && !join;' '
        let behind = false;'
mutate "N77 (a): an older session is not under the door" $E '        let behind = meta.kind != Kind::Join && (meta.behind || state.behind);' '        let behind = meta.kind != Kind::Join && meta.behind;'
mutate "N77: a hub is not marked when the notice comes into force" $E '                state.behind = suspended;' '                state.behind = false;'
mutate "N77: a roster update of the hub ends the door at the member" $E '            let behind = suspended_here && member.hub;' '            let behind = false;'
mutate "N77: a hub learned while suspended is not behind the door" $E '        let behind = self.suspended && member.hub;' '        let behind = false;'
mutate "N77: a lease that returns behind the door makes a session normal" $E '        if state.behind || admit_of(state, i_am_hub, self.suspended) != Admit::Yes {' '        if admit_of(state, i_am_hub, self.suspended) != Admit::Yes {'
mutate "N78: only the session made behind the door is erased" $E '        state.sessions.erase_all();
        if half_made {' '        state.sessions.erase(Slot::ControlOnly);
        if half_made {'
mutate "N78: a session half made behind the door is kept" $E '        let half_made = state.awaiting.is_some();' '        let half_made = false;'
mutate "N79: a suspended machine keeps its sessions with members" $E '                    self.erase_all(&peer);
                    self.erase_pair_keys(&peer);' '                    self.erase_pair_keys(&peer);'
mutate "N79: a suspended machine keeps its pair key with a member" $E '                    self.erase_all(&peer);
                    self.erase_pair_keys(&peer);' '                    self.erase_all(&peer);'
mutate "N79: the erasure of a pair key is not handed over" $E '        if held {
            self.owed.push(Event::KeysChanged { peer: *peer });
        }' ''
mutate "N79: a suspended machine starts a handshake with a member" $E '        if admit_of(state, self.me.hub, self.suspended) == Admit::No {
            return Err(Refused::NotAllowed);
        }
        // A hub never initiates' '        if admit(&state.member, self.me.hub) == Admit::No {
            return Err(Refused::NotAllowed);
        }
        // A hub never initiates'
mutate "N79: a suspended machine answers a member" $E '        Some((*peer_id, admit_of(state, self.i_am_hub, self.suspended)))' '        Some((*peer_id, admit(&state.member, self.i_am_hub)))'
mutate "N79: a hub is no longer admitted by a suspended machine" $E '    if suspended_here && !state.member.hub {' '    if suspended_here {'
mutate "N77: behind the door an exchange runs in an older normal session" $E '            !meta.door && !self.behind && !meta.old_key && !meta.submitted && !self.behind_in(meta)' '            !meta.door && !meta.old_key && !meta.submitted && !self.behind_in(meta)'
mutate "N82: a suspended hub answers a join" $E '        if self.suspended {
            return None;
        }
        // A join'"'"'s principal is an invite' '        // A join'"'"'s principal is an invite'
mutate "N82: a suspended hub keeps its join sessions" $E '            for principal in invites {
                self.erase_told(&principal, "admit");
            }' ''
mutate "N82: the join sessions are erased and nobody is told" $E '            for principal in invites {
                self.erase_told(&principal, "admit");
            }' '            for principal in invites {
                self.erase_all(&principal);
            }'
mutate "N75 (a), N80: the frame goes on the older session" $S '            (true, true) if self.control_only_no > self.current_no => Some(Slot::ControlOnly),' '            (true, true) if false => Some(Slot::ControlOnly),'
mutate "N80: the control-only session always carries it" $S '            (true, true) if self.control_only_no > self.current_no => Some(Slot::ControlOnly),' '            (true, true) => Some(Slot::ControlOnly),'
mutate "N81: a restricted session made last carries the frame" $S '        if made_with_a_pair_key.is_some() {
            return made_with_a_pair_key;
        }' '        let newest_restricted = [
            (Slot::RestrictedMine, self.restricted_mine.as_ref().map(|(_, n)| *n)),
            (Slot::RestrictedTheirs, self.restricted_theirs.as_ref().map(|(_, n)| *n)),
        ]
        .into_iter()
        .filter(|(slot, _)| alive(*slot))
        .filter_map(|(slot, n)| n.map(|n| (n, slot)))
        .max_by_key(|(n, _)| *n);
        if let Some(slot) = made_with_a_pair_key {
            let no = if slot == Slot::Current {
                self.current_no
            } else {
                self.control_only_no
            };
            return match newest_restricted {
                Some((n, restricted)) if n > no => Some(restricted),
                _ => Some(slot),
            };
        }'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutation_finish
