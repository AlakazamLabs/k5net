# Control §7 at the node: "Back through the door" (draft 100, rules 1 to 3; CN168, the
# reference's record node-door-back) and a suspended machine with the members that are
# not hubs (draft 103; CN171), and its own notice passed on to its hubs (draft 104),
# last on a new session (draft 105); and at its door a hub sends the notice against
# that machine and no other (draft 107; CN172 (b) and (d)).
# Each mutation must make a test of tests/doorback.rs
# fail; unmutated they pass. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test doorback >"$KEEP/out" 2>&1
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
mutate "rule 2: a head first named starts no handshake" "$N" '                self.counts.door_first_heads += 1;
                out.push(Effect::Handshake { peer: hub });' '                self.counts.door_first_heads += 1;'
mutate "rule 2: it asks on the session the HEAD came on" "$N" '                        open: false,
                    },
                );
                self.counts.door_first_heads += 1;
                out.push(Effect::Handshake { peer: hub });
                false' '                        open: true,
                    },
                );
                self.counts.door_first_heads += 1;
                out.push(Effect::Handshake { peer: hub });
                true'
mutate "rule 2: it asks on a session that was there when the head was named" "$N" '                if known.before.contains(&session) || !known.asked.insert(session) {' '                if !known.asked.insert(session) {'
mutate "rule 2: it asks at every HEAD, not once on each session" "$N" '                if known.before.contains(&session) || !known.asked.insert(session) {' '                if known.before.contains(&session) {'
mutate "rule 2: a head the machine holds is a first time" "$N" '        if self.machine.as_ref().is_none_or(|m| m.log().holds(&head)) {
            return false;
        }
        match self.door_heads.get_mut(&hub) {' '        match self.door_heads.get_mut(&hub) {'
mutate "rule 2: a HEAD that names nothing is not counted" "$N" '        if head == [0; 32] {
            return true;
        }
        if self.machine' '        if head == [0; 32] {
            return false;
        }
        if self.machine'
mutate "rule 2: an ask stays open on the next session of the hub" "$N" '            if let Some(known) = self.door_heads.get_mut(&peer) {
                known.open = false;
            }
            self.catch_up_without(&peer);' '            self.catch_up_without(&peer);'
mutate "rule 2: the repeats of an ask go on after the next session of the hub" "$N" '            if let Some(known) = self.door_heads.get_mut(&peer) {
                known.open = false;
            }
            self.catch_up_without(&peer);' '            if let Some(known) = self.door_heads.get_mut(&peer) {
                known.open = false;
            }'
mutate "rule 2: a later session of an old number is not asked on" "$N" '            known.before.remove(&session);
            known.asked.remove(&session);' '            known.asked.remove(&session);'
mutate "rule 2: a later session of a number asked on is not asked on" "$N" '            known.before.remove(&session);
            known.asked.remove(&session);' '            known.before.remove(&session);'
mutate "rule 2: an ask to one hub asks every hub an ask is open with" "$N" '        if !self.suspended {
            asked.extend(' '        if true {
            asked.extend('
mutate "rule 1: behind the door no hub is ever asked" "$N" '            Some(DoorEnd::Member) => self.door_heads.get(peer).is_some_and(|known| known.open),' '            Some(DoorEnd::Member) => false,'
mutate "rule 1: behind the door a hub is asked as by any machine" "$N" '            Some(DoorEnd::Member) => self.door_heads.get(peer).is_some_and(|known| known.open),' '            Some(DoorEnd::Member) => true,'
mutate "rule 1: the end of the notice is not said" "$N" '            self.own_notice_to.clear();
            out.push(Effect::Suspended(false));' '            self.own_notice_to.clear();'
mutate "rule 1: the notice never ends at the machine" "$N" '        if self.suspended && !still {
            self.suspended = false;' '        if false {
            self.suspended = false;'
mutate "what was remembered behind the door outlives the notice" "$N" '            self.door_heads.clear();
            self.own_notice_to.clear();' '            self.own_notice_to.clear();'
mutate "rule 3: the hub sends no HEAD when the suspension ends" "$N" '            {
                self.head_to(peer, out);
            }' '            {
            }'
mutate "rule 3: a HEAD to a machine the hub has no session with" "$N" '            if was == Some(Admit::Door)
                && matches!(admit, Admit::Yes { .. })
                && self.sessions.iter().any(|(p, _)| p == &peer)' '            if was == Some(Admit::Door)
                && matches!(admit, Admit::Yes { .. })'
mutate "rule 3: a HEAD to a machine that was removed" "$N" '            if was == Some(Admit::Door)
                && matches!(admit, Admit::Yes { .. })
                && self.sessions.iter().any(|(p, _)| p == &peer)' '            if was == Some(Admit::Door)
                && self.sessions.iter().any(|(p, _)| p == &peer)'
mutate "CN171: a suspended machine keeps the members that are no hubs" "$N" '                    _ if self.suspended && !state.hubs.iter().any(|h| h.peer_id == peer) => {
                        Admit::No
                    }' ''
mutate "CN171: a suspended machine forgets its hubs too" "$N" '                    _ if self.suspended && !state.hubs.iter().any(|h| h.peer_id == peer) => {' '                    _ if self.suspended => {'
mutate "CN171: the members are forgotten only after the disk" "$N" '                for peer in members {
                    self.say_now(peer, out);
                }' ''
mutate "a catch-up under way goes on through the door" "$N" '                // rule 2 says, and not before.
                self.catch_up = None;' '                // rule 2 says, and not before.'
mutate "draft 104: its own notice is passed on to no hub" "$N" '                .filter(|peer| Some(**peer) != from && self.is_hub(peer))' '                .filter(|_| false)'
mutate "draft 104: its own notice goes back to the hub it came from" "$N" '                .filter(|peer| Some(**peer) != from && self.is_hub(peer))' '                .filter(|peer| self.is_hub(peer))'
mutate "draft 104: its own notice goes to members that are no hubs" "$N" '                .filter(|peer| Some(**peer) != from && self.is_hub(peer))' '                .filter(|peer| Some(**peer) != from)'
mutate "draft 104: a notice against another machine is not carried through the door" "$N" '                Some(DoorEnd::Member) => ctype == SUSPENSION || ctype == OBJECTION,' '                Some(DoorEnd::Member) => ctype == OBJECTION,'
mutate "draft 104: everything is carried through the door" "$N" '                Some(DoorEnd::Member) => ctype == SUSPENSION || ctype == OBJECTION,' '                Some(DoorEnd::Member) => true,'
mutate "draft 104: a new session with a hub is given no notice" "$N" '        let door = self.door_with(&peer);
        // "On a new session' '        let door = self.door_with(&peer);
        if door == Some(DoorEnd::Member) {
            return;
        }
        // "On a new session'
mutate "draft 105: on a new session the notices go in the order held" "$N" '        notices.sort_by_key(|notice| notice.peer_id == self.me);' '        notices.sort_by_key(|_| false);'
mutate "draft 105: on a new session its own notice goes first" "$N" '        notices.sort_by_key(|notice| notice.peer_id == self.me);' '        notices.sort_by_key(|notice| notice.peer_id != self.me);'
mutate "draft 104: no handshake after its own notice is passed on" "$N" '                self.own_notice_sent(peer, out);
            }
            return;' '            }
            return;'
mutate "draft 104: no handshake after its own notice is given on a new session" "$N" '        if self.door_with(&peer) == Some(DoorEnd::Member) {
            self.own_notice_sent(peer, out);
        }' ''
mutate "draft 104: a handshake every time its own notice is sent" "$N" '        if self.own_notice_to.insert(hub) {' '        self.own_notice_to.insert(hub);
        if true {'
mutate "draft 104: the hubs it sent its notice to outlive the notice" "$N" '            self.own_notice_to.clear();
            out.push(Effect::Suspended(false));' '            out.push(Effect::Suspended(false));'
mutate "draft 107: at its door a hub sends every notice it holds" "$N" '            if door == Some(DoorEnd::Hub) && notice.peer_id != peer {' '            if false {'
mutate "draft 107: at its door a hub sends no notice" "$N" '            if door == Some(DoorEnd::Hub) && notice.peer_id != peer {' '            if door == Some(DoorEnd::Hub) {'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
