# Control draft 140 in k5-node (§2.4, "The machine an entry removes is sent it first";
# K5P draft 102, §2; CN199): the entry and then a HEAD go to the machine an accepted
# entry takes out of the roster, before anything is erased; to every peer where the
# entry replaces this machine's own peer_id; from a machine that is Behind too; at a
# hub's end of the door; and from the signer's machine before it publishes. And what
# answers a catch-up (control 8's table): an entry that extends the head, never a copy
# the machine holds, nor the announcement of a large entry. Each mutation must make a test of crates/k5-node/tests/sentfirst.rs,
# doorback.rs or answered.rs fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test sentfirst --test doorback --test answered >"$KEEP/out" 2>&1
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
mutate "CN199: the entry is sent after the erasing" $N '                if let Some(waiting) = &waiting {
                    for bytes in &waiting.first {
                        self.sent_first(p, bytes, out);
                    }
                }
                let before = out.len();
                self.refresh(out);' '                let before = out.len();
                self.refresh(out);
                if let Some(waiting) = &waiting {
                    for bytes in &waiting.first {
                        self.sent_first(p, bytes, out);
                    }
                }'
mutate "CN199: nothing is sent to the machine an entry takes out" $N '                    for bytes in &waiting.first {
                        self.sent_first(p, bytes, out);
                    }' '                    for _ in &waiting.first {}'
mutate "CN199: no HEAD after the entry" $N '                body: frame.clone(),
            });
            self.head_to(peer, out);' '                body: frame.clone(),
            });'
mutate "CN199: the HEAD without the entry" $N '            out.push(Effect::Send {
                peer,
                ctype,
                body: frame.clone(),
            });
            self.head_to(peer, out);' '            let _ = (ctype, &frame);
            self.head_to(peer, out);'
mutate "CN199: a machine that is Behind does not send it" $N '        if !reroot && let Some(waiting) = &mut self.state_waits {' '        if !reroot && !behind && let Some(waiting) = &mut self.state_waits {'
mutate "CN199 (e): a hub sends nothing at the door" $N '            if self.door_with(&peer) == Some(DoorEnd::Member) {
                continue;
            }
            out.push(Effect::Send {
                peer,
                ctype,
                body: frame.clone(),' '            if self.door_with(&peer).is_some() {
                continue;
            }
            out.push(Effect::Send {
                peer,
                ctype,
                body: frame.clone(),'
mutate "CN199 (d) (f): a machine does not send its own replacement" $N '            if !replaced {
                return;
            }
            self.order.clone()' '            let _ = replaced;
            return;'
mutate "CN199: a machine a 0x02 removes sends it on its own sessions" $N '            if !replaced {
                return;
            }
            self.order.clone()' '            let _ = replaced;
            self.order.clone()'
mutate "CN199: an entry is passed on to a peer forgotten in the step" $N '            if Some(peer) != not && carried && !self.gone.contains(&peer) {' '            if Some(peer) != not && carried {'
mutate "CN199: a HEAD goes to a peer forgotten in the step" $N '        if self.gone.contains(&peer) {
            return;
        }
        let log = machine.log();' '        let log = machine.log();'
mutate "CN199 (c) (f): the signer does not send it first" $N '            if let (Some(entry), false) = (&answer.entry, answer.again) {
                self.sent_first(p, entry, out);
            }' ''
mutate "CN199 (c): the signer says the change before it has published" $N '        if self.publishing() {
            return;
        }' ''
mutate "any entry from a peer it is asking answers the catch-up" $N '        let asked = self
            .catch_up
            .as_ref()
            .is_some_and(|c| c.peers.contains(&peer));' '        let asked = self
            .catch_up
            .as_mut()
            .filter(|c| c.peers.contains(&peer))
            .map(|c| c.answered = true)
            .is_some();'
mutate "an entry that extends the head does not answer the catch-up" $N '        if (reroot || !accepted.is_empty())
            && !self.importing
            && let Some(catch_up) = self.catch_up.as_mut().filter(|c| c.peers.contains(&peer))
        {
            catch_up.answered = true;
        }' ''
mutate "the announcement of a large entry from a peer it is asking answers the catch-up" $N '        // (A large entry answers a catch-up when it is whole and extends the head, as
        // any entry does: `entry_now`. Its announcement answers nothing.)
        if machine.log().holds(&entry_id) || machine.held().contains(&entry_id) {' '        if let Some(catch_up) = self.catch_up.as_mut().filter(|c| c.peers.contains(&peer)) {
            catch_up.answered = true;
        }
        if machine.log().holds(&entry_id) || machine.held().contains(&entry_id) {'
mutate "a machine that applied its own replacement goes on admitting" $N '            !listed(&self.me)
        })' '            !listed(&self.me) && !self.next_me.is_some_and(|next| listed(&next))
        })'
restore
mutation_finish
