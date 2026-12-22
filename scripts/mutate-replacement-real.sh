# Control draft 140 (§2.4, "The machine an entry removes is sent it first") for a change
# 0x04 through real nodes and data loops: a member's device key replacement given to the
# hub alone reaches the member on the session the hub still holds with its old peer_id,
# before the hub erases it; and a sole hub's own device key replacement, given to it
# alone, is sent to its members before it says its own replacement. Each mutation of the
# node must make one of those two tests of crates/k5-net/tests/real_node.rs fail (the
# member never learns of its replacement and its control thread never ends the process;
# the hub sends its members nothing first); unmutated they pass. The file is changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
T1=a_members_device_key_replacement_given_to_the_hub_alone_reaches_it_by_the_network
T2=a_sole_hubs_device_key_replacement_given_to_it_alone_is_sent_to_its_members_first
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-net --test real_node --no-fail-fast -- --exact "$T1" "$T2" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error(\[|:)" "$KEEP/out" | cut -c1-300
  # Each panic's location and the line after it, its message (which wait timed out,
  # which assertion failed).
  grep -A1 "panicked at" "$KEEP/out" | cut -c1-300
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
mutate "a 0x04 given to the hub alone: nothing is sent to the machine an entry takes out" $N '                    for bytes in &waiting.first {
                        self.sent_first(p, bytes, out);
                    }' '                    for _ in &waiting.first {}'
mutate "a 0x04 given to the hub alone: the entry is sent after the erasing" $N '                if let Some(waiting) = &waiting {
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
mutate "a sole hub given its own 0x04: a machine does not send its own replacement" $N '            if !replaced {
                return;
            }
            self.order.clone()' '            let _ = replaced;
            return;'
mutate "a sole hub given its own 0x04: its node goes on admitting its members" $N '            !listed(&self.me)
        })' '            !listed(&self.me) && !self.next_me.is_some_and(|next| listed(&next))
        })'
restore
mutation_finish
