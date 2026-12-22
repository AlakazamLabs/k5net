# Control §3.4 (change 0x04) and draft 140 (§2.4) through whole daemon processes: a
# member's and the sole hub's own device key replacement, made and approved by the real
# tools, carried by the network, ending the replaced daemon's process with the restart
# status, and the daemon started again from its own disk as its new peer_id. Each
# mutation must make one of the three tests of crates/k5-net/tests/network.rs below
# fail; unmutated they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
D=crates/k5-net/src/daemon.rs
T1=a_members_device_key_replacement_restarts_its_daemon_as_its_new_peer_id_through_real_daemons
T2=a_sole_hubs_device_key_replacement_restarts_it_as_its_new_peer_id_through_real_daemons
T3=a_sole_hubs_device_key_replacement_given_to_a_member_reaches_it_and_its_members_through_real_daemons
cp "$N" "$KEEP/node.rs" && cp "$D" "$KEEP/daemon.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/daemon.rs" "$D" || exit 9; }
run() {
  cargo test --locked -p k5-net --test network --no-fail-fast -- --exact "$T1" "$T2" "$T3" >"$KEEP/out" 2>&1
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
mutate "draft 140: nothing is sent to the machine an entry takes out" $N '            self.order
                .iter()
                .filter(|peer| **peer == who)
                .copied()
                .collect()' '            Vec::new()'
mutate "draft 140: a machine does not send its own replacement" $N '            if !replaced {
                return;
            }
            self.order.clone()' '            let _ = replaced;
            return;'
mutate "interface v2.20: the restarted daemon does not take up its next device key" $D '            crate::tools::rekey::next_device_public(&at_start, &d.cfg.state_dir.join("keys"))
                .ok()
                .map(|k| k5control::state::peer_id(&at_start, &k));' '            crate::tools::rekey::next_device_public(&at_start, &d.cfg.state_dir.join("keys"))
                .ok()
                .filter(|_| false)
                .map(|k| k5control::state::peer_id(&at_start, &k));'
restore
mutation_finish
