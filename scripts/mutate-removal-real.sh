# Control draft 139 (§6.3 rule 6, §2.4, CN198) through real daemons: a member removed by
# a real 0x02 forgets its hubs with its other peers, starts no handshake, says once that
# it is removed, and does the same after a restart. Each mutation of the node must make
# tests/network.rs's removal test fail; unmutated it passes. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
V=crates/k5-node/src/node/device.rs
N=crates/k5-node/src/node.rs
T=a_removed_member_forgets_its_hubs_and_starts_no_handshake_through_real_daemons
cp "$V" "$KEEP/device.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/device.rs" "$V" && cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-net --test network -- --exact "$T" >"$KEEP/out" 2>&1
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
mutate "CN198: a removed machine goes on admitting its hubs (the out_of_its_roster guard reverted)" $N '                    _ if out_of_it => Admit::No,' ''
mutate "CN198: it does not say that it is removed" $V '        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));' ''
mutate "CN198: it says that it is removed at every step" $V '        self.device_said = true;
        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));' '        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));'
restore
mutation_finish
