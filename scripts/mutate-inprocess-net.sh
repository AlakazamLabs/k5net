# The in-process network's cases for and (tests/network.rs). Each
# mutation must make its test fail; unmutated both pass. Run from the repository root on
# a compute node; each file is kept aside and put back.
#   - The signer on hub A's IP: with the `hub-on-own-address` warning left
#     out, or paths §2's refusal of a request from an own address left out, the test
#     a_signer_at_a_hubs_address_never_catches_up_and_says_why must fail.
#   - A roster peer named by ping, connect and trace: with the data loop's
#     live peers left out of the names, the network test must fail.
set -o pipefail
. scripts/lib/mutations.sh
D=crates/k5-net/src/dataplane.rs
M=crates/k5-net-path/src/manager.rs
N=crates/k5-net/src/daemon.rs
KEEP=$(mktemp -d)
for f in "$D" "$M" "$N"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "$D" "$M" "$N"; do cp "$KEEP/$f" "$f" || exit 9; done; }
SIGNER=a_signer_at_a_hubs_address_never_catches_up_and_says_why
JOIN=a_test_network_is_made_by_its_tools_and_a_machine_joins_it
run() { # test
  timeout 20m cargo test --locked -p k5-net --test network "$1" -- --exact >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked|^the |^no " "$KEEP/out" | cut -c1-220 | head -12
  return $st
}
mutate() { # name file old new test
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  st=$?
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the hub-on-own-address warning left out" "$D" '        if record.hub && !self.i_am_hub() {' '        if false && record.hub && !self.i_am_hub() {' "$SIGNER"
mutate "paths §2's own-address refusal left out" "$M" '            && locals.iter().any(|l| l.addr.ip == remote.ip)' '            && locals.iter().any(|l| l.addr.ip == remote.ip) && false' "$SIGNER"
mutate "the live peers left out of the names" "$N" '    for (id, inner) in live {' '    for (id, inner) in live.into_iter().take(0) {' "$JOIN"
restore
for t in "$SIGNER" "$JOIN"; do
  echo "=== UNMUTATED: $t"
  run "$t"
  st=$?
  echo "=== UNMUTATED: $t: test exit $st"
  mutation_unmutated "UNMUTATED: $t" "$st" "$KEEP/out"
done
mutation_finish
