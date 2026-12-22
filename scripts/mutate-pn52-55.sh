# The paths records PN52 to PN55 and the hint for a hub: each mutation must make the
# named tests fail; unmutated they pass. Run from the repository root on a compute node
# (`bash scripts/mutate-pn52-55.sh`). The job's git directory is read-only: each file is
# kept aside and put back.
#   - k5-net-path: a member writes no hint for a hub (the `!q.hub` back); a promotion
#     that does not carry the limited table's round trip to the pair path it gives the
#     state, or not its liveness; a path moved in Validated not marked so, so its next
#     answered request writes no hint (the record PN52 catches each, `tests/promotion.rs`).
#   - k5-net: IP on a direct path whose lease is out delivered, at either of the two
#     places the loop judges it, the endpoint's open or a lane's handle (PN55); a forgotten
#     peer's paths and hint kept by the path manager (PN53, PN54).
set -o pipefail
. scripts/lib/mutations.sh
M=crates/k5-net-path/src/manager.rs
D=crates/k5-net/src/dataplane.rs
KEEP=$(mktemp -d)
for f in "$M" "$D"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "$M" "$D"; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # what, cargo test's arguments...
  local what=$1
  shift
  timeout 20m cargo test --locked "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at" "$KEEP/out" | cut -c1-200 | head -12
  echo "=== $what: test exit $st"
}
mutate() { # name file old new [+ file old new]..., then cargo test's arguments
  local name=$1
  local places=("$2" "$3" "$4")
  shift 4
  while [ "${1:-}" = + ]; do
    places+=(+ "$2" "$3" "$4")
    shift 4
  done
  restore
  mutation_apply "$name" "${places[@]}" || return 0
  echo "=== MUTATION: $name"
  run "MUTATION: $name" "$@"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
HUBHINT="-p k5-net-path --test negatives a_member_writes_a_hint_for_a_hub"
PROMO="-p k5-net-path --test promotion"
mutate "a member writes no hint for a hub" "$M" '                    if direct && lane0 {' '                    if direct && lane0 && !q.hub {' $HUBHINT
mutate "a promotion does not carry the round trip" "$M" '                        x.rtt = p.rtt;' '' $PROMO
mutate "a promotion's pair path does not take the liveness" "$M" '                        x.last_auth = x.last_auth.max(p.last_auth);' '' $PROMO
mutate "a path moved in Validated is not marked so" "$M" '                        p.moved_in = p.state == State::Validated;' '                        p.moved_in = false;' $PROMO
mutate "IP on a direct path whose lease is out is delivered" "$D" '        if !self.paths.data_in(&peer, local, from) {' '        if false && !self.paths.data_in(&peer, local, from) {' + "$D" '                        if q.leases.load(Ordering::Acquire) & LEASE_DIRECT == 0 {' '                        if false && q.leases.load(Ordering::Acquire) & LEASE_DIRECT == 0 {' -p k5-net --test relay pn55 -- --test-threads 1
mutate "a forgotten peer's paths and hint are kept" "$D" '            self.node_counts.forgotten += 1;
            self.slot_gone(k);
        }
        let (mut sealer, paths, wires) = self.sealer();
        paths.peer_gone(*peer, now_ms, &mut sealer, wires);' '            self.node_counts.forgotten += 1;
            self.slot_gone(k);
        }
        let (mut sealer, paths, wires) = self.sealer();
        let _ = (&mut sealer, &paths, &wires);' -p k5-net --test relay -- pn53 pn54 --test-threads 1
restore
run "UNMUTATED k5-net-path" -p k5-net-path --test negatives --test promotion
mutation_unmutated "UNMUTATED k5-net-path" "$st" "$KEEP/out"
run "UNMUTATED k5-net" -p k5-net --test relay -- pn53 pn54 pn55 --test-threads 1
mutation_unmutated "UNMUTATED k5-net" "$st" "$KEEP/out"
mutation_finish
