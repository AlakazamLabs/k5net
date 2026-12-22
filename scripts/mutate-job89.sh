# Job 89's mutations: one for each harm its tests guard against. Each must make its test
# fail; unmutated they pass. Run from the repository root on a compute node (Linux); each
# file is kept aside and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in',
# then the runs that must catch it.
#   bash scripts/mutate-job89.sh          every mutation, then unmutated
#   bash scripts/mutate-job89.sh 4        only mutation 4 (and unmutated)
#   bash scripts/mutate-job89.sh 1,2,3    only those (and unmutated)
# The soak's mutations run the gate's soak (180 s, seed 3301; 4 and 5) or a longer one
# (330 s; 7: a join principal is judged 190 s after it is first seen) and print its
# INVARIANT lines: the one named must say FAILED.
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-net/src/tools/invite.rs crates/k5-net/src/tools/network.rs
       crates/k5-net/src/control.rs crates/k5-roster/src/time.rs
       crates/k5-net/src/daemon.rs crates/k5-net/tests/network_host.rs
       crates/k5-net/src/dataplane.rs crates/k5-net/src/tools/mod.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
NET="-p k5-net --test network a_test_network_is_made_by_its_tools_and_a_machine_joins_it"
SOAK="soak"
SOAK330="soak330"
LINT="lint"
n=0
# Each run is bounded: a mutation that makes a test hang is caught, not a job that eats
# its whole time. The soak is built first (unbounded), then run within SOAK_LIMIT; a
# test's run, its build included, within TEST_LIMIT. Unmutated: the 180 s soak takes
# about 3.5 minutes and the 330 s one about 6; the network test under a minute.
SOAK_LIMIT=20m
TEST_LIMIT=20m
said() { # status: a timeout (124) is a hang, which a mutation's test catches
  if [ "$1" -eq 124 ]; then echo "$1 caught (timeout)"; else echo "$1"; fi
}
# run sets RUN_ST, RUN_LOG and RUN_RAN (what a line of the log matches when a test ran)
# for mutation_saw and mutation_unmutated; its output goes to a file, not a pipe, so they
# reach the caller.
run() { # what
  local rc st
  case "$1" in
  soak | soak330)
    local secs=180
    [ "$1" = soak330 ] && secs=330
    RUN_LOG="$KEEP/soak-out.txt" RUN_RAN='^SOAK-STACK seed'
    : >"$KEEP/soak-out.txt"
    cargo test -p k5-net --locked --profile host-test --test soak_stack --no-run >"$KEEP/soak-build.txt" 2>&1 \
      || { RUN_ST=1; tail -20 "$KEEP/soak-build.txt"; echo "=== [$1] soak build failed"; return; }
    timeout "$SOAK_LIMIT" cargo test -p k5-net --locked --profile host-test --test soak_stack -- --seconds "$secs" --seed 3301 >"$KEEP/soak-out.txt" 2>"$KEEP/soak-err.txt"
    rc=$?
    RUN_ST=$rc
    st="$(said "$rc")"
    grep -E "^(INVARIANT|FIRST FAILURE|NETWORK|JOINED|LEASE checks|REMOVAL checks|SOAK-STACK)" "$KEEP/soak-out.txt" | cut -c1-300
    grep -E "panicked" -A3 "$KEEP/soak-err.txt" | head -8
    echo "=== [$1] soak exit $st"
    ;;
  lint)
    RUN_LOG="$KEEP/lint-out.txt" RUN_RAN='^-- '
    bash scripts/skipped-targets.sh k5-net >"$KEEP/lint-out.txt" 2>&1
    RUN_ST=$?
    grep -E "^(error|--|skipped)|^ *--> " "$KEEP/lint-out.txt" | head -12
    echo "=== [$1] lint exit $RUN_ST"
    ;;
  *)
    # shellcheck disable=SC2086
    RUN_LOG="$KEEP/test-out.txt" RUN_RAN=
    timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
    rc=$?
    RUN_ST=$rc
    st="$(said "$rc")"
    grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion" "$KEEP/test-out.txt" | cut -c1-240
    echo "=== [$1] test exit $st"
    ;;
  esac
}
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return ;; esac; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -6
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" >"$KEEP/said"
    sed "s/^=== \[/=== MUTATION $n: [/" "$KEEP/said"
    mutation_saw "$RUN_ST" "$RUN_LOG" "" "$RUN_RAN"
  done
  mutation_end
}
mutate "k5net add gives an address the network's configuration names (a hub's)" \
  crates/k5-net/src/tools/invite.rs '        && !named.contains(&IpAddr::V4(Ipv4Addr::from(v4)))' '' \
  "$NET"
mutate "network create takes a hub with no tunnel addresses named" \
  crates/k5-net/src/tools/network.rs '        if !out.iter().any(|(id, _)| id == &h.peer_id) {' '        if false {' \
  "$NET"
mutate "status says nothing true of a peer's roster (the node's view not read)" \
  crates/k5-net/src/control.rs '        live: d.live(),
        node: d.node_view(),
        forwarding: d.forwarding().clone(),
    }
}' '        live: d.live(),
        node: None,
        forwarding: d.forwarding().clone(),
    }
}' \
  "$NET"
mutate "a joined member is never leased (its first heartbeat sets no est)" \
  crates/k5-roster/src/time.rs '            None => self.est = Some(beat.issued),' '            None => {}' \
  "$SOAK"
mutate "a removed member's sessions are kept (the daemon ignores the node's Forget)" \
  crates/k5-net/src/daemon.rs '    fn forget(&mut self, peer: &PeerId, now_ms: u64) {
        self.observer.forget(peer, now_ms);' '    fn forget(&mut self, peer: &PeerId, now_ms: u64) {
        let _ = (peer, now_ms);' \
  "$SOAK"
mutate "a lint in a test = false target (network_host) passes the lint step" \
  crates/k5-net/tests/network_host.rs '    let ok = linux::orchestrate();' '    let planted = 7u8;
    let _ = planted.clone();
    let ok = linux::orchestrate();' \
  "$LINT"
mutate "a hub never removes a join principal's entry (its last session gone by REJECT_AFTER)" \
  crates/k5-net/src/dataplane.rs '        self.join_entries.remove(peer);
        self.join_entry_gone(peer, now_ms);' '        self.join_entries.remove(peer);
        if !self.i_am_hub() {
            self.join_entry_gone(peer, now_ms);
        }' \
  "$SOAK330"
mutate "the joiner never drops its own principal when its join is over" \
  crates/k5-net/src/dataplane.rs '        if self.by_id.contains_key(principal) {
            self.join_entries.insert(*principal);
        }
        let mut invite_id = [0u8; 8];
        invite_id.copy_from_slice(&principal[..8]);
        self.ep.remove_join(&invite_id);
        self.ep.remove_member(principal);' '' \
  "$NET" "-p k5-net --test join a_joiner_drops_its_join_principal_when_its_join_is_over"
mutate "a file outside the state directory is taken (the sandbox would hide it)" \
  crates/k5-net/src/tools/mod.rs '    if real.starts_with(&state) && real != state {' '    if true {' \
  "$NET" "-p k5-net --test join invite_issue_refuses_before_the_node_is_told"
restore
echo "=== UNMUTATED"
for t in "$NET" "-p k5-net --test join invite_issue_refuses_before_the_node_is_told" \
  "-p k5-net --test join a_joiner_drops_its_join_principal_when_its_join_is_over" "$LINT"; do
  run "$t" >"$KEEP/said"
  sed "s/^=== \[/=== UNMUTATED: [/" "$KEEP/said"
  mutation_unmutated "UNMUTATED: [$t]" "$RUN_ST" "$RUN_LOG" "" "$RUN_RAN"
done
mutation_finish
