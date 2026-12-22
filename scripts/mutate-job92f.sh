# Job 92f's mutations (relay drafts 21 and 22: §3, the list of opens, L66; EN37 (c), EN41;
# the authors' ruling on the wait of §3): a machine whose own `admit` on a relayed
# path is not yes for a peer sends no RELAY_OPEN for that pair by any case; its want is
# forgotten, the §3 wait for the pair kept; the lease's return opens only by a mark.
# Each must make every test named for it fail; unmutated they pass. Run from the
# repository root on a compute node (Linux); each file is kept aside and put back. Each
# mutation is one command in the shape scripts/check-mutations.py reads: mutate "name"
# FILE 'text there now' 'text put in', then the runs that must catch it.
# The verdicts and the exit are scripts/lib/mutations.sh's: a run whose tests did not
# build ran no test (its log has no "running N tests" line), so a build error is never
# a catch.
#   bash scripts/mutate-job92f.sh          every mutation, then unmutated
#   bash scripts/mutate-job92f.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-job92f.sh 1,3      only those (and unmutated)
#   bash scripts/mutate-job92f.sh prove    only the mutation meant to survive (a comment
#                                          changed) and its test unmutated: the summary
#                                          must say "1 survived" and the exit must be 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
M=crates/k5-net-relay/src/member.rs
D=crates/k5-net/src/dataplane.rs
FILES=("$M" "$D")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
# The member by itself: its guards with the want still held, and forget_wants.
GUARDS="-p k5-net-relay --test relay draft22_no_open_by_any_case_for_a_peer_the_view_refuses"
FORGET="-p k5-net-relay --test relay draft22_forget_wants_erases_the_request_and_keeps_the_wait"
# The reference's records on a real hub and two real members.
EN41R="-p k5-net-relay --test vectors en41_replayed_a_peer_whose_relayed_lease_is_out_asks_for_nothing"
EN37R="-p k5-net-relay --test vectors en37_c_replayed_a_machine_suspended_itself_opens_nothing_behind_the_door"
# Through three daemons.
EN41AC="-p k5-net --test relay en41_a_c_a_peer_whose_relayed_lease_is_out_asks_for_nothing_then_opens_at_its_need"
EN41B="-p k5-net --test relay en41_b_a_session_with_the_hub_after_a_gap_opens_nothing_for_a_peer_whose_lease_is_out"
INFLIGHT="-p k5-net --test relay en41_an_open_in_flight_is_not_resent_after_the_lease_goes_out_and_its_grant_is_marked"
OLDGAP="-p k5-net --test relay en41_an_old_want_opens_nothing_on_a_session_after_a_gap_while_the_lease_is_out"
OLDBACK="-p k5-net --test relay en41_the_lease_back_with_an_old_want_and_no_mark_opens_nothing_until_the_next_need"
WAIT="-p k5-net --test relay draft22_a_wait_after_a_refusal_outlives_the_lease_going_out_and_back"
EN37C="-p k5-net --test relay en37_c_a_machine_suspended_itself_opens_nothing_and_opens_at_its_need_after"
n=0
# Each run is bounded, its build included: a mutation that makes a test hang is caught,
# not a job that eats its whole time.
TEST_LIMIT=20m
said() { # status: a timeout (124) is a hang, which a mutation's test catches
  if [ "$1" -eq 124 ]; then echo "$1 caught (timeout)"; else echo "$1"; fi
}
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$(said "$rc")"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [$1] test exit $st"
  return "$rc"
}
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ "$ONLY" = prove ]; then [ "$name" = "$PROVE" ] || return 0
  elif [ "$name" = "$PROVE" ]; then return 0
  elif [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return 0 ;; esac
  fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -16
  local t rc
  # Each test named for it must catch it.
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
    rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ]; then echo "=== MUTATION $n: NOT CAUGHT by [$t]"; fi
    mutation_saw "$rc" "$KEEP/test-out.txt"
  done
  mutation_end
}
unmutated() { # test
  run "$1" | sed "s/^=== \[/=== UNMUTATED: [/"
  local rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$KEEP/test-out.txt"
}
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate "the want kept when the admit on a relayed path stops being yes" \
  "$M" '        self.wants.retain(|(_, p), _| view.relayed_ok(p));' '        let _ = view;' \
  "$FORGET" "$INFLIGHT" "$OLDBACK"
mutate "the timers resend and re-open whatever the view" \
  "$M" '            if !view.relayed_ok(&peer) {
                continue;
            }
            if let Some((req, sent, n)) = w.req {' '            let _ = view;
            if let Some((req, sent, n)) = w.req {' \
  "$GUARDS"
mutate "a session with the hub after a gap opens whatever the view" \
  "$M" '.filter(|((h, p), _)| h == hub && view.relayed_ok(p))' '.filter(|((h, _), _)| h == hub)' \
  "$GUARDS"
mutate "the lease's step opens an old want with no mark" \
  "$M" '        for (hub, peer) in back {
            let key = (hub, peer);' '        back.extend(
            self.wants
                .iter()
                .filter(|(k, w)| w.req.is_none() && !self.sets.contains_key(*k))
                .map(|(k, _)| *k),
        );
        for (hub, peer) in back {
            let key = (hub, peer);' \
  "$FORGET"
mutate "the need after the return held back: a request in flight counted as refused when forgotten" \
  "$M" '        self.wants.retain(|(_, p), _| view.relayed_ok(p));' '        let stopped: Vec<((PeerId, PeerId), u64)> = self
            .wants
            .iter()
            .filter(|((_, p), _)| !view.relayed_ok(p))
            .filter_map(|(k, w)| w.req.map(|r| (*k, r.1)))
            .collect();
        for (k, sent) in stopped {
            self.waits.entry(k).or_default().start(sent);
        }
        self.wants.retain(|(_, p), _| view.relayed_ok(p));' \
  "$FORGET" "$OLDBACK"
mutate "lanes agreed open whatever the view" \
  "$M" '        if !view.relayed_ok(peer) {
            return Vec::new();
        }
        let lanes = lanes.min(MAX_LANES as u8);' '        let _ = view;
        let lanes = lanes.min(MAX_LANES as u8);' \
  "$GUARDS"
mutate "the wait erased with the want" \
  "$M" '        self.wants.retain(|(_, p), _| view.relayed_ok(p));' '        self.wants.retain(|(_, p), _| view.relayed_ok(p));
        self.waits.retain(|(_, p), _| view.relayed_ok(p));' \
  "$FORGET" "$WAIT"
mutate "no mark on the close of a grant for the lease alone" \
  "$M" '                    if sz >= size::MIN_GRANTED && view.lease_out_only(&peer) {' '                    if false && sz >= size::MIN_GRANTED && view.lease_out_only(&peer) {' \
  "$INFLIGHT" "$EN37C" "$EN37R"
mutate "the daemon's recheck forgets no want" \
  "$D" '            member.forget_wants(&view);' '            // (no want forgotten)' \
  "$INFLIGHT" "$OLDBACK"
mutate "a comment worded otherwise (meant to survive)" \
  "$M" '    /// This machine no longer needs that path.' '    /// This machine no longer needs this path.' \
  "$GUARDS"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "$GUARDS"
else
  for t in "$GUARDS" "$FORGET" "$EN41R" "$EN37R" "$EN41AC" "$EN41B" "$INFLIGHT" "$OLDGAP" "$OLDBACK" "$WAIT" "$EN37C"; do
    unmutated "$t"
  done
fi
mutation_finish
