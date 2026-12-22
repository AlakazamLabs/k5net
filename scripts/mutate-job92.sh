# Job 92's mutations (paths draft 24, PN55; relay draft 14, EN35 and EN36; job 92c: the
# envelope guard, relay drafts 16 and 17, EN35 c and d; job 92d: relay draft 18, EN37
# and EN38, relay drafts 19 and 20, EN39 and EN40): one for each harm its tests guard
# against.
# Each must make its test fail; unmutated they pass. Run from the repository root on a
# compute node (Linux); each file is kept aside and put back. Each mutation is one
# command in the shape scripts/check-mutations.py reads: mutate "name" FILE 'text there
# now' 'text put in', then the runs that must catch it.
#   bash scripts/mutate-job92.sh          every mutation, then unmutated
#   bash scripts/mutate-job92.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-job92.sh 1,3      only those (and unmutated)
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-net/src/dataplane.rs crates/k5-net/src/paths.rs crates/k5-net-relay/src/member.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
# Both tests of an IP packet that arrives where the lease is out: PN55's and the
# earlier one (their names both hold "lease_is_out").
LEASE="-p k5-net --features dev-static-peers --test dataplane lease_is_out"
# Relay draft 14: the reference's records replayed, the member's rules, and EN35 (a)
# through three daemons.
VEC35="-p k5-net-relay --test vectors en35_the_peer_that_did_not_keep_a_grant_opens_when_its_lease_is_back"
VEC36="-p k5-net-relay --test vectors en36_the_open_after_a_gap_is_held_by_no_wait_and_ends_none"
UNIT35="-p k5-net-relay --test relay en35_a_grant_closed_for_the_lease_alone_is_opened_when_the_lease_is_back"
UNIT36="-p k5-net-relay --test relay en36_the_open_after_a_gap_goes_whatever_wait_and_ends_none"
DAEMON35="-p k5-net --test relay en35_the_peer_whose_lease_was_out_opens_when_it_is_back_and_ends_the_askers_wait"
# Job 92c: the envelope guard through three daemons; relay drafts 16 and 17 (EN35 c and d)
# replayed from the reference's records, at one member, and through three daemons; a
# mark gone with this machine's own suspension.
# The guard's test uses a hook behind the feature dev-relay-hooks (job 92d).
GUARD="-p k5-net --features dev-relay-hooks --test relay an_envelope_under_a_name_the_path_table_does_not_hold_is_dropped_not_judged_direct"
VEC35CD="-p k5-net-relay --test vectors en35_c_d_a_change_of_the_rules_forgets_no_mark_and_the_leases_step_forgets_them"
UNIT16="-p k5-net-relay --test relay draft16_a_mark_outlives_the_rules_and_goes_in_the_leases_step_either_way"
DAEMON35CD="-p k5-net --test relay en35_c_d_through_three_daemons_a_change_of_the_rules_forgets_no_mark"
SUSP="-p k5-net --test relay en35_a_mark_goes_when_this_machine_itself_is_suspended"
# Job 92d, relay draft 18: EN38 (a) and (b) with hand-made grants through three daemons;
# EN37 (a) and (b) through three daemons, and at one member.
EN38A="-p k5-net --test relay en38_a_a_new_set_with_the_same_send_ids_and_new_recv_ids_makes_new_paths"
EN38B="-p k5-net --test relay en38_b_a_new_set_with_new_send_ids_and_the_same_recv_ids_makes_new_paths"
EN37A="-p k5-net --test relay en37_a_a_machine_suspended_itself_erases_its_sets_and_sends_no_relay_close"
EN37B="-p k5-net --test relay en37_b_a_grant_that_reaches_a_machine_suspended_itself_is_answered_with_nothing"
UNIT37="-p k5-net-relay --test relay en37_behind_the_door_a_member_erases_every_set_and_answers_nothing"
# Job 92d, fix rounds: EN38 per lane, a lane more, the cookie and the mark; relay draft 19
# (EN39 a, b, c) and draft 20 (EN40) through three daemons; relay draft 18's records
# (EN37, EN38) replayed at the members.
EN38MORE="-p k5-net --test relay en38_a_set_replaced_by_one_with_a_lane_more_gives_the_new_lane_a_path"
EN38COOKIE="-p k5-net --test relay en38_b_the_new_send_name_uses_no_cookie_of_the_old"
EN38MARK="-p k5-net --test relay en38_b_the_new_send_name_uses_no_small_path_mark_of_the_old"
EN39A="-p k5-net --test relay en39_a_a_grant_that_repeats_both_ids_keeps_the_path_validated_at_every_step"
EN39B="-p k5-net --test relay en39_b_two_lanes_are_judged_one_by_one"
EN39C="-p k5-net --test relay en39_c_a_lane_given_the_other_lanes_ids_gets_a_new_path"
EN40A="-p k5-net --test relay en40_a_a_new_path_under_the_old_name_has_no_mark_and_the_cookie"
EN40B="-p k5-net --test relay en40_b_a_new_small_path_under_the_old_name_has_the_mark_again_and_the_cookie"
EN40C="-p k5-net --test relay en40_c_lane_1_under_the_old_name_has_no_mark"
EN40STEP="-p k5-net --test relay en40_the_mark_is_forgotten_in_the_step_its_path_is_removed"
VEC37="-p k5-net-relay --test vectors en37_replayed_a_machine_behind_the_door_sends_nothing_and_keeps_nothing"
VEC38="-p k5-net-relay --test vectors en38_replayed_a_lane_is_kept_only_on_both_ids"
EN38REC="-p k5-net --test relay en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark"
ALWAYS="-p k5-net --test relay a_relayed_handshake_is_always_fragmented_so_a_shrunk_leg_still_gets_a_session"
# EN40 (c)'s cookie: an INIT under S's name, which is no longer the handshake target, goes
# whole (no mark under it) through the hook (feature dev-relay-hooks).
EN40CCOOKIE="-p k5-net --features dev-relay-hooks --test relay en40_c_lane_1_under_the_old_name_keeps_the_cookie"
n=0
# The script's own exit is scripts/lib/mutations.sh's: 1 if a mutation was not applied,
# a run (mutated or not) ran no test, a test named for a mutation passed under it, or an
# unmutated run failed; else 0. Each verdict is printed as it comes and the script goes on.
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
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return ;; esac; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -12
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
mutate "IP on a direct path taken with the lease out (the lane's handles)" \
  crates/k5-net/src/dataplane.rs 'if q.leases.load(Ordering::Acquire) & LEASE_DIRECT == 0 {' 'if false {' \
  "$LEASE"
mutate "IP on a direct path taken with the lease out (the shared part)" \
  crates/k5-net/src/dataplane.rs '        if !self.paths.data_in(&peer, local, from) {' '        if false {' \
  "$LEASE"
mutate "the lane judges a direct packet by the relayed lease" \
  crates/k5-net/src/dataplane.rs 'if q.leases.load(Ordering::Acquire) & LEASE_DIRECT == 0 {' 'if q.leases.load(Ordering::Acquire) & LEASE_RELAYED == 0 {' \
  "$LEASE"
mutate "IP dropped for the lease before it is recorded on its path (not alive, not in the reports)" \
  crates/k5-net/src/dataplane.rs '        let (mut sealer, paths, wires) = self.sealer();
        // Authenticated, whatever the checks below say of its content (§4).' '        if !self.paths.data_in(&peer, local, from) {
            self.stats.data_no_lease += 1;
            return;
        }
        let (mut sealer, paths, wires) = self.sealer();
        // Authenticated, whatever the checks below say of its content (§4).' \
  "$LEASE"
mutate "EN35: no open when the lease is back (the marked pair is forgotten, never opened)" \
  crates/k5-net-relay/src/member.rs '            if view.relayed_ok(peer) {
                back.push((*hub, *peer));
            }
            false' '            if view.relayed_ok(peer) {
            }
            false' \
  "$VEC35" "$UNIT35" "$DAEMON35"
mutate "EN35: the other side's wait not ended by the grant" \
  crates/k5-net-relay/src/member.rs '                // doubling does not start again until a set has stood 10 seconds.
                self.end_wait(key);' '                // doubling does not start again until a set has stood 10 seconds.' \
  "$VEC35"
mutate "EN36: the gap's open held by the wait" \
  crates/k5-net-relay/src/member.rs '            .filter(|((h, p), _)| h == hub && view.relayed_ok(p))' '            .filter(|((h, p), _)| {
                h == hub
                    && view.relayed_ok(p)
                    && self
                        .waits
                        .get(&(*h, *p))
                        .and_then(|x| x.not_before)
                        .is_none_or(|t| now_ms >= t)
            })' \
  "$VEC36" "$UNIT36"
mutate "EN36: the refusal after the gap's open not doubling (the open starts the doubling again)" \
  crates/k5-net-relay/src/member.rs '        for p in peers {
            out.push(self.open(*hub, p, now_ms));
        }' '        for p in peers {
            if let Some(x) = self.waits.get_mut(&(*hub, p)) {
                x.next = None;
            }
            out.push(self.open(*hub, p, now_ms));
        }' \
  "$VEC36" "$UNIT36"
mutate "job 92c: the envelope guard removed (a name the path table does not hold judged as direct)" \
  crates/k5-net/src/dataplane.rs '        if !self.paths.holds_relayed(rname) {' '        if false {' \
  "$GUARD"
mutate "draft 16: the open sent whatever the rules (EN35 d)" \
  crates/k5-net-relay/src/member.rs '            if view.relayed_ok(peer) {
                back.push((*hub, *peer));
            }
            false' '            back.push((*hub, *peer));
            false' \
  "$VEC35CD" "$UNIT16" "$DAEMON35CD"
mutate "draft 16: a change of the rules forgets the marks (EN35 c)" \
  crates/k5-net-relay/src/member.rs '            if !view.relayed_lease(peer) {
                return true;
            }' '            if !view.relayed_lease(peer) {
                return view.lease_out_only(peer);
            }' \
  "$VEC35CD" "$UNIT16" "$DAEMON35CD"
mutate "draft 16: the marks kept when no open is sent in the lease's step (EN35 d)" \
  crates/k5-net-relay/src/member.rs '                back.push((*hub, *peer));
            }
            false' '                back.push((*hub, *peer));
                return false;
            }
            true' \
  "$VEC35CD" "$UNIT16" "$DAEMON35CD"
mutate "draft 16 in the daemon: admit read from the peers the data loop holds (a Forget the rules made forgets the marks)" \
  crates/k5-net/src/dataplane.rs '        !self.suspended
            && self.policy.member(peer).is_some_and(|m| !m.suspended)' '        !self.suspended
            && crate::relay::admitted_member(self.known, peer)
            && self.policy.member(peer).is_some_and(|m| !m.suspended)' \
  "$DAEMON35CD"
mutate "draft 16 in the daemon: this machine's own suspension not read as admit no" \
  crates/k5-net/src/dataplane.rs '        c.relay.suspended = on;' '' \
  "$SUSP"
mutate "EN38: a lane's path kept when its send id alone is the same (job 92d)" \
  crates/k5-net/src/dataplane.rs '            let same = self.relay_names(hub, peer, *lane).is_some_and(|(s, r)| {
                paths::relay_name(&s) == *send && paths::relay_name(&r) == *recv
            });' '            let same = self.relay_names(hub, peer, *lane).is_some_and(|(s, _)| {
                paths::relay_name(&s) == *send
            });' \
  "$EN38A" "$EN38REC"
mutate "EN37: RELAY_CLOSE sent on self-suspension" \
  crates/k5-net/src/dataplane.rs '            member.set_behind(*suspended);' '            if *suspended {
                for (h, p) in member.pairs() {
                    out.extend(member.close(&h, &p));
                }
            }
            member.set_behind(*suspended);' \
  "$EN37A"
mutate "EN37: the sets kept on self-suspension" \
  crates/k5-net-relay/src/member.rs '        self.sets.clear();
        self.inbound.clear();
        self.names.clear();' '' \
  "$UNIT37" "$EN37A" "$VEC37"
mutate "EN37: the marks kept on self-suspension" \
  crates/k5-net-relay/src/member.rs '        self.marks.clear();' '' \
  "$UNIT37"
mutate "EN37: an arriving grant closed or answered behind the door" \
  crates/k5-net-relay/src/member.rs '            self.counters.behind_dropped += 1;
            return (Change::None, Vec::new());' '            self.counters.behind_dropped += 1;' \
  "$UNIT37" "$VEC37"
mutate "EN37: an open sent behind the door" \
  crates/k5-net-relay/src/member.rs '        if self.behind {
            return Vec::new();
        }' '' \
  "$UNIT37"
mutate "EN38: the whole pair's paths made again for one changed lane" \
  crates/k5-net/src/dataplane.rs '            if !same && !down.contains(&(*peer, *hub, *lane)) {
                down.push((*peer, *hub, *lane));
            }' '            if !same {
                for r in &have {
                    if r.0 == *hub && r.1 == *peer && !down.contains(&(*peer, *hub, r.2)) {
                        down.push((*peer, *hub, r.2));
                    }
                }
            }' \
  "$EN39B"
mutate "EN38: a lane the old set had not gets no path (a set of more lanes)" \
  crates/k5-net/src/dataplane.rs '                if have.iter().any(|r| r.0 == hub && r.1 == peer && r.2 == l)
                    && !down.contains(&(peer, hub, l))
                {' '                if !down.contains(&(peer, hub, l)) {' \
  "$EN38MORE"
mutate "EN39 (a): a replaced set's paths all made again, whatever their ids" \
  crates/k5-net/src/dataplane.rs '        self.relay_sync_paths(now_ms);
        match change {' '        if let RelayChange::Stored {
            hub,
            peer,
            replaced: true,
            ..
        } = change
        {
            let (mut sealer, paths, wires) = self.sealer();
            paths.relay_down(peer, hub, now_ms, &mut sealer, wires);
            self.take_wires(now_ms);
        }
        self.relay_sync_paths(now_ms);
        match change {' \
  "$EN39A" "$EN39B"
mutate "EN39 (a): a RELAY_CLOSE for the set before obeyed" \
  crates/k5-net-relay/src/member.rs '                    .is_none_or(|h| h.set_no != set_no)' '                    .is_none()' \
  "$EN39A"
mutate "EN39 (c): a lane matched against every lane of the new set (a path moves between lanes)" \
  crates/k5-net/src/dataplane.rs '            let same = self.relay_names(hub, peer, *lane).is_some_and(|(s, r)| {
                paths::relay_name(&s) == *send && paths::relay_name(&r) == *recv
            });' '            let same = (0..4u8).any(|l| {
                self.relay_names(hub, peer, l).is_some_and(|(s, r)| {
                    paths::relay_name(&s) == *send && paths::relay_name(&r) == *recv
                })
            });' \
  "$EN39C"
# Since relay §5's always-small sentence, the mark is set again in the same step for a
# new path the handshake target names (`check_targets`): forgetting the old path's mark is
# seen where no target names the removed path's name (EN40's "in the same step").
mutate "EN40: the mark kept after its path is removed" \
  crates/k5-net/src/paths.rs '        if e.small.is_some_and(|(_, _, a)| a == send) {
            e.small = None;
        }
        out.push(Wire::SmallPath {
            peer: *peer,
            addr: send,
            small: false,
        });' '        let _ = (e, send, out);' \
  "$EN40STEP"
mutate "relay §5: a relayed target marked small by its size, not always" \
  crates/k5-net/src/paths.rs '        if self.relays.iter().any(|r| r.peer == *peer && r.send == to) {
            return true;
        }' '        if let Some(r) = self.relays.iter().find(|r| r.peer == *peer && r.send == to) {
            let via = Via::Relayed(r.id);
            return self
                .pm
                .paths(peer, 0)
                .iter()
                .filter(|v| v.via == via)
                .map(|v| v.size)
                .max()
                .is_none_or(crate::inner::small_path);
        }' \
  "$EN40A" "$ALWAYS"
mutate "EN40 (b): the new path's mark not set in the grant's step" \
  crates/k5-net/src/paths.rs '            if marked || !self.target_small(&peer, to) {' '            if true {' \
  "$EN40B"
mutate "EN40: K5P not told in the step the path goes (its mark left to lapse later)" \
  crates/k5-net/src/paths.rs '        out.push(Wire::SmallPath {
            peer: *peer,
            addr: send,
            small: false,
        });' '' \
  "$EN40CCOOKIE"
restore
echo "=== UNMUTATED"
for t in "$LEASE" "$VEC35" "$VEC36" "$UNIT35" "$UNIT36" "$DAEMON35" "$GUARD" "$VEC35CD" "$UNIT16" "$DAEMON35CD" "$SUSP" "$EN38A" "$EN38B" "$EN37A" "$EN37B" "$UNIT37" \
  "$EN38MORE" "$EN38COOKIE" "$EN38MARK" "$EN39A" "$EN39B" "$EN39C" "$EN40A" "$EN40B" "$EN40C" "$EN40STEP" "$VEC37" "$VEC38" "$EN38REC" "$ALWAYS" "$EN40CCOOKIE"; do
  run "$t" | sed "s/^=== \[/=== UNMUTATED: [/"
  rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$t]" "$rc" "$KEEP/test-out.txt"
done
mutation_finish
