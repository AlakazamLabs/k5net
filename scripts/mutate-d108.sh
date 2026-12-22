# Each mutation of control draft 108 in k5-roster and k5-node must make a named test
# fail; unmutated they pass. Two rules: the direct-path lease is the pair's, the smaller
# of the two roles' (section 6.3 rule 4; row CN173); and a pass at its holder is judged
# before it is held and opens the holder's own side (section 10; row CN174).
# And draft 109's rule for a holder's start: it counts 60 seconds against every pass it
# holds and saves the sum before anything is presented or open (rows CN174 (e), CN175).
# The job's git directory is read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
A=crates/k5-roster/src/admit.rs
R=crates/k5-roster/src/reroot.rs
O=crates/k5-roster/src/notice.rs
N=crates/k5-node/src/node.rs
KEEP=$(mktemp -d)
cp "$A" "$KEEP/admit.rs" && cp "$R" "$KEEP/reroot.rs" && cp "$O" "$KEEP/notice.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/admit.rs" "$A" && cp "$KEEP/reroot.rs" "$R" && cp "$KEEP/notice.rs" "$O" && cp "$KEEP/node.rs" "$N"; }
NAMES='the_pairs_lease_is_the_smaller_of_the_two_roles|cn173_both_ends_of_a_pair_lose_the_direct_lease_together|a_machine_admits_from_its_state_its_clock_and_its_notices|cn173_a_node_of_the_shorter_role_loses_its_direct_lease_when_its_peer_does|cn174_a_pass_at_its_holder_opens_the_holders_side|cn174_a_pass_its_holder_refuses_is_neither_held_nor_presented|cn174_nothing_is_presented_and_no_side_is_open_before_the_starts_sum_is_on_the_disk|cn175_a_crash_loop_uses_a_pass_up_and_never_stretches_it|cn175_a_start_that_uses_a_pass_up_deletes_it_before_anything_is_presented|a_pass_in_a_file_is_taken_by_its_holder_only_and_a_re_root_drops_it|cn161_a_holder_presents_its_pass_to_its_targets_once_a_session_and_keeps_it_for_its_seconds|node_pass_holder_line_for_line_on_four_real_nodes'
run() {
  cargo test --locked -p k5-roster --test admit --no-fail-fast >"$KEEP/roster" 2>&1
  st1=$?
  grep -E "^test ($NAMES) .* (ok|FAILED)$|^test result|^test .* FAILED$" "$KEEP/roster" | cut -c1-200
  echo "=== $1: roster test exit $st1"
  cargo test --locked -p k5-node --test holder --test holderrec --no-fail-fast >"$KEEP/node" 2>&1
  st2=$?
  grep -E "^test ($NAMES) .* (ok|FAILED)$|^test result|^test .* FAILED$" "$KEEP/node" | cut -c1-200
  echo "=== $1: node test exit $st2"
}
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -6
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st1" "$KEEP/roster"
  mutation_saw "$st2" "$KEEP/node"
  mutation_end
}
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, roster" "$st1" "$KEEP/roster"
mutation_unmutated "UNMUTATED, node" "$st2" "$KEEP/node"
mutate "the lease is the peer's role alone, as before draft 108" "$A" '    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))' '    Some(peers)'
mutate "the lease is the larger of the two roles" "$A" '    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))' '    Some(own.and_then(of).map_or(peers, |mine| peers.max(mine)))'
mutate "the lease is the machine's own role alone" "$A" '    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))' '    Some(own.and_then(of).map_or(peers, |mine| mine))'
mutate "the node asks the roster as nobody" "$N" '            .admissions(&self.me)' '            .admissions(&[0; 16])'
mutate "holding a pass does not open the holder's side" "$R" '            passed: self.notices.passed().contains(peer) || self.own_targets().contains(peer),' '            passed: self.notices.passed().contains(peer),'
mutate "the holder takes a pass it refused" "$R" '            .take_as_holder(p, &view, &|id| log.on_chain(id), &pass)
            .map_err(PassNotTaken::Refused)?;' '            .take_as_holder(p, &view, &|id| log.on_chain(id), &pass)
            .map_err(PassNotTaken::Refused)
            .ok();'
mutate "step 8 is not judged at the holder" "$O" '        if seen || self.pass_ids.len() >= MAX_PASS_IDS {
            return Err(Why::Seen);' '        if false && (seen || self.pass_ids.len() >= MAX_PASS_IDS) {
            return Err(Why::Seen);'
mutate "the id of a pass the holder takes is not saved" "$O" '        self.pass_ids.push(own);
        Ok(())' '        Ok(())'
mutate "step 2 is not judged at the holder" "$O" '        if head_epoch.is_none() {' '        if false && head_epoch.is_none() {'
mutate "step 3 is not judged at the holder" "$O" '        if !two_tokens {' '        if false && !two_tokens {'
mutate "step 4 is not judged at the holder" "$O" '        if !member || out {' '        if false && (!member || out) {'
mutate "a suspended holder takes a pass" "$O" '        let out = self.suspended().contains(&me) || view.carried.contains(&me);' '        let out = view.carried.contains(&me);'
mutate "step 6 is not judged at the holder" "$O" '        if !epoch_is_mine {' '        if false && !epoch_is_mine {'
mutate "an old pass is taken by its holder" "$O" '        if !names_chain || !signed || too_old {' '        if !names_chain || !signed {'
mutate "a pass at the edge of its age is refused by its holder" "$O" '        let too_old = view
            .top
            .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE) < top);' '        let too_old = view
            .top
            .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE) <= top);'
mutate "a refusal by the holder is not counted" "$N" '                self.counts.own_passes_refused += 1;
                match why {' '                self.counts.own_passes_refused += 0;
                match why {'
mutate "a file refused for the 16, or of a pass held, is not counted" "$N" '                self.counts.own_passes_refused += 1;
                if matches!(why, PassNotTaken::Held) {' '                self.counts.own_passes_refused += 0;
                if matches!(why, PassNotTaken::Held) {'
mutate "a file refused for the 16 does not name step 8" "$N" '                    "refused at step 8: this machine holds 16 passes of its own"' '                    "not taken: this machine holds 16 passes of its own"'
mutate "a start counts nothing against a pass" "$R" '            let ran = own.ran.saturating_add(OWN_START_CHARGE);' '            let ran = own.ran;'
mutate "a start counts 59 seconds against a pass" "$R" 'pub const OWN_START_CHARGE: u64 = 60;' 'pub const OWN_START_CHARGE: u64 = 59;'
mutate "a pass the start uses up is kept" "$R" '                Ok(pass) if ran < u64::from(pass.dur) => own_passes.push(OwnPass {' '                Ok(pass) if ran < u64::from(pass.dur) || true => own_passes.push(OwnPass {'
mutate "a pass is used before the sum of the start is on the disk" "$R" '            own_unsaved: !saved.own_passes.is_empty(),' '            own_unsaved: false,'
mutate "the sum of the start is not saved" "$N" '        self.charge_waits = Some(WriteId(0));
        self.write_state(p, out);' '        machine.own_charge_saved();
        let _ = (p, &out);'
mutate "a pass the start uses up is not counted as gone" "$N" '        self.counts.own_passes_gone += machine.take_own_gone().len() as u64;' '        self.counts.own_passes_gone += 0 * machine.take_own_gone().len() as u64;'
mutate "the side is not opened when the sum lands" "$N" '                machine.own_charge_saved();
            }
            self.refresh(out);
            self.present_passes(out);' '                machine.own_charge_saved();
            }
            self.present_passes(out);'
mutate "the pass is not presented when the sum lands" "$N" '                machine.own_charge_saved();
            }
            self.refresh(out);
            self.present_passes(out);' '                machine.own_charge_saved();
            }
            self.refresh(out);'
restore || exit 9
echo "=== RESTORED"
run "RESTORED"
mutation_unmutated "RESTORED, roster" "$st1" "$KEEP/roster"
mutation_unmutated "RESTORED, node" "$st2" "$KEEP/node"
mutation_finish
