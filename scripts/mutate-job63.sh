# Job 63's mutations: one for each thing the daemon follow-up (part 2) built or proves
# through real daemons. Each must make its tests fail; unmutated they pass. The job's
# git directory is read-only: each file is kept aside and put back.
#   bash scripts/mutate-job63.sh            every mutation, then the unmutated run
#   bash scripts/mutate-job63.sh 3          only mutation 3 (and the unmutated run)
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-net/src/control.rs crates/k5-net/src/policy/mod.rs crates/k5-net/src/dataplane.rs
       crates/k5-net-ctl/src/cli.rs crates/k5-node/src/node.rs crates/k5-node/src/node/joiner.rs
       crates/k5-net-io/src/linux/sys.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
JOIN1="--test join an_issuer_and_a_joiner_compare_codes_and_the_joiner_becomes_a_member"
JOIN2="--test join a_lost_hello_is_resent_a_silent_join_stops_and_a_join_cut_after_done_goes_on"
QNET38="--test real_node an_ended_invite_takes_no_new_join_handshake_and_keeps_its_session"
POLICY="--test policy a_suspended_or_removed_members_entries_go"
n=0
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ -n "$ONLY" ] && [ "$ONLY" != "$n" ]; then return; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -6
  mutation_begin "$name" every
  for t in "$@"; do
    # shellcheck disable=SC2086
    cargo test --locked $t -- --test-threads 1 >"$KEEP/out" 2>&1
    st=$?
    grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^thread .* panicked" "$KEEP/out" | cut -c1-240
    echo "=== MUTATION $n: $name: [$t] test exit $st"
    mutation_saw "$st" "$KEEP/out"
  done
  mutation_end
}
# Each test set is "-p <crate> <cargo test args>".
mutate "the second yes is dropped: a body the guard does not hold is co-signed at the console" \
  crates/k5-net/src/control.rs '                hub_guard: req.param == 1,' '                hub_guard: false,' \
  "-p k5-net $JOIN1"
mutate "a suspended member's packets pass (the policy ignores suspended)" \
  crates/k5-net/src/policy/mod.rs '                        suspended: m.suspended,' '                        suspended: false,' \
  "-p k5-net $POLICY"
mutate "step 8's hub is tried once by hand, off K5P's schedule" \
  crates/k5-net/src/dataplane.rs '        self.node_counts.tries_as_member += 1;
        let _ = self.connect(hub, now_ms);' '        self.node_counts.tries_as_member += 1;
        let _ = self.connect_by_hand(hub, now_ms);' \
  "-p k5-net $JOIN1"
mutate "a join line given as an argument is taken" \
  crates/k5-net-ctl/src/cli.rs '            return Err(JOIN_LINE_REFUSED.into());' '            r.body = Body::Bytes(x.as_bytes().to_vec());' \
  "-p k5-net-ctl joining_commands_parse_into_their_requests" "-p k5-net $JOIN1"
mutate "the lost J_HELLO is never resent: the node asks for no time for a join" \
  crates/k5-node/src/node.rs '        let join = self.join_wants_time().then_some((secs + 1) * 1000);' '        let join: Option<u64> = None;' \
  "-p k5-net $JOIN2"
mutate "an invite that ends with its session up still takes join handshakes" \
  crates/k5-net/src/dataplane.rs '            if c.ep.end_invite(invite_id) {' '            if true {' \
  "-p k5-net $QNET38"
mutate "a join session that ends after J_DONE begins no wait (control draft 91)" \
  crates/k5-node/src/node/joiner.rs '                    Some(JoinStage::Done(_)) => {' '                    Some(JoinStage::Failed(_)) => {' \
  "-p k5-net $JOIN2"
mutate "a signal during the hidden read leaves the echo off (Linux)" \
  crates/k5-net-io/src/linux/sys.rs '        unsafe { libc::tcsetattr(fd, libc::TCSANOW, (*HIDDEN_SAVED.0.get()).as_ptr()) };' '        let _ = fd;' \
  "-p k5-net-io a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process"
restore
echo "=== UNMUTATED"
for t in "-p k5-net $JOIN1" "-p k5-net $JOIN2" "-p k5-net $QNET38" "-p k5-net $POLICY" "-p k5-net-ctl joining_commands_parse_into_their_requests" "-p k5-net-io a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process"; do
  # shellcheck disable=SC2086
  cargo test --locked $t -- --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at" "$KEEP/out" | cut -c1-240
  echo "=== UNMUTATED: [$t] test exit $st"
  mutation_unmutated "UNMUTATED: [$t]" "$st" "$KEEP/out"
done
mutation_finish
