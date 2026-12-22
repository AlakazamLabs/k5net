# Job 72f: the survivors of job 72d (node_send acting on the events of its output, the
# path manager told of the promotion; the lanes' epoch at Promoted is gone: it moved at
# the session's Established, and the mutation here is that one), paths
# draft 23 (a control-only table holds no relayed path) and the promotion counters, and
# N84's daemon half (a session's kind follows both leases). Each mutation must make a
# test fail; unmutated they pass. The files are changed in this job's copy only and put
# back. The relay tests run with the feature dev-owed-events (the hook node_send's test
# needs; the others are the same with it).
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
M=crates/k5-net-path/src/manager.rs
E=crates/k5-p/src/endpoint.rs
cp "$D" "$KEEP/dataplane.rs" && cp "$M" "$KEEP/manager.rs" && cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/dataplane.rs" "$D" && cp "$KEEP/manager.rs" "$M" && cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-net --features dev-owed-events --no-fail-fast --test relay -- a_session_made_while_the_lease_is_out_is_normal_when_it_returns a_restricted_session_held_at_the_promotion_is_erased_by_it node_send_acts_on_the_promotion_its_output_carries n84_a_sessions_kind_follows_both_leases_not_the_paths >"$KEEP/out1" 2>&1
  st=$?
  cargo test --locked -p k5-net-path --no-fail-fast --test promotion >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" -A1 "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st and $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
restore
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutate "node_send drops the events its output carries" $D '        // Anything else the call gave (an event that rode on it) is acted on.
        self.take_output(&mut out, None, now_ms);' '        out.clear();'
mutate "the lanes keep their handles at the control-only session's Established (no epoch)" $D '                    maybe_ready = true;
                    if let Some(&k) = self.by_id.get(&peer) {
                        self.peers[k].epoch += 1;
                    }' '                    maybe_ready = true;'
mutate "draft 69: the path manager is not told of the promotion" $D '                    paths.session_promoted(peer, session, lanes, now_ms, &mut sealer, wires);' '                    let _ = (&mut sealer, paths, wires, session, lanes);'
mutate "K5P §8.5: a promotion erases no restricted session" $E '        // §8.5: a normal session with the peer has become Established here.
        if Slot::RESTRICTED' '        // §8.5: a normal session with the peer has become Established here.
        if false && Slot::RESTRICTED'
mutate "N84: the kind taken from the direct lease alone" $D '        m.lease_out = !data.direct && !data.relayed;' '        m.lease_out = !data.direct;'
mutate "paths draft 23: a relayed path in a control-only table" $M '                .is_some_and(|x| x.kind == SessionKind::ControlOnly)
        {
            return;' '                .is_some_and(|x| x.kind == SessionKind::Normal)
        {
            return;'
mutate "no count of the tables taken" $M '            self.counters.tables_promoted += 1;' ''
mutate "no count of the paths moved in" $M '                        q.pair.paths.push(p);
                        self.counters.paths_promoted += 1;' '                        q.pair.paths.push(p);'
restore
mutation_finish
