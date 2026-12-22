# K5P draft 103 in k5-p: a restricted session that is the machine's only session with its
# peer is erased 15 s after a non-empty packet sent on it that nothing answered (§8.5,
# by §5's DEAD_AFTER). Each mutation must make a test fail; unmutated they pass. The
# files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
H=crates/k5-p/src/handle.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$H" "$KEEP/handle.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/handle.rs" "$H" || exit 9; }
T1=a_restricted_session_alone_is_erased_at_restricted_after_not_reject_after
T2=a_restricted_only_session_is_erased_15_s_after_a_frame_nothing_answered
T3=the_erasure_of_a_silent_restricted_session_starts_no_handshake
run() {
  # The rule on the clock: two machines, no record.
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked -- --exact "$T1" "$T2" "$T3" >"$KEEP/out1" 2>&1
  st=$?
  # The run itself, at the session (the library's own tests, built without hooks).
  cargo test --locked -p k5-p --no-fail-fast --lib -- a_restricted_only_sessions_run >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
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
mutate "a silent restricted only-session is not erased at 15 s" $E '                if state.restricted_dead(slot).is_some_and(|at| at <= now_ms) {' '                if false {'
mutate "the deadline of that erasure is not given" $E '                    restricted_after,
                    restricted_dead,
                    alone_from,' '                    restricted_after,
                    restricted_dead.filter(|_| false),
                    alone_from,'
mutate "a packet sent while another session counts begins a run" $H '        if non_empty
            && self.only.load(Ordering::Relaxed)
            && self.only_run.load(Ordering::Relaxed) == NONE' '        if non_empty
            && self.only_run.load(Ordering::Relaxed) == NONE'
mutate "a run is kept when another session counts again" $H '        if !only && self.only_run.load(Ordering::Relaxed) != NONE {
            self.only_run.store(NONE, Ordering::Relaxed);' '        if false {
            self.only_run.store(NONE, Ordering::Relaxed);'
mutate "a packet that authenticates does not end the run of a restricted only-session" $H '        if self.only_run.load(Ordering::Relaxed) != NONE {
            self.only_run.store(NONE, Ordering::Relaxed);
        }
        if self.run.load(Ordering::Relaxed) != NONE {' '        if false {
            self.only_run.store(NONE, Ordering::Relaxed);
        }
        if self.run.load(Ordering::Relaxed) != NONE {'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutation_finish
