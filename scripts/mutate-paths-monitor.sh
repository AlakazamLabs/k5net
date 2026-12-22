# Seven mutations of the real path manager, each run through scripts/paths-monitor.sh,
# with the step's own exit status. EACH MUST END "step exit 1", the monitor faulting the
# manager's trace: this is the step's acceptance test, and the record of what it is shown
# to catch (the step's header says the same). Unmutated, "step exit 0".
# The fifth changes two places: with only the test for "kept and silent" turned off the
# manager still asks to be woken to erase the path and then does not, and the replay
# stops at its own check of that (exit 101) before the monitor is asked.
# The files are changed in this job's copy only and put back.
#   scripts/mutate-paths-monitor.sh           each mutation through the step
#   scripts/mutate-paths-monitor.sh --tests   each mutation through the crate's own tests
#   scripts/mutate-paths-monitor.sh --self-test
#       this script's own test: one mutation that changes nothing (a comment) through the
#       step, which must survive, so the script MUST exit 1 with "1 survived". A run has
#       run its test when the monitor gave its verdict ("RESULT: N VIOLATIONS" or "RESULT:
#       the trace keeps …"; the walks' own RESULT line is not it), and a mutation is
#       caught only by "step exit 1" from such a run; the summary line and the exit are
#       scripts/lib/mutations.sh's.
set -o pipefail
. scripts/lib/mutations.sh
MODE="${1:-step}"
# The monitor's verdict, whichever it is: the line that says the step judged a trace.
JUDGED='^RESULT: ([0-9]+ VIOLATIONS|the trace keeps )'
M=crates/k5-net-path/src/manager.rs
B=crates/k5-net-path/src/budget.rs
KEEP=$(mktemp -d)
cp "$M" "$KEEP/manager.rs" && cp "$B" "$KEEP/budget.rs" || exit 9
restore() { cp "$KEEP/manager.rs" "$M" && cp "$KEEP/budget.rs" "$B"; }
mutate() { # name file old new [+ file old new]...: one place, or more
  [ "$MODE" != "--self-test" ] || return 0
  run_mutated "$@"
}
mutate_self_test() { # name file old new: run only with --self-test
  [ "$MODE" = "--self-test" ] || return 0
  run_mutated "$@"
}
run_mutated() {
  restore || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  if [ "$MODE" = "--tests" ]; then
    # The crate's own tests (not the monitor's replay, which needs its feature).
    cargo test --locked -p k5-net-path --no-fail-fast >"$KEEP/out" 2>&1
    st=$?
    grep -E "^test .* FAILED$" "$KEEP/out" | cut -c1-160 | head -12
    echo "    ($(grep -c '^test .* FAILED$' "$KEEP/out") tests failed; $(grep -c '^test result: ok' "$KEEP/out") test files passed whole)"
    echo "=== MUTATION: $1: test exit $st"
    mutation_verdict "$1" "$st" "$KEEP/out"
    return
  fi
  # The step's own exit status, taken before anything reads its output.
  bash scripts/paths-monitor.sh >"$KEEP/out" 2>&1
  st=$?
  grep -E "^RESULT|^FAILURE|PA[0-9]:|^test .* (ok|FAILED)$|panicked|^paths:" "$KEEP/out" | cut -c1-220 | head -6
  echo "    ($(grep -c 'PA[0-9]:' "$KEEP/out") lines of the monitor name a property)"
  echo "=== MUTATION: $1: step exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out" 1 "$JUDGED"
}
mutate_self_test "SELF-TEST: a comment added, nothing changed" "$M" '        matches!(self.state, State::Validated | State::Suspect)' '        matches!(self.state, State::Validated | State::Suspect) // nothing changed'
mutate "a path in Probing is used as if Validated" "$M" '        matches!(self.state, State::Validated | State::Suspect)' '        true'
mutate "the budget lets every request go" "$B" '        let total = self.sent(ip, now);
        if self.sent_by(ip, peer, now) < NEWCOMER_REQUESTS {' '        let total = 0 * self.sent(ip, now);
        if self.sent_by(ip, peer, now) < NEWCOMER_REQUESTS {'
mutate "the last 8 of the 64 go to anyone" "$B" '            total < BUDGET_REQUESTS - RESERVE' '            total < BUDGET_REQUESTS'
mutate "a response on the limited session validates a pair-table path" "$M" '                let Some(tb) = q.tbl_mut(t) else {
                    o.counters.response_unmatched += 1;
                    return;
                };
                let Some(ri) = tb.reqs.iter().position(|r| {
                    r.token == token
                        && r.session == session
' '                let Some(tb) = q.tbl_mut(Table::Pair) else {
                    o.counters.response_unmatched += 1;
                    return;
                };
                let Some(ri) = tb.reqs.iter().position(|r| {
                    r.token == token
'
mutate "a kept path that has gone silent is neither erased nor due to be" "$M" '        self.orphan && now.saturating_sub(self.heard_at()) >= SILENT_MS' '        false && self.orphan && now.saturating_sub(self.heard_at()) >= SILENT_MS' + "$M" '                    if p.orphan {
                        at(p.heard_at() + SILENT_MS);
                    }
' ''
mutate "a list on a session the manager does not hold is taken as its newest normal session's" "$M" '        let Some(s) = q.session(session) else {
            self.counters.cand_dropped += 1;
            return;
        };
        // A hub sends no list;' '        let session = if q.session(session).is_some() {
            session
        } else {
            q.normal().map_or(session, |x| x.id)
        };
        let Some(s) = q.session(session) else {
            self.counters.cand_dropped += 1;
            return;
        };
        // A hub sends no list;'
mutate "a limited session's list is put into the pair table" "$M" '        let t = if s.kind.is_normal() {
            Table::Pair
        } else {
            Table::Limited(session)
        };
        let cand = match' '        let t = Table::Pair;
        let cand = match' + "$M" '            Table::Pair => q.normal().map(|x| x.id) == Some(session),' '            Table::Pair => true,'
restore || exit 9
echo "=== UNMUTATED"
if [ "$MODE" = "--tests" ]; then
  cargo test --locked -p k5-net-path --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  echo "    ($(grep -c '^test .* FAILED$' "$KEEP/out") tests failed; $(grep -c '^test result: ok' "$KEEP/out") test files passed whole)"
  echo "=== UNMUTATED: test exit $st"
  mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
  mutation_finish
fi
bash scripts/paths-monitor.sh >"$KEEP/out" 2>&1
st=$?
grep -E "^RESULT|^FAILURE|^test .* (ok|FAILED)$|^paths:" "$KEEP/out" | cut -c1-260
echo "=== UNMUTATED: step exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out" 0 "$JUDGED"
mutation_finish
