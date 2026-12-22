# Control draft 145: the process ends with the restart status only after every datagram
# the data loop has made has left its lanes' outboxes (Observer::drain_unsent, run by the
# plane's before_exit from node::run's exit). Each mutation must make one of the tests
# below fail; unmutated they pass. tests/dataplane.rs needs the feature dev-static-peers.
# The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
R=crates/k5-net/src/node/run.rs
T1=the_drain_before_an_exit_waits_until_the_outbox_has_been_sent
T2=the_plane_s_before_exit_sends_the_outbox_first
T3=the_restart_s_exit_comes_after_the_plane_s_drain
cp "$D" "$KEEP/dataplane.rs" && cp "$R" "$KEEP/run.rs" || exit 9
restore() { cp "$KEEP/dataplane.rs" "$D" && cp "$KEEP/run.rs" "$R" || exit 9; }
run() {
  {
    cargo test --locked -p k5-net --features dev-static-peers --test dataplane --no-fail-fast -- --exact "$T1" "$T2"
    a=$?
    cargo test --locked -p k5-net --lib --no-fail-fast -- --exact "node::tests::$T3"
    b=$?
  } >"$KEEP/out" 2>&1
  st=$((a > b ? a : b))
  grep -E "^test .* (ok|FAILED)$|^error(\[|:)" "$KEEP/out" | cut -c1-300
  grep -A2 "panicked at" "$KEEP/out" | cut -c1-300
  echo "=== $1: tests exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "draft 145: the drain is done at once, the outbox unsent" $D '        self.outbox.iter().all(Vec::is_empty) && self.lanes.iter().all(|l| l.sent_gen >= generation)' '        let _ = generation;
        true'
mutate "draft 145: a lane never says it has sent its outbox" $D '            info.sent_gen = self.taken_gen;' '            let _ = info;'
mutate "draft 145: the plane's before_exit does not drain" $D '        let d = self.drain_unsent(std::time::Duration::from_millis(HOLD_MS));' '        let d = Drained::default();'
mutate "draft 145: the restart's exit does not call the plane's before_exit" $R '                pl.before_exit(now);' '                let _ = (pl, now);'
restore
mutation_finish
