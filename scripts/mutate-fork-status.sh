# Control draft 125 (§4.2 L253; row CN180 L1010): a frozen machine shows the fork alarm
# while frozen and no longer. k5-node raises Effect::Frozen when the freeze starts (an
# entry or proof, or a start that finds one saved) or ends (a re-root, on arrival or at
# its hold's end); the daemon keeps it in its view, drops the fork alarms when it ends,
# and status and doctor say FROZEN. Each mutation must make the tests named for it fail;
# unmutated they pass. The files are changed in this job's copy only and put back. Each
# mutation is one command in the shape scripts/check-mutations.py reads: mutate "name"
# FILE 'text there now' 'text put in' WHICH, WHICH being node (k5-node's catchup tests),
# run (the daemon's view, k5-net's node::tests) or net (the real daemons'
# tests/network.rs fork test).
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
R=crates/k5-net/src/node/run.rs
C=crates/k5-net/src/control.rs
FILES="$N $R $C"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # which
  case "$1" in
    node) set -- -p k5-node --test catchup -- cn180_ a_fork_proof_freezes_the_machine a_held_reroot_ends_a_freeze ;;
    run) set -- -p k5-net --lib -- node::tests::a_freeze_shows_in_the_view ;;
    net) set -- -p k5-net --test network -- a_fork_freezes_a_member_through_restarts ;;
  esac
  timeout 30m cargo test --locked --no-fail-fast "$@" --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|panicked at|^error(\[|:)" "$KEEP/out" | cut -c1-220 | head -8
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  return $st
}
mutate() { # name file old new which
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  st=$?
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "Frozen(true) never raised" $N '        if now != was {' '        if now != was && !now {' node
mutate "a start counted as frozen before it (no Frozen(true) at a frozen start)" $N '            .is_some_and(|m| m.log().frozen().is_some())' '            .map_or(true, |m| m.log().frozen().is_some())' node
mutate "Frozen(false) never raised" $N '        if now != was {' '        if now != was && now {' node
mutate "the hold's end not compared (Frozen read after the clock's step)" $N '        let was_frozen = self.is_frozen();
        self.advance(p, now, &mut out);' '        self.advance(p, now, &mut out);
        let was_frozen = self.is_frozen();' node
mutate "the fork alarms kept when the freeze ends" $R '                if !on {
                    v.alarms.retain' '                if false && !on {
                    v.alarms.retain' run
mutate "the fork alarms kept when the freeze ends (real daemons)" $R '                if !on {
                    v.alarms.retain' '                if false && !on {
                    v.alarms.retain' net
mutate "the view never says frozen" $R '                v.frozen = on;' '                v.frozen = false && on;' net
mutate "the alarms raised during the node's start not collected" $R '        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        if v.alarms.len() == MAX_ALARMS {' '        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        if !v.ready {
            return;
        }
        if v.alarms.len() == MAX_ALARMS {' net
mutate "status drops the frozen line" $C '        if v.frozen {
            let _ = write!(t, "\n  {FROZEN_LINE}");' '        if false && v.frozen {
            let _ = write!(t, "\n  {FROZEN_LINE}");' net
mutate "status drops the fork alarm's line" $C '            let _ = write!(t, "\n  alarm: {a}");' '            if !a.starts_with(crate::node::run::FORK_ALARM) {
                let _ = write!(t, "\n  alarm: {a}");
            }' net
restore
for w in node run net; do
  echo "=== UNMUTATED: $w"
  run "$w"
  mutation_unmutated "UNMUTATED $w" "$?" "$KEEP/out"
done
mutation_finish
