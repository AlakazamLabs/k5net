# AN28 (policy §2 at a hub): the start by hand of the suspended member's next handshake
# is asserted, not discarded. A start refused as busy (the member's own first handshake
# not over) sent nothing, and the test then waited 15 s for a door that never came.
# Each mutation makes connect_by_hand answer Busy while a handshake still makes the
# door, so it is caught by the assert and by nothing else; the first is also run against
# the test that discarded the result, which must miss it (a control, not a verdict).
# Unmutated, the test passes. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
P=crates/k5-net/tests/policy_sessions.rs
cp "$D" "$KEEP/dataplane.rs" && cp "$P" "$KEEP/policy_sessions.rs" || exit 9
restore() { cp "$KEEP/dataplane.rs" "$D" && cp "$KEEP/policy_sessions.rs" "$P" || exit 9; }
run() {
  cargo test --locked -p k5-net --test policy_sessions -- an28_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|panicked|the start by hand|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exits $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate_control() { # name file old new: on top of the mutation before it, no verdict
  python3 scripts/mutate-apply.py "$2" "$3" "$4" || { echo "=== CONTROL NOT APPLIED: $1"; exit 9; }
  run "CONTROL: $1"
  echo "=== CONTROL: exit $st (0: without the assert the mutation goes unseen)"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "a start by hand answers busy though it started" $D '        let r = c.connect_by_hand(peer, now_ms);
        c.wake_others(u8::MAX);
        r
' '        let r = c.connect_by_hand(peer, now_ms);
        c.wake_others(u8::MAX);
        r.and(Err(Refused::Busy))
'
# The control: the same mutation under the test as it was, which discarded the result.
mutate_control "the first mutation, the result discarded" $P '    assert_eq!(
        w.ms[2].dp.observer().connect_by_hand(&hid, w.now),
        Ok(()),
        "the start by hand"
    );
' '    let _ = w.ms[2].dp.observer().connect_by_hand(&hid, w.now);
'
mutate "the start by hand comes while one is under way" $P '    assert_eq!(
        w.ms[2].dp.observer().connect_by_hand(&hid, w.now),' '    w.ms[2].dp.observer().connect_by_hand(&hid, w.now).unwrap();
    assert_eq!(
        w.ms[2].dp.observer().connect_by_hand(&hid, w.now),'
restore
mutation_finish
