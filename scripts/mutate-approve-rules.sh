# `k5net approve rules add|remove`: mutations. Each must make its test fail; unmutated
# they pass. Run from the repository root on a Linux compute node, with nothing for every
# mutation or `prove` for the one meant to survive (a comment changed), which must make
# this script fail. Each file is kept aside and put back. Each mutation is one command in
# the shape scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text
# put in', then the item (`r`, or `prove`) and the test that must catch it (`cargo` and
# its arguments).
#   A rule added twice, or one removed that the block does not hold, let through; a rule
#   added at the front; a remove that empties the block; the rules' fingerprint over
#   their count only; the fingerprint left off the screen, or off the Touch ID prompt;
#   `approve rules` not dispatched; a udp rule read as tcp; the daemons' data loops
#   keeping the first rules the control plane gave them, while taking its members (with
#   no rule the pair's session is not kept either, so it is caught once the 5353 rule
#   lets the pair talk again: port 5354, in no rule, then reaches the guest). The first
#   form of that mutation kept the members too, and so failed early, at the join's ping,
#   before any rules change: it proved nothing about the rules.
# A verdict line for each, from scripts/lib/mutations.sh: CAUGHT (its test ran and
# failed, as a test), SURVIVED (its test passed), NOT APPLIED (the text is not there
# once), NO TEST RAN (no test result, or a failure with no failed result: a build that
# stopped, say). Unmutated, each test must pass. The helper's summary line is the last,
# and the exit is 0 only if every mutation was CAUGHT and every unmutated run passed.
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
V=crates/k5-net/src/tools/approve.rs
A=crates/k5-net/src/tools/approver.rs
M=crates/k5-net/src/tools/mod.rs
N=crates/k5-net/src/tools/network.rs
D=crates/k5-net/src/dataplane.rs
FILES="$V $A $M $N $D"
KEEP=$(mktemp -d)
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
RAN='^running [1-9][0-9]* tests?$'

# Runs a cargo test; its exit.
run() {
  shift
  timeout 30m cargo test --locked "$@" -- --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked at|^error" "$KEEP/out" | cut -c1-220 | head -10
  return $st
}

# Its test failed, as a test: a failed result, not a build that stopped.
failed() {
  grep -qE "^test result: FAILED" "$KEEP/out"
}

mutate() { # name file old new [+ file old new]... item test...
  local name="$1"
  shift
  local places=("$1" "$2" "$3")
  shift 3
  while [ "${1:-}" = + ]; do
    places+=(+ "$2" "$3" "$4")
    shift 4
  done
  local item="$1"
  shift
  if [ "$ONLY" = prove ]; then [ "$item" = prove ] || return 0
  elif [ "$item" = prove ]; then return 0
  fi
  restore
  mutation_apply "$name" "${places[@]}" || return 0
  echo "=== MUTATION: $name"
  : >"$KEEP/out"
  run "$@"
  st=$?
  mutation_begin "$name"
  # A failure with no failed result (a build that stopped) is no run of its test.
  if [ "$st" = 0 ] || failed; then
    mutation_saw "$st" "$KEEP/out" "" "$RAN"
  else
    echo "=== MUTATION: $name: exit $st with no failed result"
  fi
  mutation_end
}

unmutated() { # what test...
  local what="$1"
  shift
  : >"$KEEP/out"
  run "$@"
  st=$?
  mutation_unmutated "UNMUTATED $what" "$st" "$KEEP/out" 0 "$RAN"
}

UNIT="tools::approver::tests::a_rules_change_shows_the_rule_and_the_blocks_fingerprint_after"
NET="a_test_network_is_made_by_its_tools_and_a_machine_joins_it"

mutate "a rule the block holds added again" \
  "$V" '            if new.contains(&r) {' '            if false && new.contains(&r) {' \
  r cargo -p k5-net --lib "$UNIT"
mutate "a rule the block does not hold removed without a word" \
  "$V" '            if new.len() == before {' '            if false {' \
  r cargo -p k5-net --lib "$UNIT"
mutate "a rule added at the front" \
  "$V" '            new.push(r);' '            new.insert(0, r);' \
  r cargo -p k5-net --lib "$UNIT"
mutate "a remove that empties the block" \
  "$V" '            new.retain(|x| x != &r);' '            new.clear();' \
  r cargo -p k5-net --lib "$UNIT"
mutate "the rules' fingerprint over their count only" \
  "$M" '    fp128(p, b"k5net rules", &b)' '    fp128(p, b"k5net rules", &b[..2])' \
  r cargo -p k5-net --lib "$UNIT"
mutate "the fingerprint after the change left off the Touch ID prompt" \
  "$A" '            effects.push(line);' '            let _ = line;' \
  r cargo -p k5-net --lib "$UNIT"
mutate "the fingerprint after the change left off the screen" \
  "$V" '    if let Some(line) = rules_after_line(p, &change) {' '    if let Some(line) = None::<String> {' \
  r cargo -p k5-net --test network "$NET"
mutate "approve rules not dispatched" \
  "$V" '["remove", "leases", "rules", "rekey", "reinstate"]' '["remove", "leases", "leases", "rekey", "reinstate"]' \
  r cargo -p k5-net --test network "$NET"
mutate "a udp rule read as tcp" \
  "$N" '        "udp" => 17,' '        "udp" => 6,' \
  r cargo -p k5-net --test network "$NET"
mutate "a data loop keeping the first rules it was given (taking the members)" \
  "$D" '        self.policy.given = Some((rules.to_vec(), members.to_vec()));' '        let first = self.policy.given.as_ref().map(|g| g.0.clone()); self.policy.given = Some((first.unwrap_or_else(|| rules.to_vec()), members.to_vec()));' \
  r cargo -p k5-net --test network "$NET"
mutate "a comment worded otherwise (meant to survive)" \
  "$V" '/// For a rules change, the line every screen and prompt of it carries after its effects:' '/// For a rules change, the line each screen and prompt of it carries after its effects:' \
  prove cargo -p k5-net --lib "$UNIT"
restore
if [ "$ONLY" = prove ]; then
  unmutated "(the unit test)" cargo -p k5-net --lib "$UNIT"
else
  unmutated "(the unit test)" cargo -p k5-net --lib "$UNIT"
  unmutated "(the test network, real daemons)" cargo -p k5-net --test network "$NET"
fi
mutation_finish
