# Hub to hub (control draft 129 §8 L560, paths draft 28, row CN187): every hub holds a
# standing want for every other hub of the list, and drops it when that peer leaves the
# list. Mutations: no hub-to-hub want (a hub starts none, and its want for a hub is
# withdrawn when idle); the want not dropped when a hub leaves the list. Each must make
# every test named for it fail; unmutated they pass.
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads.
#   bash scripts/mutate-hub-to-hub.sh          every mutation, then unmutated
#   bash scripts/mutate-hub-to-hub.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-hub-to-hub.sh prove    only the mutation meant to survive and its
#                                              test unmutated: "1 survived", exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
D=crates/k5-net/src/dataplane.rs
FILES=("$D")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
WANT="-p k5-net --test lane_count a_hubs_want_for_another_hub_stands_and_goes_when_that_one_leaves_the_list"
# Through real daemons: both hubs hold a session with each other (CN187 (a)).
NET="-p k5-net --test network every_hub_holds_a_session_with_every_other_hub_and_none_with_a_member_of_its_own"
n=0
# Each run is bounded, its build included.
TEST_LIMIT=1800
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$rc"
  [ "$rc" -eq 124 ] && st="$rc caught (timeout)"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [$1] test exit $st"
  return "$rc"
}
skip() { # name: whether this mutation is not chosen
  n=$((n + 1))
  if [ "$ONLY" = prove ]; then [ "$1" = "$PROVE" ] || return 0
  elif [ "$1" = "$PROVE" ]; then return 0
  elif [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return 0 ;; esac
  fi
  return 1
}
mutate() { # name file old new [+ file old new]... tests...
  local name="$1"
  skip "$name" && return 0
  shift
  local edits=("$1" "$2" "$3") files=("$1"); shift 3
  while [ "${1:-}" = + ]; do
    edits+=(+ "$2" "$3" "$4"); files+=("$2"); shift 4
  done
  restore
  mutation_apply "$name" "${edits[@]}" || return 0
  echo "=== MUTATION $n: $name"
  local f
  for f in "${files[@]}"; do diff "$KEEP/$f" "$f" | head -16; done
  local t rc
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
    rc=${PIPESTATUS[0]}
    [ "$rc" -ne 0 ] || echo "=== MUTATION $n: NOT CAUGHT by [$t]"
    mutation_saw "$rc" "$KEEP/test-out.txt"
  done
  mutation_end
}
unmutated() { # test
  run "$1" | sed "s/^=== \[/=== UNMUTATED: [/"
  local rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$KEEP/test-out.txt"
}
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate "no hub-to-hub want" \
  "$D" '            .filter(|p| c.node_hubs.contains(p))' '            .filter(|p| c.node_hubs.contains(p) && !c.i_am_hub())' \
  + "$D" '        if !self.node_ready && self.trying.is_empty() {' '        if self.i_am_hub() || (!self.node_ready && self.trying.is_empty()) {' \
  + "$D" '            if self.node_hubs.contains(&id) {' '            if !self.i_am_hub() && self.node_hubs.contains(&id) {' \
  "$WANT" "$NET"
mutate "the want not dropped when a hub leaves the list" \
  "$D" '            if self.ep.withdraw_want(peer) {' '            if false && self.ep.withdraw_want(peer) {' \
  "$WANT"
mutate "a comment worded otherwise (meant to survive)" \
  "$D" '    /// After a session with a hub was erased: each admitted hub with no session left in' '    /// After a session with a hub was erased, each admitted hub with no session left in' \
  "$WANT"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$WANT"
else
  for t in "$WANT" "$NET"; do unmutated "$t"; done
fi
mutation_finish
