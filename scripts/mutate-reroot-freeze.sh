# The re-root tool's mutations for a re-root that ends a freeze (control §4.2, ruled (a)):
# a re-root built on the fork's parent whatever the head (one the approver's review
# refuses), the freeze left off the screen and the prompt, another branch said to be this
# machine's own, the removals on either branch left unsaid, and a re-root refused by
# `approve` on a frozen roster. Each must make every test named for it fail; unmutated
# they pass.
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads.
#   bash scripts/mutate-reroot-freeze.sh          every mutation, then unmutated
#   bash scripts/mutate-reroot-freeze.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-reroot-freeze.sh prove    only the mutation meant to survive and its
#                                                 test unmutated: "1 survived", exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
R=crates/k5-net/src/tools/reroot.rs
A=crates/k5-net/src/tools/approve.rs
FILES=("$R" "$A")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
FROZEN="-p k5-net --lib tools::reroot::tests::a_reroot_ends_a_freeze_on_the_parent_or_on_a_branch_head"
# Through real daemons: a member frozen by a fork, and the tools' re-root that ends it.
NET="-p k5-net --test network a_fork_freezes_a_member_through_restarts_and_a_reroot_ends_it"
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
mutate "a re-root built on the fork's parent whatever the head" \
  "$R" '    let Some(on) = on else {
        return Ok((log.head(), log.state().clone()));
    };' '    let Some(on) = on else {
        return Ok((fork.parent, log.state().clone()));
    };' \
  "$FROZEN"
mutate "the freeze left off the screen and the prompt" \
  "$R" '        if let Some(fork) = fork_of(p, machine) {
            warning.push(' '        if let Some(fork) = fork_of(p, machine).filter(|_| false) {
            warning.push(' \
  "$FROZEN" "$NET"
mutate "another branch said to be this machine's own" \
  "$R" '        Some(b) if fork.bodies.iter().any(|(x, own)| *x == b && *own) => format!(' '        Some(b) if fork.bodies.iter().any(|(x, _)| *x == b) => format!(' \
  "$FROZEN"
mutate "the removals on either branch left unsaid" \
  "$R" '    let removed: Vec<String> = log
        .removed_on_branches(p)
        .iter()' '    let removed: Vec<String> = Vec::<[u8; 16]>::new()
        .iter()' \
  "$FROZEN"
mutate "a re-root refused by approve on a frozen roster" \
  "$A" '        && !matches!(change, Change::Reroot { .. })' '        && true' \
  "$NET"
mutate "a comment worded otherwise (meant to survive)" \
  "$R" '/// A frozen log'"'"'s fork as the tool shows it (control §4.1, §4.2).' '/// The fork of a frozen log, as the tool shows it (control §4.1, §4.2).' \
  "$FROZEN"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$FROZEN"
else
  for t in "$FROZEN" "$NET"; do unmutated "$t"; done
fi
mutation_finish
