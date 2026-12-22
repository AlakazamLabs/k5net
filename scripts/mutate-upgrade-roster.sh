# An upgrade's test network is the machine's own roster's (the rehearsal's MEMBER, which
# joined by invite and has no test-network mark): mutations: the mark read again in its
# place; any roster taken as a test network's; no roster taken as one. Each must make
# every test named for it fail; unmutated they pass.
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads.
#   bash scripts/mutate-upgrade-roster.sh          every mutation, then unmutated
#   bash scripts/mutate-upgrade-roster.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-upgrade-roster.sh prove    only the mutation meant to survive and
#                                                  its test unmutated: "1 survived", exit 1
set -o pipefail
# The runs' output, outside the repository (its porcelain stays clean).
SCRATCH=$(mktemp -d) || exit 9
. scripts/lib/mutations.sh
ONLY="${1:-}"
C=crates/k5-net/src/tools/upgrade.rs
FILES=("$C")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
ROSTER="-p k5-net --lib tools::upgrade::tests::a_test_network_is_the_rosters_not_the_marks"
FLOW="-p k5-net --lib tools::upgrade::tests::an_upgrade_is_committed_and_a_broken_one_rolled_back_by_its_watcher"
n=0
# Each run is bounded, its build included.
TEST_LIMIT=1800
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$SCRATCH/test-out.txt" 2>&1
  rc=$?
  st="$rc"
  [ "$rc" -eq 124 ] && st="$rc caught (timeout)"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$SCRATCH/test-out.txt" | cut -c1-240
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
mutate() { # name file old new tests...
  local name="$1"
  skip "$name" && return 0
  shift
  local file="$1" old="$2" new="$3"
  shift 3
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -16
  local t rc
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
    rc=${PIPESTATUS[0]}
    [ "$rc" -ne 0 ] || echo "=== MUTATION $n: NOT CAUGHT by [$t]"
    mutation_saw "$rc" "$SCRATCH/test-out.txt"
  done
  mutation_end
}
unmutated() { # test
  run "$1" | sed "s/^=== \[/=== UNMUTATED: [/"
  local rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$SCRATCH/test-out.txt"
}
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate "the test-network mark read in the roster's place" \
  "$C" '    let test_network = on_test_network(p, cfg)?;' '    let test_network = cfg.state_dir.join("test-network").exists();' \
  "$ROSTER" "$FLOW"
mutate "any roster taken as a test network's" \
  "$C" '    Ok(super::network::is_test_network(machine.log().state()))' '    Ok(!machine.log().state().admin.is_empty())' \
  "$ROSTER"
mutate "no roster taken as a test network" \
  "$C" '        return Ok(false);' '        return Ok(true);' \
  "$ROSTER"
mutate "a comment worded otherwise (meant to survive)" \
  "$C" '/// as much on a test network. No roster yet: not a test network.' '/// as much on a test network. With no roster yet: not a test network.' \
  "$ROSTER"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$ROSTER"
else
  for t in "$ROSTER" "$FLOW"; do unmutated "$t"; done
fi
mutation_finish
