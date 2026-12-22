# Job 91's mutations: one for each harm its tests guard against. Each must make its test
# fail; unmutated they pass. Run from the repository root on a compute node (Linux); each
# file is kept aside and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in',
# then the runs that must catch it.
#   bash scripts/mutate-job91.sh          every mutation, then unmutated
#   bash scripts/mutate-job91.sh 5        only mutation 5 (and unmutated)
#   bash scripts/mutate-job91.sh 1,2,3    only those (and unmutated)
# The soak's mutation runs the gate's soak (180 s, seed 3301) and prints its INVARIANT
# lines: the one named must say FAILED.
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-net/src/random.rs crates/k5-net/src/dataplane.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
ORDER="-p k5-net --test entropy_order"
SLOT="-p k5-net --features dev-static-peers --test dataplane a_forgotten_peer_s_slot_is_freed_and_the_next_peer_takes_it"
SOAK="soak"
n=0
# Each run is bounded: a mutation that makes a test hang is caught, not a job that eats
# its whole time. The soak is built first (unbounded), then run within SOAK_LIMIT; a
# test's run, its build included, within TEST_LIMIT. Unmutated: the 180 s soak takes
# about 3.5 minutes; each test under a minute.
SOAK_LIMIT=20m
TEST_LIMIT=20m
said() { # status: a timeout (124) is a hang, which a mutation's test catches
  if [ "$1" -eq 124 ]; then echo "$1 caught (timeout)"; else echo "$1"; fi
}
# run sets RUN_ST, RUN_LOG and RUN_RAN (what a line of the log matches when a test ran)
# for mutation_saw and mutation_unmutated; its output goes to a file, not a pipe, so they
# reach the caller.
run() { # what
  local rc st
  case "$1" in
  soak | soak330)
    local secs=180
    [ "$1" = soak330 ] && secs=330
    RUN_LOG="$KEEP/soak-out.txt" RUN_RAN='^SOAK-STACK seed'
    : >"$KEEP/soak-out.txt"
    cargo test -p k5-net --locked --profile host-test --test soak_stack --no-run >"$KEEP/soak-build.txt" 2>&1 \
      || { RUN_ST=1; tail -20 "$KEEP/soak-build.txt"; echo "=== [$1] soak build failed"; return; }
    timeout "$SOAK_LIMIT" cargo test -p k5-net --locked --profile host-test --test soak_stack -- --seconds "$secs" --seed 3301 >"$KEEP/soak-out.txt" 2>"$KEEP/soak-err.txt"
    rc=$?
    RUN_ST=$rc
    st="$(said "$rc")"
    grep -E "^(INVARIANT|FIRST FAILURE|NETWORK|JOINED|LEASE checks|REMOVAL checks|SOAK-STACK)" "$KEEP/soak-out.txt" | cut -c1-300
    grep -E "panicked" -A3 "$KEEP/soak-err.txt" | head -8
    echo "=== [$1] soak exit $st"
    ;;
  lint)
    RUN_LOG="$KEEP/lint-out.txt" RUN_RAN='^-- '
    bash scripts/skipped-targets.sh k5-net >"$KEEP/lint-out.txt" 2>&1
    RUN_ST=$?
    grep -E "^(error|--|skipped)|^ *--> " "$KEEP/lint-out.txt" | head -12
    echo "=== [$1] lint exit $RUN_ST"
    ;;
  *)
    # shellcheck disable=SC2086
    RUN_LOG="$KEEP/test-out.txt" RUN_RAN=
    timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
    rc=$?
    RUN_ST=$rc
    st="$(said "$rc")"
    grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion" "$KEEP/test-out.txt" | cut -c1-240
    echo "=== [$1] test exit $st"
    ;;
  esac
}
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return ;; esac; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -6
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" >"$KEEP/said"
    sed "s/^=== \[/=== MUTATION $n: [/" "$KEEP/said"
    mutation_saw "$RUN_ST" "$RUN_LOG" "" "$RUN_RAN"
  done
  mutation_end
}
mutate "the INIT's index drawn with its ephemeral values (k5-p's bundled init_index)" \
  crates/k5-net/src/random.rs '    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        (self.index_read(), None)
    }
' '' \
  "$ORDER"
mutate "the RESP's index drawn with its ephemeral values (k5-p's bundled resp_index)" \
  crates/k5-net/src/random.rs '    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        (self.index_read(), None)
    }
' '' \
  "$ORDER"
mutate "an index drawn again as a whole INIT's values (k5-p's bundled index)" \
  crates/k5-net/src/random.rs '    fn index(&mut self) -> u32 {
        self.index_read()
    }
' '' \
  "$ORDER"
mutate "a cookie reply's nonce drawn with a RESP's values (k5-p's bundled cookie_nonce)" \
  crates/k5-net/src/random.rs '    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN] {
        self.bytes()
    }
' '' \
  "$ORDER"
mutate "a forgotten peer's slot is kept, never freed" \
  crates/k5-net/src/dataplane.rs '        self.dead_slots.push(k);
        self.free_dead_slots();' '        let _ = k;' \
  "$SLOT" "$SOAK"
restore
echo "=== UNMUTATED"
for t in "$ORDER" "$SLOT"; do
  run "$t" >"$KEEP/said"
  sed "s/^=== \[/=== UNMUTATED: [/" "$KEEP/said"
  mutation_unmutated "UNMUTATED: [$t]" "$RUN_ST" "$RUN_LOG" "" "$RUN_RAN"
done
mutation_finish
