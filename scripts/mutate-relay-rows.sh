# Relay gap 1, the crate's part (tests/vectors.rs: rows of relay-group-c and
# relay-audit-rows): each mutation must make its row fail; unmutated they pass. The files
# are changed in this job's copy only and put back.
# shellcheck disable=SC2086
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
HB=crates/k5-net-relay/src/hub.rs
FILES="$HB"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # cargo test arguments
  timeout 20m cargo test --locked --no-fail-fast "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at" "$KEEP/out" | cut -c1-200 | head -8
  return $st
}
mutate() { # name file old new cargo-test-arguments...
  local name="$1" file="$2" old="$3" new="$4"
  shift 4
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION: $name"
  run "$@"
  st=$?
  echo "=== MUTATION: $name: test exit $st"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
T="-p k5-net-relay --test vectors --"
mutate "relay §3 step 5: the first grant counts as a repeat" $HB '            last_regrant_ms: None,' '            last_regrant_ms: Some(now_ms),' $T r3_24_
restore
echo "=== UNMUTATED"
for t in "$T r0_ r2_ r3_ r5_ r6_ r7_ r8_"; do
  run $t
  st=$?
  echo "=== UNMUTATED [$t]: test exit $st"
  mutation_unmutated "UNMUTATED [$t]" "$st" "$KEEP/out"
done
mutation_finish
