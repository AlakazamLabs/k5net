# K5P draft 66 in k5-p: the limit on drawing an index again is counted. Each mutation
# must make n67_d fail (crates/k5-p/tests/endpoint.rs) and the reference's record of
# N67 (d) (crates/k5-p/tests/clocked.rs); unmutated they pass. The file is changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-p/src/endpoint.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/endpoint.rs" || exit 9
run() {
  cargo test --locked -p k5-p --test endpoint --test clocked --no-fail-fast -- n67_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  cp "$KEEP/endpoint.rs" "$F" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "an initiator whose draws run out does not count it" "$F" '            self.counters.randomness_broken += 1;
            return Err(Refused::Busy);' '            return Err(Refused::Busy);'
mutate "a responder whose draws run out does not count it" "$F" '            *self.broken += 1;
            return None;' '            return None;'
mutate "an initiator whose draws run out does not record when" "$F" '            self.counters.randomness_broken_last_ms = Some(now_ms);
            self.counters.randomness_broken += 1;' '            self.counters.randomness_broken += 1;'
mutate "a responder whose draws run out does not record when" "$F" '            *self.last = Some(self.now_ms);
            *self.broken += 1;' '            *self.broken += 1;'
mutate "the machine draws 33 further times" "$F" 'const INDEX_DRAWS: usize = 32;' 'const INDEX_DRAWS: usize = 33;'
cp "$KEEP/endpoint.rs" "$F" || exit 9
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
