# K5P draft 68 in k5-p: a previous session's limit holds from its instant. Each
# mutation must make n68 fail (crates/k5-p/tests/endpoint.rs, and the reference's record
# of it in tests/clocked.rs); unmutated they pass. The
# files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
S=crates/k5-p/src/session.rs
H=crates/k5-p/src/handle.rs
cp "$S" "$KEEP/session.rs" && cp "$H" "$KEEP/handle.rs" || exit 9
restore() { cp "$KEEP/session.rs" "$S" && cp "$KEEP/handle.rs" "$H" || exit 9; }
run() {
  cargo test --locked -p k5-p --features test-hooks --test endpoint --test clocked --no-fail-fast -- n65_ n68_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a previous session is looked at only when its timers run" $S '            || self.activity.previous_over(now_ms)
    }' '    }'
mutate "the limit is a millisecond late" $H '        self.previous_limit().is_some_and(|limit| now_ms >= limit)' '        self.previous_limit().is_some_and(|limit| now_ms > limit)'
mutate "a packet that authenticates does not move the limit" $H '        let heard = self.last_auth().map_or(since, |t| t.max(since));
        Some(heard.max(superseded) + crate::session::KEEP_PREVIOUS_QUIET_MS)' '        let heard = since;
        Some(heard.max(superseded) + crate::session::KEEP_PREVIOUS_QUIET_MS)'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
