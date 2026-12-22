# K5P drafts 84 and 87 in k5-p, on a path where every datagram takes 100 ms (rows N87
# and N89): a session's age counts from its keys, and §8.4's 5 s, RESTRICTED_AFTER and
# KEEP_PREVIOUS count from Established. Each mutation must make a test fail; unmutated
# they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
S=crates/k5-p/src/session.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$S" "$KEEP/session.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/session.rs" "$S" || exit 9; }
run() {
  # The rows' own tests, with the hooks (N89 (a) mutes R's pair-key machine).
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked -- on_a_slow_path >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "N87: a session's age counts from Established" $S '    pub fn install(&mut self, session: Session, now_ms: u64) -> Slot {
        let order = self.installed;' '    pub fn install(&mut self, mut session: Session, now_ms: u64) -> Slot {
        session.created_ms = now_ms;
        let order = self.installed;'
mutate "N89 (a): the 5 s mark counts from the keys" $E '            Machine::O(o) => o.on_established(&info, named.as_ref(), now_ms),' '            Machine::O(o) => o.on_established(
                &info,
                named.as_ref(),
                Slot::ALL
                    .iter()
                    .find_map(|slot| {
                        state
                            .sessions
                            .get(*slot)
                            .filter(|s| s.local_index() == session)
                            .map(|s| s.created_ms())
                    })
                    .unwrap_or(now_ms),
            ),'
mutate "N89 (a): a responder's 5 s mark counts 100 ms after the CONF" $E '            Machine::O(o) => o.on_established(&info, named.as_ref(), now_ms),' '            Machine::O(o) => o.on_established(
                &info,
                named.as_ref(),
                now_ms
                    + state
                        .metas
                        .get(&session)
                        .map_or(0, |m| u64::from(matches!(m.role, Role::Responder)) * 100),
            ),'
mutate "N89 (b): RESTRICTED_AFTER counts from the keys" $E '        Some(meta.established_ms.max(since) + RESTRICTED_AFTER_MS)' '        let _ = meta;
        Some(session.created_ms().max(since) + RESTRICTED_AFTER_MS)'
# Since draft 94 a previous session's 10 s run from the latest of three instants: the
# last packet heard on it, its becoming previous, and its being superseded (handle.rs,
# previous_limit). Install gives both of the last two, so the mutation moves both: with
# one alone the other still holds the erasure where it was, and N89 (c) sees nothing.
mutate "N89 (c): KEEP_PREVIOUS runs from the new session's keys" $S '                self.older_than(&session, now_ms);
                if let Some(old) = self.current.take() {
                    self.make_previous(old, now_ms);
                }
                session.set_current(true);' '                self.older_than(&session, session.created_ms());
                if let Some(old) = self.current.take() {
                    self.make_previous(old, session.created_ms());
                }
                session.set_current(true);'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
