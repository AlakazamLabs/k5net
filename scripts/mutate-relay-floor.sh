# Relay §6, draft 23: the hub's link queue, and the bucket that shapes it to `link-rate`,
# are never shorter than one datagram of the largest size the hub forwards (its largest
# set's figure and the envelope's 10 bytes; the floor's with no set), so a datagram on a
# set of jumbo legs crosses a slow link. Each mutation must make its tests fail;
# unmutated they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
DP=crates/k5-net/src/dataplane.rs
FA=crates/k5-net-relay/src/fair.rs
HB=crates/k5-net-relay/src/hub.rs
FILES="$DP $FA $HB"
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
mutate "§6: the link's floor is the constant again" $FA '        let cap = cap_for(self.bits_per_second).max(MIN_QUEUE).max(largest);' '        let cap = cap_for(self.bits_per_second).max(MIN_QUEUE);' -p k5-net --test relay -- a_jumbo_relayed
mutate "§6: the data loop never fits the link to the hub's sets" $DP '            link.fit(largest);' '' -p k5-net --test relay -- a_jumbo_relayed
mutate "§6: the link shrinks under a queued datagram" $FA '        if cap > self.cap || (cap < self.cap && self.queue.bytes() == 0) {' '        if cap != self.cap {' -p k5-net-relay --lib -- a_links_bound
mutate "§6: a set made is not counted by size" $HB '        self.size_in(s.size);
        self.sets.insert(key, s);' '        self.sets.insert(key, s);' -p k5-net-relay --test relay -- the_largest_forwarded
mutate "§6: a set deleted is not uncounted" $HB '        let s = self.sets.remove(key)?;
        self.size_out(s.size);' '        let s = self.sets.remove(key)?;' -p k5-net-relay --test relay -- the_largest_forwarded
mutate "§6: a resized set keeps its old size counted" $HB '                self.size_out(old);
                self.size_in(fig);' '                self.size_in(fig);' -p k5-net-relay --test relay -- the_largest_forwarded
mutate "§6: a resized set's new size is not counted" $HB '                self.size_out(old);
                self.size_in(fig);' '                self.size_out(old);' -p k5-net-relay --test relay -- the_largest_forwarded
mutate "§6: with no set, the largest is not the floor's" $HB '            .unwrap_or(size::FLOOR);' '            .unwrap_or(0);' -p k5-net-relay --test relay -- the_largest_forwarded
restore
echo "=== UNMUTATED"
for t in "-p k5-net --test relay -- a_jumbo_relayed eb3_" "-p k5-net-relay"; do
  # shellcheck disable=SC2086
  run $t
  st=$?
  echo "=== UNMUTATED [$t]: test exit $st"
  mutation_unmutated "UNMUTATED [$t]" "$st" "$KEEP/out"
done
mutation_finish
