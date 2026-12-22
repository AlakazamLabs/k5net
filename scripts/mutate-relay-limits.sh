# The relay audit's gaps 3, 4 and 5: relay §6's numbers
# as settings that reach a hub (`relay-rate`, `relay-depth`, `relay-sets-per-peer`,
# `relay-sets`, `link-rate`); the hub's link, served by sending peer in turn (fair.rs's
# Link, EB3 through real loops); and the hub's counters and each set's in the status,
# `doctor` and the metrics. Each mutation must make its tests fail; unmutated they pass.
# The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
CF=crates/k5-net/src/config.rs
DA=crates/k5-net/src/daemon.rs
DP=crates/k5-net/src/dataplane.rs
FA=crates/k5-net-relay/src/fair.rs
C=crates/k5-net/src/control.rs
ME=crates/k5-net/src/metrics.rs
FILES="$CF $DA $DP $FA $C $ME"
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
mutate "§6: relay-sets-per-peer read and not kept" $CF '        "relay-sets-per-peer" => c.relay.per_peer = number(v, 1usize, 65_536)?,' '        "relay-sets-per-peer" => {
            number(v, 1usize, 65_536)?;
        }' -p k5-net --lib -- a_hubs_relay_limits
mutate "§6: the daemon gives its hub the defaults, not its settings" $DA '        settings.relay = self.cfg.relay.hub_config();' '' -p k5-net --features dev-static-peers --test daemon -- a_hubs_relay_settings
mutate "§6: the link always has room" $FA '        self.queue.bytes() == 0 && self.bucket.take(len, now_ms)' '        true' -p k5-net --test relay -- eb3_
mutate "§6: the queue's bound drops what arrives, not from the peer with the most" $FA '            if mine >= top_bytes {' '            if true {' -p k5-net --test relay -- eb3_
mutate "§6: the queue is never served" $DP '            c.relay_link_drain(now_ms);' '' -p k5-net --test relay -- eb3_
mutate "doctor: the failed source checks are not what it counts" $C '        sum(|c| c.source),' '        sum(|c| c.limit),' -p k5-net --lib -- a_hubs_sets_and_their_drops
mutate "the status's JSON: a set's source drops not given" $C '            .key("source")
            .num(n.source)' '            .key("source")
            .num(0)' -p k5-net --lib -- a_hubs_sets_and_their_drops
mutate "the metrics: a set's source drops not given" $ME '            ("source", c.source),' '            ("source", 0),' -p k5-net --lib -- a_hubs_relay_counters
restore
echo "=== UNMUTATED"
for t in "-p k5-net --lib -- a_hubs_relay a_hubs_sets_and_their_drops" "-p k5-net --features dev-static-peers --test daemon -- a_hubs_relay_settings" "-p k5-net --test relay -- eb3_" "-p k5-net-relay"; do
  # shellcheck disable=SC2086
  run $t
  st=$?
  echo "=== UNMUTATED [$t]: test exit $st"
  mutation_unmutated "UNMUTATED [$t]" "$st" "$KEEP/out"
done
mutation_finish
