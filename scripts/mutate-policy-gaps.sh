# The policy audit's gaps 2, 4, 5, 6 and 7: §2 through
# real handshakes (AN13, AN28), the 10-a-second limit on "administratively prohibited"
# (§3.2), §6's per-peer drops by reason in the status and the metrics, AB1 and AB3 on the
# direct path, and §3.1 as a differential target against the reference. Each mutation
# must make its tests fail; unmutated they pass. The files are changed in this job's copy
# only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
PC=crates/k5-control/src/policy.rs
D=crates/k5-net/src/dataplane.rs
F=crates/k5-net/src/policy/form.rs
M=crates/k5-net/src/policy/mod.rs
C=crates/k5-net/src/control.rs
ME=crates/k5-net/src/metrics.rs
FILES="$PC $D $F $M $C $ME"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # cargo test arguments
  timeout 20m cargo test --locked -p k5-net --no-fail-fast "$@" >"$KEEP/out" 2>&1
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
mutate "§2: a member no rule connects is admitted" $PC '    } else if may_talk(rules, role_of, a, b) {' '    } else if true {' --test policy_sessions an13_
mutate "a suspended member is no door at the hub" $D '        m.suspended = suspended;' '        m.suspended = false;' --test policy_sessions an28_
mutate "§3.2: every refusal answered, no limit" $D '        if !self.peers[k].refuse_icmp.take(now_ms) {' '        if false {' --test policy administratively_prohibited
mutate "§6: the status names no reason" $C '        .map(|(r, n)| format!("{r} {n}"))' '        .map(|(_, n)| format!("{n}"))' --lib policy_dropped
mutate "§6: the status's JSON gives no reason" $C '        j.key(r).num(n);' '        let _ = (r, n);' --lib policy_dropped
mutate "§6: the metrics give no drops" $ME '                "k5net_policy_dropped_total",
                &[("peer", &hex::encode(peer)), ("reason", reason)],' '                "k5net_policy_dropped_other",
                &[("peer", &hex::encode(peer)), ("reason", reason)],' --lib the_access_rules_drops
mutate "§1 on the direct path: a port range open above its high end" $M '        let range = |p: u16| rule.port_lo <= p && p <= rule.port_hi;' '        let range = |p: u16| rule.port_lo <= p;' --test policy direct_path
mutate "§3.1 against the reference: a routing header passes" $F '            ROUTING => return Err(Drop::RoutingHeader),' '            ROUTING => break,' --test policy_differential
restore
echo "=== UNMUTATED"
for t in "--test policy_sessions" "--test policy" "--test policy_differential" "--lib -- policy_dropped the_access_rules_drops"; do
  # shellcheck disable=SC2086
  run $t
  st=$?
  echo "=== UNMUTATED [$t]: test exit $st"
  mutation_unmutated "UNMUTATED [$t]" "$st" "$KEEP/out"
done
mutation_finish
