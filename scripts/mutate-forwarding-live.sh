# Policy §3.3 while the tunnel is up (daemon.rs's forwarding_live and forwarding_tick,
# control.rs's forwarding_check): each mutation below must fail
# tests/host_forwarding_live.rs; unmutated it passes.
# - a switch turned on, on a host that doesn't allow it, read as off (no alarm);
# - a look that logs every time, not only on a change;
# - the not-allowed alarm a warning in doctor, not a failure;
# - the timer that never comes due again after its first look;
# - status --json without its forwarding_alarm key.
set -o pipefail
. scripts/lib/mutations.sh
D=crates/k5-net/src/daemon.rs
C=crates/k5-net/src/control.rs
KEEP=$(mktemp -d)
cp "$D" "$KEEP/daemon.rs" || exit 9
cp "$C" "$KEEP/control.rs" || exit 9
mutate() { # name file old new [+ file old new]...
  cp "$KEEP/daemon.rs" "$D" || exit 9
  cp "$KEEP/control.rs" "$C" || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-net --test host_forwarding_live --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked|^error" "$KEEP/out" | cut -c1-220 | head -12
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "not allowed read as off" "$D" '        Ok(Some(f)) if !f.any() => HostForwarding::Off,' '        Ok(Some(f)) if !f.any() || !allow => HostForwarding::Off,'
mutate "a line on every look" "$D" '        if !now.same_as(&self.forwarding) {' '        if !now.same_as(&self.forwarding) || now.alarm().is_some() {'
mutate "not allowed only a warning" "$C" '        Some(alarm) if f.fails() => check("forwarding", "fail", alarm),' '        Some(alarm) if f.fails() => check("forwarding", "warn", alarm),'
mutate "no look after the first" "$D" '        self.forwarding_due_ms = Some(now_ms + FORWARDING_EVERY_MS);' '        self.forwarding_due_ms = Some(u64::MAX);'
mutate "no forwarding_alarm in status's JSON" "$C" '            j.key("forwarding_alarm").str(a);' '            let _ = a;'
cp "$KEEP/daemon.rs" "$D" || exit 9
cp "$KEEP/control.rs" "$C" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-net --test host_forwarding_live --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test the_switches|^test result" "$KEEP/out" | cut -c1-220
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
