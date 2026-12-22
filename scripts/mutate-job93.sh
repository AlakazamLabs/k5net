# Job 93's mutations. Each must make its test fail; unmutated they pass. Run from the
# repository root on a compute node, with the item to run (`bash scripts/mutate-job93.sh
# 2`) or none for all; each file is kept aside and put back. Each mutation is one command
# in the shape scripts/check-mutations.py reads: mutate "name" FILE 'text there now'
# 'text put in', then the item and the cargo test arguments that must catch it.
#   - Item 1, the macOS root helper (crates/k5-net/src/helper.rs): its rules, each left
#     out in turn, and the judge skipped altogether.
#   - Item 2, the log (docs/logging.md): an inner address logged (the daemon test's search
#     fails, and only it: the field's name is the table's); a field the table does not
#     have (the audit fails); SIGHUP no longer opening the log again (the rotation test).
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
H=crates/k5-net/src/helper.rs
D=crates/k5-net/src/daemon.rs
C=crates/k5-net/src/control.rs
FILES="$H $D $C"
KEEP=$(mktemp -d)
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # cargo test arguments
  timeout 30m cargo test --locked -p k5-net "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked|^error" "$KEEP/out" | cut -c1-220 | head -12
  return $st
}
mutate() { # name file old new item cargo-test-arguments...
  local name="$1" file="$2" old="$3" new="$4" item="$5"
  shift 5
  [ -z "$ONLY" ] || [ "$ONLY" = "$item" ] || return 0
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION: $name"
  run "$@"
  st=$?
  echo "=== MUTATION: $name: test exit $st"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
mutate "a default route allowed" "$H" '            if prefix.is_default() || prefix.length() == 0 {' '            if false {' 1 --lib helper::tests::a_default_route_or_one_outside_the_mesh_is_refused
mutate "a route wider than the mesh allowed" "$H" 'inner.length() >= m.length() && m.contains' 'true && m.contains' 1 --lib helper::tests::a_default_route_or_one_outside_the_mesh_is_refused
mutate "a route through another interface allowed" "$H" '            if !opened.contains(&index) {' '            if false {' 1 --lib helper::tests::a_default_route_or_one_outside_the_mesh_is_refused
mutate "a tunnel address outside the mesh allowed" "$H" '                if !inside(mesh, &Prefix::host(a)) {' '                if false {' 1 --lib helper::tests::an_address_outside_the_mesh_or_a_bad_mtu_is_refused
mutate "the judge skipped" "$H" '    if let Err(why) = judge(mesh, opened, &r) {' '    if let Err(why) = Ok::<(), String>(()) {' 1 --lib helper::tests::the_loop_gets_its_utun_and_routes_and_refusals_through_the_pair
mutate "an inner address logged" "$D" '                        ("peers", &self.peers.len()),' '                        ("peers", &log::List(&self.cfg.addresses)),' 2 --features dev-static-peers --test daemon -- --nocapture
mutate "a field the table does not have" "$C" '                    Ok(true) => log::info("log-reopened", &[]),' '                    Ok(true) => log::info("log-reopened", &[("path", &"the file")]),' 2 --test log_audit
mutate "SIGHUP not opening the log again" "$C" '            if sig == k5net_io::process::SIGHUP {' '            if sig == -1 {' 2 --features dev-static-peers --test log_rotation -- --nocapture
restore
echo "=== UNMUTATED"
if [ -z "$ONLY" ] || [ "$ONLY" = 1 ]; then
  run --lib helper::tests
  st=$?
  echo "=== UNMUTATED item 1: test exit $st"
  mutation_unmutated "UNMUTATED item 1" "$st" "$KEEP/out"
fi
if [ -z "$ONLY" ] || [ "$ONLY" = 2 ]; then
  run --test log_audit
  st=$?
  echo "=== UNMUTATED item 2 (log_audit): test exit $st"
  mutation_unmutated "UNMUTATED item 2 (log_audit)" "$st" "$KEEP/out"
  run --features dev-static-peers --test daemon --test log_rotation -- --nocapture
  st=$?
  echo "=== UNMUTATED item 2 (daemon, log_rotation): test exit $st"
  mutation_unmutated "UNMUTATED item 2 (daemon, log_rotation)" "$st" "$KEEP/out"
fi
mutation_finish
