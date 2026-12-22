# Names for machines (the release review's three conditions): each mutation must
# make the tests named for it fail; unmutated they pass. The files are changed in this
# job's copy only and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in'
# WHICH, WHICH being names (k5-net's names:: unit tests), helper (the macOS helper's
# tests, on any system), units (the systemd units' test), node (k5-node's policy
# tests), net (the test network through real daemons) or remove (k5net-remove's
# stand-in-root test with the release k5net).
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
NM=crates/k5-net/src/names.rs
H=crates/k5-net/src/helper.rs
R=crates/k5-net/src/node/run.rs
U=crates/k5-net/src/units/k5net.service
RM=crates/k5-net/src/units/k5net-remove
ND=crates/k5-node/src/node.rs
FILES="$NM $H $R $U $RM $ND"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
RAN='^running [1-9][0-9]* tests?$|^PASS |^FAIL '
BIN=""
run() { # which
  case "$1" in
    names) set -- -p k5-net --lib -- names:: ;;
    helper) set -- -p k5-net --lib -- helper:: ;;
    units) set -- -p k5-net --lib -- service_unit_tests ;;
    node) set -- -p k5-node --test policy -- the_policy_gives_each_member_its_name ;;
    net) set -- -p k5-net --test network -- a_test_network_is_made_by_its_tools_and_a_machine_joins_it ;;
    remove)
      if [ -z "$BIN" ]; then
        cargo build --release --locked -p k5-net --bin k5net >"$KEEP/build" 2>&1 || { tail -5 "$KEEP/build"; return 99; }
        BIN="${CARGO_TARGET_DIR:-$PWD/target}/release/k5net"
      fi
      timeout 20m bash dist/v0.1/test/remove-destdir-test.sh "$BIN" "$RM" >"$KEEP/out" 2>&1
      st=$?
      grep -E "^FAIL |hosts" "$KEEP/out" | cut -c1-200 | head -8
      return $st ;;
  esac
  timeout 30m cargo test --locked --no-fail-fast "$@" --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|panicked at|^error(\[|:)" "$KEEP/out" | cut -c1-220 | head -8
  return $st
}
failed() { grep -qE "^test result: FAILED|^FAIL |FAILED" "$KEEP/out"; }
mutate() { # name file old new which
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  st=$?
  mutation_begin "$1"
  if [ "$st" = 0 ] || failed; then
    mutation_saw "$st" "$KEEP/out" "" "$RAN"
  else
    echo "=== MUTATION: $1: exit $st with no failed result"
  fi
  mutation_end
}
# Condition 1: names from the roster alone, one name one member.
mutate "an address of two names taken" $NM '        if let Some((_, other)) = seen.iter().find(|(a, nm)| *a == addr && nm != name) {' '        if let Some((_, other)) = seen.iter().find(|_| false) {' names
mutate "an address outside the mesh taken" $NM '        if !mesh
            .iter()
            .any(|p| p.addr().is_ipv4() == addr.is_ipv4() && p.contains(addr))' '        if false && !mesh
            .iter()
            .any(|p| p.addr().is_ipv4() == addr.is_ipv4() && p.contains(addr))' names
mutate "the helper writes before the judge" $H '            if let Err(r) = crate::names::judge(&block, mesh) {' '            if let Err(r) = Ok::<(), crate::names::Refused>(()) {' helper
mutate "the node gives no name" $ND '                name: m.name,' '                name: [0; 32],' node
# Condition 2: the block file written by the daemon alone; the oneshot alone writes /etc.
mutate "the block file's folder taken from anyone" $NM '    if !dm.file_type().is_dir() || dm.uid() != owner || dm.mode() & 0o022 != 0 {' '    if !dm.file_type().is_dir() {' names
mutate "the daemon's own unit can write /etc" $U 'ProtectSystem=strict' 'ProtectSystem=strict
ReadWritePaths=/etc' units
# Condition 3: never written over another tool's edit; every byte outside the markers kept.
mutate "the hosts file renamed over an edit made since the read" $NM '        if now != text {' '        if false && now != text {' names
mutate "the lines after the block dropped" $NM '            out.push_str(&lines[e + 1..].concat());' '            let _ = &lines[e + 1..];' names
# The daemon gives its block; k5net-remove takes it out.
mutate "the daemon gives no names" $R '        let Some(sink) = self.names.clone() else {' '        let Some(sink) = None::<std::sync::Arc<dyn crate::names::Sink>> else {' net
mutate "k5net-remove leaves the names block" $RM '    if names_there; then
        if [ -x' '    if false; then
        if [ -x' remove
restore
for w in names helper units node net remove; do
  echo "=== UNMUTATED: $w"
  run "$w"
  mutation_unmutated "UNMUTATED $w" "$?" "$KEEP/out" 0 "$RAN"
done
mutation_finish
