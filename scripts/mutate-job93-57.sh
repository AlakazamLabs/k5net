# Job 93's items 5 and 7: mutations. Each must make its test fail; unmutated they pass.
# Run from the repository root on a compute node, with the item (`bash
# scripts/mutate-job93-57.sh 5` or `7`), none for both, or `prove` for the one mutation
# meant to survive (a comment changed), which must make this script fail. Each file is
# kept aside and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in',
# then the item and the test that must catch it (`cargo` and its arguments, `remove` for
# dist/v0.1/test/remove-destdir-test.sh with the release k5net, or `hostcheck` for
# dist/v0.1/test/signer-host-check-test.sh).
#   - Item 5, the pair's access rules (crates/k5-net/src/policy, dist/v0.1/pair-network.conf):
#     a member rule matching any member; a port range open above its low end; an echo
#     matching a rule of any protocol; the receiver's check passing every new flow in;
#     the example's rule opened to any member.
#   - Item 7, the sealed signer key and the host check: the key directory's signer key
#     used though a sealed one is set; a sealed key's group bit allowed (0444), a 0440
#     one in a folder others may enter or of another owner, group or folder owner, and the
#     brand-new key read by the old rule (0400 or 0600 alone); its plaintext
#     left allowed; `signer-key sealed` allowed for any role; `k5net key --signer` and
#     `network record` let through once sealed; the credstore left by k5net-remove; the
#     host check running a command that writes, offering sealing with no TPM, and
#     taking systemd 249.
# A verdict line for each, from scripts/lib/mutations.sh: CAUGHT (its test ran and
# failed, as a test), SURVIVED (its test passed), NOT APPLIED (the text is not there
# once), NO TEST RAN (no test result, or a failure with no failed result: a build that
# stopped, say). Unmutated, each test must pass. The helper's summary line is the last,
# and the exit is 0 only if every mutation was CAUGHT and every unmutated run passed.
# `prove` runs its one mutation and the host check's unmutated run: the summary must say
# "1 survived" and the exit must be 1.
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
R=crates/k5-net/src/units/k5net-remove
PM=crates/k5-net/src/policy/mod.rs
PE=crates/k5-net/src/policy/engine.rs
PC=dist/v0.1/pair-network.conf
NR=crates/k5-net/src/node/run.rs
RUN=crates/k5-net/src/run.rs
CF=crates/k5-net/src/config.rs
NW=crates/k5-net/src/tools/network.rs
HC=dist/v0.1/signer-host-check.sh
FILES="$R $PM $PE $PC $NR $RUN $CF $NW $HC"
KEEP=$(mktemp -d)
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
BIN=""
# What a log holds when a test ran: a cargo test binary that ran one test or more (a
# `test result:` line comes for a binary that ran none too), or a shell test's PASS and
# FAIL lines.
RAN='^running [1-9][0-9]* tests?$|^PASS |^FAIL '

# Runs a test; its exit. "remove": the stand-in-root test with the release k5net;
# "hostcheck": the host check's test.
run() {
  if [ "$1" = hostcheck ]; then
    timeout 10m sh dist/v0.1/test/signer-host-check-test.sh >"$KEEP/out" 2>&1
    st=$?
    grep -E "^FAIL |^signer-host-check-test: " "$KEEP/out" | cut -c1-200 | head -8
    return $st
  fi
  if [ "$1" = remove ]; then
    if [ -z "$BIN" ]; then
      cargo build --release --locked -p k5-net --bin k5net >"$KEEP/build" 2>&1 || { tail -5 "$KEEP/build"; return 99; }
      BIN="${CARGO_TARGET_DIR:-$PWD/target}/release/k5net"
    fi
    timeout 20m bash dist/v0.1/test/remove-destdir-test.sh "$BIN" "$R" >"$KEEP/out" 2>&1
    st=$?
    grep -E "^FAIL |^remove-destdir-test: " "$KEEP/out" | cut -c1-200 | head -8
    return $st
  fi
  shift
  timeout 30m cargo test --locked "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|panicked at|^error" "$KEEP/out" | cut -c1-220 | head -10
  return $st
}

# Its test failed, as a test: a failed result, not a build that stopped.
failed() {
  grep -qE "^test result: FAILED|^remove-destdir-test: FAILED|^signer-host-check-test: FAILED" "$KEEP/out"
}

mutate() { # name file old new [+ file old new]... item test...
  local name="$1"
  shift
  local places=("$1" "$2" "$3")
  shift 3
  while [ "${1:-}" = + ]; do
    places+=(+ "$2" "$3" "$4")
    shift 4
  done
  local item="$1"
  shift
  if [ "$ONLY" = prove ]; then [ "$item" = prove ] || return 0
  elif [ "$item" = prove ] || { [ -n "$ONLY" ] && [ "$ONLY" != "$item" ]; }; then return 0
  fi
  restore
  mutation_apply "$name" "${places[@]}" || return 0
  echo "=== MUTATION: $name"
  : >"$KEEP/out"
  run "$@"
  st=$?
  mutation_begin "$name"
  # A failure with no failed result (a build that stopped) is no run of its test.
  if [ "$st" = 0 ] || failed; then
    mutation_saw "$st" "$KEEP/out" "" "$RAN"
  else
    echo "=== MUTATION: $name: exit $st with no failed result"
  fi
  mutation_end
}

unmutated() { # what test...
  local what="$1"
  shift
  : >"$KEEP/out"
  run "$@"
  st=$?
  mutation_unmutated "UNMUTATED $what" "$st" "$KEEP/out" 0 "$RAN"
}

mutate "a member rule matches any member" "$PM" '            Party::Member(id) => id == peer,' '            Party::Member(_) => true,' 5 cargo -p k5-net --test policy the_pair_policy_z_admits_ssh_from_m_alone
mutate "a port range open above its low end" "$PM" '        let range = |p: u16| rule.port_lo <= p && p <= rule.port_hi;' '        let range = |p: u16| rule.port_lo <= p;' 5 cargo -p k5-net --test policy the_pair_policy_z_admits_ssh_from_m_alone
mutate "an echo matches a rule of any protocol" "$PM" '            (1, Kind::Echo) => true,' '            (_, Kind::Echo) => true,' 5 cargo -p k5-net --test policy the_pair_policy_z_admits_ssh_from_m_alone
mutate "the receiver passes every new flow in" "$PE" '            .step(key, from, seg, now, &|end| rules.allows_end(&me, &key, end))' '            .step(key, from, seg, now, &|end| dir == Dir::In || rules.allows_end(&me, &key, end))' 5 cargo -p k5-net --test policy the_pair_policy_z_admits_ssh_from_m_alone
mutate "the example's rule opened to any member" "$PC" 'rule member:m member:z tcp 22' 'rule member:m any tcp 22' 5 cargo -p k5-net --lib tools::network::tests::the_pair_example
mutate "the key directory's signer key used though sealed" "$NR" '            (KeyKind::Signer, Some(sealed), _) => read_sealed_key(sealed, with),' '            (KeyKind::Signer, Some(_), Some(dir)) => read_signing_key(dir, with),' 7 cargo -p k5-net --lib node::tests::a_sign_now_with_a_sealed
mutate "a sealed key's group bit allowed" "$NR" '    if mode == 0o400 || mode == 0o600 {' '    if mode == 0o400 || mode == 0o600 || mode == 0o444 {' 7 cargo -p k5-net --lib node::tests::a_sealed_key
mutate "a sealed 0440 key in a folder others may enter allowed" "$NR" '    if dir_mode & 0o007 != 0 {' '    if dir_mode & 0o002 != 0 {' 7 cargo -p k5-net --lib node::tests::a_sealed_key
mutate "a sealed 0440 key of any owner allowed" "$NR" '    if !ours(uid, euid) {' '    if false && !ours(uid, euid) {' 7 cargo -p k5-net --lib node::tests::the_sealed_key_rule
mutate "a sealed 0440 key of any group allowed" "$NR" '    if !ours(gid, egid) {' '    if false && !ours(gid, egid) {' 7 cargo -p k5-net --lib node::tests::the_sealed_key_rule
mutate "a sealed 0440 key in a folder of any owner allowed" "$NR" '    if !ours(dir_uid, euid) {' '    if false && !ours(dir_uid, euid) {' 7 cargo -p k5-net --lib node::tests::the_sealed_key_rule
mutate "the sealed next key read by the old rule" "$NR" '                read_sealed_key_named(dir, NEXT_SIGNER_KEY)' '                read_key_named(dir, NEXT_SIGNER_KEY, &[0o400, 0o600], "")' 7 cargo -p k5-net --lib node::tests::a_sealed_next_signer_key
mutate "the plaintext left beside the sealed key allowed" "$RUN" '    if plain.symlink_metadata().is_ok() {
        return Err(format!(' '    if false && plain.symlink_metadata().is_ok() {
        return Err(format!(' 7 cargo -p k5-net --lib run::tests::a_sealed_signer_key
mutate "signer-key sealed allowed for any role" "$CF" '    if c.signer_key_sealed && c.role != Role::Signer {' '    if false && c.signer_key_sealed && c.role != Role::Signer {' 7 cargo -p k5-net --lib config::tests::a_sealed_signer_key
mutate "k5net key --signer let through once sealed" "$RUN" '    if sealed != (signer && cfg.signer_key_sealed) {' '    if false && sealed != (signer && cfg.signer_key_sealed) {' 7 cargo -p k5-net --lib run::tests::a_sealed_signer_key
mutate "a record made though the sealed key won't open" "$NW" '    let sealed = if cfg.signer_key_sealed {' '    let sealed = if false && cfg.signer_key_sealed {' 7 cargo -p k5-net --lib tools::network::tests::no_record_when
mutate "the credstore left by k5net-remove" "$R" ' /etc/k5net-signer-credstore /etc/systemd' ' /etc/systemd' 7 remove
mutate "the host check runs a command that writes" "$HC" 'show nft list ruleset' 'show nft flush ruleset' 7 hostcheck
mutate "sealing offered with no TPM" "$HC" '[ -n "$tpm" ] || why="no TPM device"' ':' 7 hostcheck
mutate "systemd 249 taken" "$HC" '[ "$sdv" -ge 250 ] ||' '[ "$sdv" -ge 240 ] ||' 7 hostcheck
mutate "a comment changed (meant to survive)" "$HC" '# send back its whole output. It changes nothing on the host:' '# send back its whole output. It changes nothing on this host:' prove hostcheck
restore
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "item 7 (signer-host-check-test)" hostcheck
else
  if [ -z "$ONLY" ] || [ "$ONLY" = 5 ]; then
    unmutated "item 5 (the pair policy, the example's rules)" cargo -p k5-net --test policy
    unmutated "item 5 (the example's rules)" cargo -p k5-net --lib tools::network::tests
  fi
  if [ -z "$ONLY" ] || [ "$ONLY" = 7 ]; then
    unmutated "item 7 (k5-net lib: node, run, config, network)" cargo -p k5-net --lib -- node::tests run::tests config::tests tools::network::tests
    unmutated "item 7 (remove-destdir-test)" remove
    unmutated "item 7 (signer-host-check-test)" hostcheck
  fi
fi
mutation_finish
