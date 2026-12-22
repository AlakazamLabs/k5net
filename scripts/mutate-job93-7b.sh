# Job 93's sealed-key follow-up (the release review's three conditions):
# mutations. Each must make its test fail; unmutated they pass. Run from the repository
# root on a compute node, with the condition (`bash scripts/mutate-job93-7b.sh 1`, `2` or
# `3`), none for all, or `prove` for the one mutation meant to survive (a comment
# changed), which must make this script fail. Each file is kept aside and put back. Each
# mutation is one command in the shape scripts/check-mutations.py reads: mutate "name"
# FILE 'text there now' 'text put in', then the condition and the test that must catch
# it (`cargo` and its arguments, `sealed` for dist/v0.1/test/sealed-key-test.sh with the
# release k5net, or `hostcheck` for dist/v0.1/test/signer-host-check-test.sh).
#   - 1, a key kept as a file: the daemon's walk of the folders above skipped; a folder
#     above owned by the signer's user let through (daemon, host check); the host check's
#     walk skipped; the daemon's start not checking the key file at all.
#   - 2, never in argv, env or a file: the key written to a file before it is sealed;
#     the key handed over in the environment.
#   - 3, a credential that won't open: the daemon starting though it can't be read;
#     decrypt's failure not seen; the opened key not checked against the one made.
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
SE=crates/k5-net/src/sealed.rs
RUN=crates/k5-net/src/run.rs
HC=dist/v0.1/signer-host-check.sh
FILES="$SE $RUN $HC"
KEEP=$(mktemp -d)
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
# What a log holds when a test ran: a cargo test binary that ran one test or more (a
# `test result:` line comes for a binary that ran none too), or a shell test's PASS and
# FAIL lines.
RAN='^running [1-9][0-9]* tests?$|^PASS |^FAIL '

# Runs a test; its exit. "sealed": the sealed-key test with the release k5net (built
# for each mutation: the mutations are in it); "hostcheck": the host check's test.
run() {
  if [ "$1" = hostcheck ]; then
    timeout 10m sh dist/v0.1/test/signer-host-check-test.sh >"$KEEP/out" 2>&1
    st=$?
    grep -E "^FAIL |^signer-host-check-test: " "$KEEP/out" | cut -c1-200 | head -8
    return $st
  fi
  if [ "$1" = sealed ]; then
    cargo build --release --locked -p k5-net --bin k5net >"$KEEP/build" 2>&1 || { tail -5 "$KEEP/build"; return 99; }
    timeout 20m sh dist/v0.1/test/sealed-key-test.sh "${CARGO_TARGET_DIR:-$PWD/target}/release/k5net" >"$KEEP/out" 2>&1
    st=$?
    grep -E "^FAIL |^sealed-key-test: " "$KEEP/out" | cut -c1-200 | head -8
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
  grep -qE "^test result: FAILED|^sealed-key-test: FAILED|^signer-host-check-test: FAILED" "$KEEP/out"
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

mutate "the daemon's walk of the folders above skipped" "$SE" '    for d in above {' '    for d in above.iter().take(0) {' 1 cargo -p k5-net --lib sealed::tests
mutate "a folder above owned by the signer's user let through (daemon)" "$SE" '        if d.uid != 0 {' '        if d.uid != 0 && d.uid != euid {' 1 cargo -p k5-net --lib sealed::tests
mutate "the host check's walk skipped" "$HC" 'walk /var/lib
' ': /var/lib
' 1 hostcheck
mutate "a folder above owned by k5net-signer let through (host check)" "$HC" '        if [ "$2" != "$ROOTUID" ]; then' '        if [ "$2" != "$ROOTUID" ] && [ "$2" != "${suid:-none}" ]; then' 1 hostcheck
mutate "the daemon's start not checking a key file" "$RUN" '        if let Err(why) = crate::sealed::check_plain_signer_key(&cfg, k5net_io::process::euid()) {' '        if let Err(why) = Ok::<(), String>(()) {' 1 sealed
mutate "the key written to a file before it is sealed" "$SE" '    let sealed = encrypt_named(&file, out, name);' '    let _ = fs::write(dir.join("signer-key.plain"), &file[..]);
    let sealed = encrypt_named(&file, out, name);' 2 sealed
mutate "the key handed over in the environment" "$SE" '        .stdin(Stdio::piped())' '        .env("K5NET_SEALING", crate::hex::encode(&bytes[1..]))
        .stdin(Stdio::piped())' 2 sealed
mutate "the daemon starting though the sealed key can't be read" "$RUN" '        Err(e) => Err(format!(
            "`signer-key sealed`: {} could not be read ({e})",
            dir.join(node_run::key_name(KeyKind::Signer)).display()
        )),' '        Err(_) => Ok(Some(dir.to_path_buf())),' 3 sealed
mutate "decrypt's failure not seen" "$SE" '    if !status.success() {' '    if false && !status.success() {' 3 sealed
mutate "the opened key not checked against the one made" "$SE" '        if public_of(p, &back)? != public {' '        if public_of(p, &back)?.is_empty() {' 3 sealed
mutate "a comment changed (meant to survive)" "$HC" '# send back its whole output. It changes nothing on the host:' '# send back its whole output. It changes nothing on this host:' prove hostcheck
restore
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "condition 1 (signer-host-check-test)" hostcheck
else
  if [ -z "$ONLY" ] || [ "$ONLY" = 1 ]; then
    unmutated "condition 1 (sealed.rs)" cargo -p k5-net --lib sealed::tests
    unmutated "condition 1 (signer-host-check-test)" hostcheck
  fi
  unmutated "conditions 1 to 3 (sealed-key-test)" sealed
fi
mutation_finish
