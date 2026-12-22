# Job 93's items 3 and 4: mutations. Each must make its test fail; unmutated they pass.
# Run from the repository root on a compute node, with the item (`bash
# scripts/mutate-job93-34.sh 3` or `4`), none for both, or `prove` for the one mutation
# meant to survive (a comment changed), which must make this script fail. Each file is
# kept aside and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in',
# then the item and the test that must catch it (`cargo` and its arguments, or `remove`
# for dist/v0.1/test/remove-destdir-test.sh with the release k5net).
#   - Item 3, k5net-remove (crates/k5-net/src/units/k5net-remove): the signer's service
#     left out; the journal files left; the macOS user left; a process that is still
#     running not waited for.
#   - Item 4, the receive path (crates/k5-p, crates/k5-net): the named peer not cleared
#     at datagram_in_place (N1); each of the receive tables' and the gate's deadlines
#     named again (N3); the timer pass's catch taken away (N2); a cookie reply padded,
#     to a cookie request and under load (the reply-size test).
# A verdict line for each, from scripts/lib/mutations.sh: CAUGHT (its test ran and
# failed, as a test), SURVIVED (its test passed), NOT APPLIED (the text is not there
# once), NO TEST RAN (no test result, or a failure with no failed result: a build that
# stopped, say). Unmutated, each test must pass. The helper's summary line is the last,
# and the exit is 0 only if every mutation was CAUGHT and every unmutated run passed.
# `prove` runs its one mutation and item 3's unmutated run: the summary must say
# "1 survived" and the exit must be 1.
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
R=crates/k5-net/src/units/k5net-remove
E=crates/k5-p/src/endpoint.rs
DP=crates/k5-net/src/dataplane.rs
FILES="$R $E $DP"
KEEP=$(mktemp -d)
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
BIN=""
# What a log holds when a test ran: a cargo test binary that ran one test or more (a
# `test result:` line comes for a binary that ran none too), or the remove test's PASS
# and FAIL lines.
RAN='^running [1-9][0-9]* tests?$|^PASS |^FAIL '

# Runs a test; its exit. "remove": the stand-in-root test with the release k5net.
run() {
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
  grep -qE "^test result: FAILED|^remove-destdir-test: FAILED" "$KEEP/out"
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

mutate "the signer's service left out" "$R" '    UNITS="k5net.service k5net-signer.service k5net-hosts.path k5net-hosts.service"' '    UNITS="k5net.service k5net-hosts.path k5net-hosts.service"' 3 remove
mutate "the journal files left" "$R" '            for d in $(journals); do remove_path "$d"; done' '            :' 3 remove
mutate "the macOS user left" "$R" '        if dscl_there /Users/_k5net; then
            if sys dscl . -delete /Users/_k5net;' '        if false; then
            if sys dscl . -delete /Users/_k5net;' 3 remove
mutate "a running process not waited for" "$R" '        [ "$n" -lt "$WAIT" ] || return 1' '        return 0' 3 remove
mutate "the named peer kept outside an envelope (N1)" "$E" '        // panic a caller caught inside a relayed packet'"'"'s handling cannot leave it set.
        self.named = None;' '        // panic a caller caught inside a relayed packet'"'"'s handling cannot leave it set.' 4 cargo -p k5-p --test endpoint a_panic_inside_a_relayed_packet
mutate "the fragment tables' deadline named (N3)" "$E" '            .chain(Some(self.responder.next_rotation_ms()))' '            .chain(Some(self.responder.next_rotation_ms()))
            .chain(self.responder.tables_deadline())' 4 cargo -p k5-p --test receive_bounds
mutate "the gate's deadline named (N3)" "$E" '            .chain(Some(self.responder.next_rotation_ms()))' '            .chain(Some(self.responder.next_rotation_ms()))
            .chain(self.gate.next_deadline())' 4 cargo -p k5-p --test receive_bounds
mutate "the timer pass not caught (N2)" "$DP" '            let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                #[cfg(feature = "dev-static-peers")]
                assert!(
                    !c.panic_on_timers,' '            let caught = Ok::<bool, ()>((|| {
                #[cfg(feature = "dev-static-peers")]
                assert!(
                    !c.panic_on_timers,' + "$DP" '                ran
            }));
            let ran = caught.unwrap_or_else(|_| {' '                ran
            })());
            let ran = caught.unwrap_or_else(|_| {' 4 cargo -p k5-net --features dev-static-peers --test dataplane a_panic_in_the_timer_pass
mutate "a cookie reply to a cookie request padded" "$E" '                    Ok(reply) => {
                        out.send.push(Datagram {
                            to: To::Source(source),
                            session: None,
                            bytes: reply.to_vec(),' '                    Ok(reply) => {
                        out.send.push(Datagram {
                            to: To::Source(source),
                            session: None,
                            bytes: [&reply[..], &[0u8; 8][..]].concat(),' 4 cargo -p k5-p --test reply_size
mutate "a cookie reply under load padded" "$E" '            Ok(InitAnswer::CookieReply(reply)) => {
                out.send.push(Datagram {
                    to: To::Source(source),
                    session: None,
                    bytes: reply.to_vec(),' '            Ok(InitAnswer::CookieReply(reply)) => {
                out.send.push(Datagram {
                    to: To::Source(source),
                    session: None,
                    bytes: [&reply[..], &[0u8; 1400][..]].concat(),' 4 cargo -p k5-p --test reply_size
mutate "a comment changed (meant to survive)" "$R" '#   sudo sh k5net-remove           says what is there, removes nothing (exit 2)' '#   sudo sh k5net-remove           says what is here, removes nothing (exit 2)' prove remove
restore
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "item 3 (remove-destdir-test)" remove
else
  if [ -z "$ONLY" ] || [ "$ONLY" = 3 ]; then
    unmutated "item 3 (remove-destdir-test)" remove
  fi
  if [ -z "$ONLY" ] || [ "$ONLY" = 4 ]; then
    unmutated "item 4 (k5-p endpoint, receive_bounds, reply_size)" cargo -p k5-p --test endpoint --test receive_bounds --test reply_size
    unmutated "item 4 (k5-net dataplane)" cargo -p k5-net --features dev-static-peers --test dataplane a_panic
  fi
fi
mutation_finish
