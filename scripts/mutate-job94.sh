# Job 94's mutations (the Mac approver:; control §1; the release review's five
# points): a load of the Enclave's blob without its token handle, an access control not
# read back, an `s` left in the upper half, a digest other than the one shown, a
# signature used without its check, a carried approval taken without its check, a
# swapped blob taken, a routine change accepted with one approval of two, the standby
# key, a member's static keys or the rules left out of what entry 0 shows, a typed
# enrolment fingerprint not compared, a prompt not bounded, invite decide's member
# fingerprint dropped, and the test-only access controls on by default. Each must make every test named for it fail;
# unmutated they pass.
# Run from the repository root on a compute node: ON LINUX for the `mutate_linux` and
# `mutate_check` mutations, ON MACOS for the `mutate_mac` ones (the Secure Enclave);
# each run skips the other system's, and both runs must say every mutation they apply is
# caught. Each file is kept aside and put back. Each mutation is one command in the
# shape scripts/check-mutations.py reads: mutate_… "name" FILE 'text there now' 'text put
# in', then the runs that must catch it. The verdicts and the exit are
# scripts/lib/mutations.sh's ('every': each run named for a mutation must catch it): a
# run whose tests did not build ran no test, so a build error is never a catch.
#   bash scripts/mutate-job94.sh          every mutation of this system, then unmutated
#   bash scripts/mutate-job94.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-job94.sh prove    only the mutation meant to survive (a comment
#                                         changed, Linux) and its test unmutated: the
#                                         summary must say "1 survived" and the exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
OS="$(uname -s)"
E=crates/k5-enclave/src/enclave.rs
D=crates/k5-enclave/src/der.rs
A=crates/k5-net/src/tools/approver.rs
V=crates/k5-net/src/tools/approve.rs
L=crates/k5-roster/src/log.rs
C=crates/k5-enclave/Cargo.toml
M=crates/k5-net/src/tools/mod.rs
N=crates/k5-net/src/tools/network.rs
R=crates/k5-net/src/control.rs
FILES=("$E" "$D" "$A" "$V" "$L" "$C" "$M" "$N" "$R")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
# macOS: the Enclave itself (test-only access controls; no Touch ID on a compute Mac).
LOADS="-p k5-enclave --features dev-no-biometry --test enclave a_key_is_made_loads_back_as_itself_and_signs_what_verifies"
VECTOR="-p k5-enclave --features dev-no-biometry --test enclave the_vectors_p256_case_signed_by_the_enclave_verifies"
LOWS_MAC="-p k5-enclave --features dev-no-biometry --test enclave every_signature_leaves_with_s_in_the_lower_half"
ACL="-p k5-enclave --features dev-no-biometry --test enclave the_access_control_is_read_back_and_must_match"
# Linux: the plain parts and the tool.
LOWS="-p k5-enclave --lib der::tests::a_high_s_is_put_in_the_lower_half"
SAME="-p k5-net --lib tools::approver::tests::the_prompt_and_the_digest_come_from_the_same_bytes"
CARRIED="-p k5-net --lib tools::approver::tests::a_carried_approval_is_checked_over_this_body"
SWAP="-p k5-net --lib tools::approver::tests::a_key_file_reads_back_and_a_swapped_blob_is_refused"
BIRTH="-p k5-net --lib tools::approver::tests::a_birth_differing_in_a_rule_the_standby_or_a_members_s_is_shown_differently"
ADDS="-p k5-net --lib tools::approver::tests::an_add_differing_only_in_s_and_a_hub_change_are_shown_in_full"
BOUND="-p k5-net --lib tools::approver::tests::a_prompt_is_bounded_and_says_what_it_left_to_the_screen"
CN178="-p k5-net --test enrol_vectors cn178_replayed_from_the_references_record"
# Through real daemons: the test network (invite decide's member fingerprint).
NET="-p k5-net --test network a_test_network_is_made_by_its_tools_and_a_machine_joins_it"
# Through real daemons: two approvers, one approval of two refused by every machine.
TWO="-p k5-net --test network a_real_network_of_two_approvers_takes_both_for_a_routine_change"
n=0
# Each run is bounded, its build included (a watcher: macOS has no timeout(1)).
TEST_LIMIT=1800
said() { # status: a timeout (143, SIGTERM from the watcher) is a hang, which a
  # mutation's test catches
  if [ "$1" -eq 143 ]; then echo "$1 caught (timeout)"; else echo "$1"; fi
}
bounded() { # command...: its status, or 143 if it ran longer than TEST_LIMIT seconds
  "$@" &
  local pid=$! watcher rc
  (sleep "$TEST_LIMIT" && kill -TERM "$pid" 2>/dev/null) &
  watcher=$!
  wait "$pid"
  rc=$?
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  return "$rc"
}
run() { # what
  local rc st
  # shellcheck disable=SC2086
  bounded cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$(said "$rc")"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [$1] test exit $st"
  return "$rc"
}
check() { # the feature check: its own script; "a test ran" is its last line
  bash scripts/approver-feature-check.sh >"$KEEP/test-out.txt" 2>&1
  local rc=$?
  grep -E "FAILURE|judged|ships|refused" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [approver-feature-check] exit $rc"
  return "$rc"
}
CHECK_RAN='^approver-feature-check: judged [0-9]+'
skip() { # name system: whether this mutation is for another system, or not chosen
  n=$((n + 1))
  if [ "$ONLY" = prove ]; then [ "$1" = "$PROVE" ] || return 0
  elif [ "$1" = "$PROVE" ]; then return 0
  elif [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return 0 ;; esac
  fi
  [ "$2" = "$OS" ] || { echo "=== MUTATION $n: $1: for $2, skipped on $OS"; return 0; }
  return 1
}
apply_one() { # runner name file old new [+ file old new]... tests...
  local runner="$1" name="$2"; shift 2
  local edits=("$1" "$2" "$3") files=("$1"); shift 3
  while [ "${1:-}" = + ]; do
    edits+=(+ "$2" "$3" "$4"); files+=("$2"); shift 4
  done
  restore
  mutation_apply "$name" "${edits[@]}" || return 0
  echo "=== MUTATION $n: $name"
  local f
  for f in "${files[@]}"; do diff "$KEEP/$f" "$f" | head -16; done
  local t rc
  mutation_begin "$name" every
  for t in "$@"; do
    if [ "$runner" = check ]; then
      check | sed "s/^=== \[/=== MUTATION $n: [/"
      rc=${PIPESTATUS[0]}
      [ "$rc" -ne 0 ] || echo "=== MUTATION $n: NOT CAUGHT by [approver-feature-check]"
      mutation_saw "$rc" "$KEEP/test-out.txt" "" "$CHECK_RAN"
    else
      run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
      rc=${PIPESTATUS[0]}
      [ "$rc" -ne 0 ] || echo "=== MUTATION $n: NOT CAUGHT by [$t]"
      mutation_saw "$rc" "$KEEP/test-out.txt"
    fi
  done
  mutation_end
}
mutate_mac() { # name file old new [+ file old new]... tests...: on macOS only
  skip "$1" Darwin && return 0
  apply_one run "$@"
}
mutate_linux() { # name file old new [+ file old new]... tests...: on Linux only
  skip "$1" Linux && return 0
  apply_one run "$@"
}
mutate_check() { # name file old new: the feature check, on Linux
  skip "$1" Linux && return 0
  apply_one check "$@" feature
}
unmutated() { # test
  run "$1" | sed "s/^=== \[/=== UNMUTATED: [/"
  local rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$KEEP/test-out.txt"
}
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate_mac "the token handle dropped from a load (a new key made in its place)" \
  "$E" '            (kSecAttrTokenOID, blob.get()),
' '' \
  "$LOADS" "$VECTOR"
mutate_mac "the access control not compared at a load" \
  "$E" '    if unsafe { CFEqual(acl, want.get()) } == 0 {' '    if false && unsafe { CFEqual(acl, want.get()) } == 0 {' \
  "$ACL"
mutate_mac "s left in the upper half (the Enclave's signatures)" \
  "$D" '    let s = if s[..] > P256_HALF_ORDER[..] {' '    let s = if false && s[..] > P256_HALF_ORDER[..] {' \
  "$LOWS_MAC"
mutate_linux "s left in the upper half" \
  "$D" '    let s = if s[..] > P256_HALF_ORDER[..] {' '    let s = if false && s[..] > P256_HALF_ORDER[..] {' \
  "$LOWS"
mutate_linux "a digest other than the one shown is signed" \
  "$A" '            Prepared {
                reason,
                digest: shown.digest,
                record: *record,
            },
            shown,' '            Prepared {
                reason,
                digest: {
                    let mut d = shown.digest;
                    d[0] ^= 1;
                    d
                },
                record: *record,
            },
            shown,' \
  "$SAME"
mutate_linux "the approver's signature used without its check" \
  "$A" '    token_verify(&record, prepared.digest(), &sig).map_err(|_| {' '    let _ = (&record, &sig);
    Ok::<(), ()>(()).map_err(|_| {' \
  "$SAME"
mutate_linux "a carried approval taken without its check over this body" \
  "$V" '        token_verify(record, digest, sig).map_err(|_| {' '        let _ = (record, digest, sig);
        Ok::<(), ()>(()).map_err(|_| {' \
  "$CARRIED" "$TWO"
mutate_linux "a swapped blob taken (its hash not compared)" \
  "$A" '        if p.hash(&[blob]) != hash {' '        if false && p.hash(&[blob]) != hash {' \
  "$SWAP"
mutate_linux "a routine change accepted with one approval of two" \
  "$L" '        Change::AddMember(_) | Change::SetRules(_) | Change::SetLeases(_) => routine,' '        Change::AddMember(_) | Change::SetRules(_) | Change::SetLeases(_) => routine.min(1),' \
  "$TWO"
mutate_linux "the standby key left out of entry 0's screen and prompt (the signer's shown)" \
  "$N" '        hybrid_fp(p, &st.standby)' '        hybrid_fp(p, &st.signer)' \
  + "$A" '        super::hybrid_fp(p, &st.standby),' '        super::hybrid_fp(p, &st.signer),' \
  "$BIRTH"
mutate_linux "a member's fingerprint over its name and addresses only (no S, ekS, keys)" \
  "$M" '    fp128(p, b"k5net member record", &b)' '    fp128(p, b"k5net member record", &b[..70])' \
  "$BIRTH" "$ADDS"
mutate_linux "the rules' fingerprint over their count only" \
  "$M" '    fp128(p, b"k5net rules", &b)' '    fp128(p, b"k5net rules", &b[..2])' \
  "$BIRTH"
mutate_linux "a typed enrolment fingerprint not compared with the record's" \
  "$N" '    if super::enrol_fp(p, network_id, &record) != fp {' '    if false && super::enrol_fp(p, network_id, &record) != fp {' \
  "$CN178" "$TWO"
mutate_linux "a prompt not bounded" \
  "$A" '        if t.chars().count() + 2 + part.chars().count() + tail.chars().count() > MAX_PROMPT {' '        if false {' \
  "$BOUND"
mutate_linux "invite decide says no member record fingerprint" \
  "$R" '            let text = match (command, add_record_fp(&bytes)) {' '            let text = match (command, None::<String>) {' \
  "$NET"
mutate_check "the test-only access controls on by default" \
  "$C" 'default = []' 'default = ["dev-no-biometry"]'
mutate_linux "a comment worded otherwise (meant to survive)" \
  "$A" '    /// The prompt'"'"'s text.' '    /// The text of the prompt.' \
  "$SAME"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "$SAME"
elif [ "$OS" = Darwin ]; then
  for t in "$LOADS" "$VECTOR" "$LOWS_MAC" "$ACL"; do unmutated "$t"; done
else
  for t in "$LOWS" "$SAME" "$CARRIED" "$SWAP" "$BIRTH" "$ADDS" "$BOUND" "$CN178" "$NET" "$TWO"; do unmutated "$t"; done
  check | sed "s/^=== \[/=== UNMUTATED: [/"
  mutation_unmutated "UNMUTATED: [approver-feature-check]" "${PIPESTATUS[0]}" "$KEEP/test-out.txt" "" "$CHECK_RAN"
fi
mutation_finish
