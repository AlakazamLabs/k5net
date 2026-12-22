# The standby tool's mutations (`k5net standby create` and `show`; k5-enclave's
# `encrypt` and the headless tests' `decrypt`; the approver directory kept out of Time
# Machine, and doctor's line for it; k5net-remove naming the kept standby; the feature
# check's decrypt gate). Each
# must make every test named for it fail; unmutated they pass.
# Run from the repository root on a compute node: ON LINUX for the `mutate_linux` and
# `mutate_check` mutations, ON MACOS for the `mutate_mac` ones (the Secure Enclave);
# each run skips the other system's, and both runs must say every mutation they apply is
# caught. Each file is kept aside and put back. Each mutation is one command in the
# shape scripts/check-mutations.py reads: mutate_… "name" FILE 'text there now' 'text put
# in', then the runs that must catch it (`remove` is dist/v0.1/test/remove-destdir-test.sh
# with the release k5net). The verdicts and the exit are scripts/lib/mutations.sh's
# ('every': each run named for a mutation must catch it): a run whose tests did not
# build ran no test, so a build error is never a catch.
#   bash scripts/mutate-standby-tool.sh          every mutation of this system, then unmutated
#   bash scripts/mutate-standby-tool.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-standby-tool.sh prove    only the mutation meant to survive (a comment
#                                           changed, Linux) and its test unmutated: the
#                                           summary must say "1 survived" and the exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
OS="$(uname -s)"
S=crates/k5-net/src/tools/standby.rs
A=crates/k5-net/src/tools/approver.rs
E=crates/k5-enclave/src/enclave.rs
R=crates/k5-net/src/units/k5net-remove
FILES=("$S" "$A" "$E" "$R")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
# Linux: the file's codec and the public line.
CODEC="-p k5-net --lib tools::standby::tests::the_sealed_file_reads_back_and_a_swapped_or_cut_one_is_refused"
LINE="-p k5-net --lib tools::standby::tests::the_public_line_is_the_configurations_standby_form"
DOCTOR="-p k5-net --lib tools::approver::tests::doctor_says_whether_the_approver_directory_is_kept_out_of_backups"
# macOS: the Enclave, through the tool's own files, and k5-enclave's seal.
CREATE="-p k5-net --features dev-approver-test --lib tools::standby::tests::enclave::create_seals_a_seed_that_opens_to_its_public_half_and_show_reprints_it"
SHOW="-p k5-net --features dev-approver-test --lib tools::standby::tests::enclave::show_refuses_a_swapped_blob_a_wrong_public_half_and_an_open_file"
TM="-p k5-net --lib tools::approver::tests::a_new_approver_directory_is_kept_out_of_time_machine"
SEAL="-p k5-enclave --features dev-no-biometry --test enclave a_seed_sealed_to_an_enclave_key_opens_with_that_key_alone"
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
# What a log holds when a test ran: the removal test's PASS and FAIL lines; a cargo
# test's `running N tests` (the helper's default, given as empty).
ran_of() { if [ "$1" = remove ]; then echo '^PASS |^FAIL '; fi; }
BIN=""
remove_test() { # the stand-in-root removal test with the release k5net; its exit
  if [ -z "$BIN" ]; then
    cargo build --release --locked -p k5-net --bin k5net >"$KEEP/build-out.txt" 2>&1 || { tail -5 "$KEEP/build-out.txt"; return 99; }
    BIN="${CARGO_TARGET_DIR:-$PWD/target}/release/k5net"
  fi
  bounded bash dist/v0.1/test/remove-destdir-test.sh "$BIN" crates/k5-net/src/units/k5net-remove >"$KEEP/test-out.txt" 2>&1
}
run() { # what
  local rc st
  if [ "$1" = remove ]; then
    remove_test
    rc=$?
    grep -E "^FAIL |^PASS .*approver|^remove-destdir-test: " "$KEEP/test-out.txt" | cut -c1-240
    echo "=== [remove-destdir-test] test exit $(said "$rc")"
    return "$rc"
  fi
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
      mutation_saw "$rc" "$KEEP/test-out.txt" "" "$(ran_of "$t")"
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
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$KEEP/test-out.txt" "" "$(ran_of "$1")"
}
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate_linux "a swapped blob taken (its hash not compared)" \
  "$S" '        if p.hash(&[blob]) != blob_hash {' '        if false && p.hash(&[blob]) != blob_hash {' \
  "$CODEC"
mutate_linux "a sealed seed of another length taken" \
  "$S" '        if sealed_len == 0 || sealed_len > MAX_SEALED || sealed.len() != sealed_len {' '        if sealed_len == 0 {' \
  "$CODEC"
mutate_linux "the public half's line without its newline (not the configuration's form)" \
  "$S" '    format!("standby {}\n", hex::encode(public))' '    format!("standby {}", hex::encode(public))' \
  "$LINE"
mutate_linux "k5net-remove says nothing of the kept standby" \
  "$R" '        if [ -e "$ROOT$APPROVER_DIR/standby.key" ]; then' '        if false; then' \
  remove
mutate_linux "doctor says ok for an approver directory left in the backups" \
  "$A" '        Ok(false) => (
            "fail",' '        Ok(false) => (
            "ok",' \
  "$DOCTOR"
mutate_check "the standby's seed opened with an access not taken from its file" \
  "$S" '    let access = access_of(file.access)?;
    let opened' '    let access = k5enclave::Access::TouchId;
    let opened'
mutate_mac "show takes a public half that is another standby's" \
  "$S" '    if p.hash(&[&public]) != file.standby_hash {' '    if false && p.hash(&[&public]) != file.standby_hash {' \
  "$SHOW"
mutate_mac "show takes a blob without the Enclave's check" \
  "$S" '    k5enclave::load(run, &j.file.blob, &j.file.enclave_public, j.access)' '    Ok::<(), k5enclave::Error>(())' \
  "$SHOW"
mutate_mac "something other than the seed sealed" \
  "$S" '    let sealed = k5enclave::encrypt(&made.public, &seed[..])' '    let sealed = k5enclave::encrypt(&made.public, &[0x42u8; 32][..])' \
  "$CREATE"
mutate_mac "a standby that is there written over" \
  "$S" '        if fs::symlink_metadata(dir.join(f)).is_ok() {' '        if false && fs::symlink_metadata(dir.join(f)).is_ok() {' \
  "$CREATE"
mutate_mac "a new approver directory left in Time Machine's backups" \
  "$A" '        if let Err(why) = exclude_from_backups(dir) {' '        if let Err(why) = Ok::<(), String>(()) {' \
  "$TM"
mutate_linux "a comment worded otherwise (meant to survive)" \
  "$S" '/// The sealed standby'"'"'s file in the approver directory.' '/// The file of the sealed standby in the approver directory.' \
  "$CODEC"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$CODEC"
elif [ "$OS" = Darwin ]; then
  for t in "$CREATE" "$SHOW" "$TM" "$SEAL"; do unmutated "$t"; done
else
  for t in "$CODEC" "$LINE" "$DOCTOR" remove; do unmutated "$t"; done
  check | sed "s/^=== \[/=== UNMUTATED: [/"
  mutation_unmutated "UNMUTATED: [approver-feature-check]" "${PIPESTATUS[0]}" "$KEEP/test-out.txt" "" "$CHECK_RAN"
fi
mutation_finish
