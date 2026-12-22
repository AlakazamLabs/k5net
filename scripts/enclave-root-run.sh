#!/usr/bin/env bash
# The Mac approver's Enclave tests AS ROOT (macOS): the run the gate can't make, since
# its Enclave tests run as the node's user. Needs a Secure Enclave; no Touch ID (the
# test-only access controls, feature dev-approver-test). Two ways to run it:
#
#   bash scripts/enclave-root-run.sh
#       from the repository root, as the user at the Mac's screen, who may run sudo
#       with no password (`sudo -n`): the tests are built as that user, then each test
#       binary is run with `sudo -n`, which sets SUDO_UID and SUDO_GID to that user.
#
#   sudo -S bash enclave-root-run.sh --bins DIR
#       already root, started by sudo from the account at the screen (euid 0, SUDO_UID
#       set): the test binaries are the ones built elsewhere by
#       scripts/enclave-root-build.sh (DIR holds them, its MANIFEST and the k5net
#       helper), run directly, with K5NET_TEST_HELPER naming DIR/k5net. Nothing is built
#       here, as root.
#
# What it judges (each binary's exit, and each named test's own "... ok" line):
# - k5-net's approver and standby Enclave tests, and tests/enclave_as_user.rs: as root,
#   the program's Enclave work runs in the helper as the sudo user (each test checks the
#   helper answers with that uid), the files stay root's.
# What it only reports: k5-enclave's own tests, run in-process as root (what the
# program did before the helper; no longer its path), for the record of whether root
# itself can make and use a test-only key (TestUserPresence has the flags of the default
# unlock, Touch ID or the password). Built elsewhere, its cv1 vector test can't find the
# vector file: reported, like the rest of that binary.
# On a tree with no tests/enclave_as_user.rs (main before the helper), every test above
# runs in-process as root, and is reported, not judged: the run then shows what root did
# before.
# Last line: `enclave-root-run: PASSED` or `FAILED` (or `REPORTED`, a tree with no
# helper), and the exit is 0 only for PASSED or REPORTED.
set -uo pipefail
die() { echo "REFUSED: $*"; echo "enclave-root-run: FAILED"; exit 2; }
[ "$(uname -s)" = Darwin ] || die "macOS only"
BINS=""
case "${1:-}" in
"") ;;
--bins) BINS="${2:-}"; [ -n "$BINS" ] || die "--bins needs a directory" ;;
*) die "usage: enclave-root-run.sh [--bins DIR]" ;;
esac
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

if [ -n "$BINS" ]; then
  # Already root, by sudo: the binaries built elsewhere.
  [ "$(id -u)" = 0 ] || die "--bins is the root run: start it with sudo from the account at the screen"
  [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != 0 ] || die "no SUDO_UID (or 0): start it with sudo from the account at the screen"
  BINS=$(cd "$BINS" && pwd) || die "no directory $BINS"
  [ -s "$BINS/MANIFEST" ] || die "$BINS/MANIFEST is missing: not a directory scripts/enclave-root-build.sh made"
  [ -x "$BINS/k5net" ] || die "$BINS/k5net, the helper, is missing"
  helper=$(sed -n 's/^helper //p' "$BINS/MANIFEST")
  [ "$helper" = 1 ] || [ "$helper" = 0 ] || die "$BINS/MANIFEST names no helper line"
  enclave_bins=$(sed -n 's/^enclave //p' "$BINS/MANIFEST" | sed "s|^|$BINS/|")
  net_bins=$(sed -n 's/^net //p' "$BINS/MANIFEST" | sed "s|^|$BINS/|")
  for b in $enclave_bins $net_bins; do [ -x "$b" ] || die "$b is missing"; done
  export K5NET_TEST_HELPER="$BINS/k5net"
  as_root() { "$@"; }
  echo "== root by sudo: SUDO_UID $SUDO_UID SUDO_GID ${SUDO_GID:-none}; the console user uid $(stat -f %u /dev/console); binaries from $BINS ($(sed -n 's/^commit //p' "$BINS/MANIFEST")); helper in that tree: $helper"
else
  # The user at the screen: build here, run with sudo -n.
  cd "$(git rev-parse --show-toplevel)" || exit 2
  [ "$(id -u)" != 0 ] || die "as root, run it with --bins DIR (binaries built as a user); never build as root"
  sudo -n true 2>/dev/null || die "sudo -n asks for a password here: this user can't run the tests as root"
  helper=0
  [ -f crates/k5-net/tests/enclave_as_user.rs ] && helper=1
  echo "== this user uid $(id -u) gid $(id -g); the console user uid $(stat -f %u /dev/console); helper in this tree: $helper"
  # The test binaries, built as this user: their paths from cargo's own record.
  built() { # json-file: each test executable, one per line
    python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        print(m["executable"])
' "$1"
  }
  k5net_targets=(--lib)
  [ "$helper" = 1 ] && k5net_targets+=(--test enclave_as_user)
  cargo test --locked --no-run --message-format=json -p k5-enclave --features dev-no-biometry \
    --lib --test enclave >"$W/enclave.json" 2>"$W/enclave.err" || { tail -20 "$W/enclave.err"; die "k5-enclave's tests did not build"; }
  cargo test --locked --no-run --message-format=json -p k5-net --features dev-approver-test \
    "${k5net_targets[@]}" >"$W/net.json" 2>"$W/net.err" || { tail -20 "$W/net.err"; die "k5-net's tests did not build"; }
  enclave_bins=$(built "$W/enclave.json")
  net_bins=$(built "$W/net.json")
  if [ "$helper" = 1 ]; then
    k5net_bin="${CARGO_TARGET_DIR:-$PWD/target}/debug/k5net"
    [ -x "$k5net_bin" ] || die "$k5net_bin, the helper, was not built"
    echo "== the helper: $k5net_bin"
  fi
  as_root() { sudo -n "$@"; }
fi
[ -n "$enclave_bins" ] && [ -n "$net_bins" ] || die "no test binary was found"

bad_bins=0
bad_tests=0
run_as_root() { # log binary args...: the binary run as root; its exit
  local log=$1
  shift
  as_root "$@" --test-threads 1 >"$log" 2>&1
}
echo "== k5-enclave's tests, in-process as root (reported, not judged)"
for b in $enclave_bins; do
  run_as_root "$W/e.log" "$b"
  rc=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at|^  left|^ right" "$W/e.log" | cut -c1-240
  echo "== $(basename "$b"): exit $rc (in-process as root)"
done

echo "== k5-net's Enclave tests as root"
: >"$W/net-all.log"
for b in $net_bins; do
  case "$(basename "$b")" in
  k5net_daemon*) set -- tools::approver tools::standby ;;
  *) set -- ;;
  esac
  run_as_root "$W/n.log" "$b" "$@"
  rc=$?
  cat "$W/n.log" >>"$W/net-all.log"
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at|^  left|^ right" "$W/n.log" | cut -c1-240
  echo "== $(basename "$b"): exit $rc"
  [ "$rc" = 0 ] || bad_bins=$((bad_bins + 1))
done
if [ "$helper" = 0 ]; then
  echo "enclave-root-run: REPORTED (no helper in this tree; $bad_bins of k5-net's binaries failed as root)"
  exit 0
fi
for t in tools::approver::tests::enclave::enroll_open_approve_swap_and_replace \
  tools::approver::tests::enclave::a_refused_touch_id_signs_nothing \
  tools::approver::tests::enclave::a_touch_id_or_password_key_opens_as_itself_and_as_nothing_else \
  tools::standby::tests::enclave::create_seals_a_seed_that_opens_to_its_public_half_and_show_reprints_it \
  tools::standby::tests::enclave::show_refuses_a_swapped_blob_a_wrong_public_half_and_an_open_file \
  tools::standby::tests::enclave::a_default_standby_records_touch_id_or_password \
  the_program_answers_through_the_frame the_helper_refuses_what_is_no_request \
  enclave::make_load_sign_and_decrypt_through_the_helper \
  enclave::the_enclaves_errors_come_back_typed \
  enclave::the_approvers_files_stay_this_processs_and_its_key_signs; do
  if grep -qE "^test $t \.\.\. ok$" "$W/net-all.log"; then
    echo "PASS as root: $t"
  else
    echo "FAIL as root: $t did not run and pass"
    bad_tests=$((bad_tests + 1))
  fi
done
fails=$((bad_bins + bad_tests))
if [ "$fails" = 0 ]; then
  echo "enclave-root-run: PASSED"
  exit 0
fi
# A failing named test fails its binary too: the two counts overlap. k5-enclave's own
# binaries (reported above) are in neither.
echo "enclave-root-run: FAILED ($bad_bins of k5-net's test binaries, $bad_tests named tests)"
exit 1
