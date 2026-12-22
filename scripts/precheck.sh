#!/usr/bin/env bash
# THE PRE-CHECK EVERY BUILDER RUNS before asking for a gate pair, on the COMMITTED tree:
#   scripts/precheck.sh                 the control-plane crates (the default)
#   scripts/precheck.sh k5-net k5-p     the crates named
# Each part prints its own "… exit N" line, every part is run whatever the ones before it
# did, and THE SCRIPT'S OWN EXIT STATUS IS THE FIRST NON-ZERO ONE: a wrapper that reads
# only the status reads a failure as a failure. Its last line says how many parts failed
# and which: "== pre-check result: N failed (steps …)".
#   --expect-fail <part>   a part that is KNOWN to fail on this tree (the one real case:
#                          "check", the workspace compile, on a branch whose base has an
#                          interface the daemon has not taken yet). Its failure is named
#                          in the last line and does not make the status non-zero; if it
#                          passes after all, that is named too, as a failure of the
#                          expectation. Nothing is silenced: the part runs and prints.
# It never formats (a job that formats and then checks reads its own formatting).
#
# After the format check it runs check.sh's step for the mutation scripts
# (scripts/check-mutations.py): whether every mutation of every mutation script in the
# tree still finds its text in the code, whichever crates were named.
#
# Beside fmt, clippy, check and the crates' tests it runs the steps of scripts/check.sh
# that read what a branch of these crates changes without a crate's test seeing it:
# today, the step in which the model's monitors (the copies in model/checker/) judge
# the logs the roster tests write for the tier 2 cases. A case, a definition word or a
# monitor that changes shows there and nowhere in "cargo test".
#
# The named crates' targets that --all-targets skips (test = false, or required
# features) are linted by name with scripts/skipped-targets.sh, as check.sh lints them.
#
# The named crates' documentation is built as check.sh's doc step builds it (rustdoc's
# warnings are errors): a doc link that no longer resolves, or resolves two ways, failed
# a gate after a pre-check that passed (job 91).
#
# When k5-net is one of the crates named, it also builds every test of k5-net that needs
# the feature dev-static-peers, and runs the ones check.sh runs on both systems (the
# library's, tests/daemon.rs, tests/app_socket.rs). "cargo test -p k5-net" alone leaves
# all of them out (they have required-features), so a daemon test that a change breaks
# passed the pre-check and failed the gate. And it lints k5-net with the feature
# dev-relay-hooks and runs the tests of tests/relay.rs that need it, each by its own
# "... ok" line (check.sh's step of that feature): the plain "cargo test" leaves them out.
#
# When k5-net or k5-p is one of the crates named (k5-net's data loop is built on k5-p), it
# also runs the rest of what check.sh runs of k5-net with test-only features: the data
# loop's tests (tests/dataplane.rs, tests/dataplane_alloc.rs, tests/lanes.rs, with
# dev-static-peers, on Linux and macOS alike), the log's rotation (tests/log_rotation.rs,
# with dev-static-peers), and check.sh's step of the feature dev-owed-events (no other
# manifest names it, a release build refuses it, k5-net linted with it, and its test run,
# by its own "... ok" line).
#
# When k5-p is one of the crates named, it also runs two steps of check.sh as they stand
# there (their lines up to the next step, as the monitor step below is taken): the step
# "k5-p with test-hooks" (k5-p linted with the feature, and tests/negatives.rs and
# tests/clocked.rs run with it: the plain "cargo test" runs clocked.rs without the tests
# behind the feature, and negatives.rs not at all), and the step "K5P interop" (the
# reference's driver against k5-p's example interop_peer, both ways, every run's checks
# and every oracle file counted). check.sh's interop step runs k5-p's own peer and
# nothing of k5-net, so naming k5-net alone does not run it.
#
# When k5-net-path is one of the crates named, it also runs scripts/paths-monitor.sh:
# the paths model's walks through the real path manager, judged by the model's monitor.
#
# Whichever crates are named, it runs check.sh's kit test that needs no build,
# dist/v0.1/test/boot-hold-destdir-test.sh: the run sheet's stage B under a stand-in root
# starts nothing at boot (no crate's test reads the sheet's commands).
set -uo pipefail
cd "$(dirname "$0")/.."
expected=()
names=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --expect-fail)
            [ "$#" -ge 2 ] || { echo "precheck.sh: --expect-fail needs the part's name" >&2; echo "pre-check arguments exit 2"; exit 2; }
            expected+=("$2")
            shift 2
            ;;
        *)
            # An argument that is no crate under crates/ would be checked as nothing: stop.
            if [ ! -f "crates/$1/Cargo.toml" ]; then
                echo "precheck.sh: '$1' is not a crate under crates/ (give crate names, as: scripts/precheck.sh k5-net k5-p)" >&2
                echo "pre-check arguments exit 2"
                exit 2
            fi
            names+=("$1")
            shift
            ;;
    esac
done
[ "${#names[@]}" -gt 0 ] || names=(k5-control k5-roster k5-signer k5-node)
crates=()
for name in "${names[@]}"; do crates+=(-p "$name"); done
named() { printf '%s\n' "${names[@]}" | grep -qx "$1"; }
# What this run checks, as the log's first line: a run that checked other crates than
# the ones a branch changed must not read as a pass for them.
echo "== pre-check of: ${names[*]}"

# Every part runs; what each ended with is kept for the last line and the exit status.
failed=()
known=()
surprised=()
first=0
part() { # name, then the command
    local name="$1" st
    shift
    "$@"
    st=$?
    echo "$name exit $st"
    local is_expected=no e
    for e in "${expected[@]+"${expected[@]}"}"; do [ "$e" = "$name" ] && is_expected=yes; done
    if [ "$is_expected" = yes ]; then
        if [ "$st" -ne 0 ]; then
            known+=("$name")
        else
            surprised+=("$name")
            [ "$first" -ne 0 ] || first=1
        fi
    elif [ "$st" -ne 0 ]; then
        failed+=("$name")
        [ "$first" -ne 0 ] || first=$st
    fi
}
for e in "${expected[@]+"${expected[@]}"}"; do
    case "$e" in
        "fmt check" | "mutation patterns" | clippy | "skipped targets" | check | test | doc | "k5-net dev-static-peers build" | "k5-net dev-static-peers test" | "k5-net relay test hooks" | "k5-net shared clock" | "k5-net release test key" | "k5-net data loop test" | "k5-net log rotation test" | "k5-net owed events" | "k5-p test hooks" | "k5-p interop" | "paths monitor" | "boot hold test" | "monitor step") ;;
        *) echo "precheck.sh: '$e' is not a part of the pre-check" >&2; echo "pre-check arguments exit 2"; exit 2 ;;
    esac
done

part "fmt check" cargo fmt --check "${crates[@]}"
# check.sh's step of the same name: a change of the code that a mutation of some
# mutation script is aimed at shows here, whichever crate it is in.
part "mutation patterns" python3 scripts/check-mutations.py
part "clippy" cargo clippy --locked "${crates[@]}" --all-targets -- -D warnings
# The targets --all-targets skips (test = false, or behind required features), linted by
# name: check.sh's first step runs the same script for every package.
part "skipped targets" bash scripts/skipped-targets.sh "${names[@]}"
# check.sh's exclusion: the Linux-only spike (raw TUN and namespace syscalls) is left
# out of the workspace check on macOS, as check.sh leaves it out there.
ws_exclude=()
[ "$(uname -s)" = Darwin ] && ws_exclude=(--exclude linux-tun-spike)
part "check" cargo check --locked --workspace "${ws_exclude[@]}" --all-targets
# With k5-net named, its tests/real_node.rs runs here (it needs no feature), as in
# check.sh's step "cargo test --locked (crates/)".
part "test" cargo test --locked "${crates[@]}" --no-fail-fast
# check.sh's doc step, for the crates named.
part "doc" env RUSTDOCFLAGS="-D warnings" cargo doc --locked "${crates[@]}" --no-deps
# check.sh's step of the feature dev-relay-hooks: k5-net linted with it, and the test
# of tests/relay.rs that uses its hook run with it.
relay_test_hooks() {
    local t log st
    local tests=(
        an_envelope_under_a_name_the_path_table_does_not_hold_is_dropped_not_judged_direct
        en40_c_lane_1_under_the_old_name_keeps_the_cookie
        en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark
    )
    cargo clippy --locked -p k5-net --all-targets --features dev-relay-hooks -- -D warnings || return
    log="$(mktemp)"
    cargo test --locked -p k5-net --features dev-relay-hooks --test relay -- --exact "${tests[@]}" 2>&1 | tee "$log"
    st=${PIPESTATUS[0]}
    [ "$st" -eq 0 ] || { rm -f "$log"; return "$st"; }
    # Each by its own line, as check.sh's step reads them.
    for t in "${tests[@]}"; do
        grep -qxF "test $t ... ok" "$log" || { echo "tests/relay.rs: $t did not run and pass with dev-relay-hooks"; rm -f "$log"; return 1; }
    done
    rm -f "$log"
}
# check.sh's step of the feature dev-shared-clock: k5-net linted with it, and the tests
# of tests/network.rs behind it run with it, alone.
shared_clock() {
    local t log st
    local tests=(
        the_shared_clock_moves_every_daemons_clock_at_once
        past_the_retiring_hold_the_host_signs_with_the_brand_new_key_with_no_restart
        a_held_reroot_applies_on_both_hubs_and_a_veto_at_one_reaches_the_other
    )
    cargo clippy --locked -p k5-net --all-targets --features dev-shared-clock -- -D warnings || return
    # Each in a process of its own: the offset one moves is the whole process's.
    for t in "${tests[@]}"; do
        log="$(mktemp)"
        cargo test --locked -p k5-net --features dev-shared-clock --test network -- --exact "$t" 2>&1 | tee "$log"
        st=${PIPESTATUS[0]}
        [ "$st" -eq 0 ] || { rm -f "$log"; return "$st"; }
        grep -qxF "test $t ... ok" "$log" || { echo "tests/network.rs: $t did not run and pass with dev-shared-clock"; rm -f "$log"; return 1; }
        rm -f "$log"
    done
}
if named k5-net; then
    part "k5-net dev-static-peers build" cargo test --locked -p k5-net --features dev-static-peers --no-run
    part "k5-net dev-static-peers test" cargo test --locked -p k5-net --features dev-static-peers --no-fail-fast --lib --test daemon --test app_socket
    part "k5-net relay test hooks" relay_test_hooks
    part "k5-net shared clock" shared_clock
    # check.sh's step of the feature dev-release-test-key: k5-net linted with it.
    part "k5-net release test key" cargo clippy --locked -p k5-net --all-targets --features dev-release-test-key -- -D warnings
fi
# check.sh's step of the feature dev-owed-events, as it stands there; its test is then
# read by its own line.
owed_events() {
    local t=node_send_acts_on_the_promotion_its_output_carries log st
    if grep -rn --include=Cargo.toml -F 'dev-owed-events' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
        echo "a manifest other than k5-net's names the dev-owed-events feature"
        return 1
    fi
    log="$(mktemp)"
    if cargo check -p k5-net --release --locked --features dev-owed-events >"$log" 2>&1; then
        echo "a release build of k5-net with dev-owed-events compiled"
        rm -f "$log"
        return 1
    fi
    if ! grep -qF 'the `dev-owed-events` feature is for tests only' "$log"; then
        cat "$log"
        echo "the release build with dev-owed-events failed, but not by its compile_error!"
        rm -f "$log"
        return 1
    fi
    rm -f "$log"
    cargo clippy -p k5-net --all-targets --locked --features dev-owed-events -- -D warnings || return
    log="$(mktemp)"
    cargo test -p k5-net --locked --features dev-owed-events --test relay -- --exact "$t" 2>&1 | tee "$log"
    st=${PIPESTATUS[0]}
    [ "$st" -eq 0 ] || { rm -f "$log"; return "$st"; }
    grep -qxF "test $t ... ok" "$log" || { echo "tests/relay.rs: $t did not run and pass with dev-owed-events"; rm -f "$log"; return 1; }
    rm -f "$log"
}
if named k5-net || named k5-p; then
    # check.sh runs these on Linux and on macOS alike (each system in its own block).
    part "k5-net data loop test" cargo test --locked -p k5-net --features dev-static-peers --test dataplane --test dataplane_alloc --test lanes -- --nocapture
    part "k5-net log rotation test" cargo test --locked -p k5-net --features dev-static-peers --test log_rotation -- --nocapture
    part "k5-net owed events" owed_events
fi
# A step of check.sh run as it stands there: the lines from the step whose title begins
# with the words given, up to the next step. A step that is no longer in check.sh under
# those words fails the part (9): it must not read as a pass.
check_step() { # the first words of the step's title in check.sh
    local title="$1" block
    block="$(awk -v t="step \"$title" 'index($0, t) == 1 {f=1; next} f && /^step /{exit} f' scripts/check.sh)"
    [ -n "$block" ] || { echo "no step of scripts/check.sh begins with: $title"; return 9; }
    (
        set -euo pipefail
        step() { echo "== $*"; }
        echo "== check.sh's step: $title"
        eval "$block"
    )
}
if named k5-p; then
    # k5-p linted with test-hooks, and tests/negatives.rs and tests/clocked.rs run with it.
    part "k5-p test hooks" check_step "k5-p with test-hooks: "
    # The reference's driver against k5-p's example interop_peer, as peer B and as peer A.
    part "k5-p interop" check_step "K5P interop: "
fi
if named k5-net-path; then
    # The paths model's walks through the real path manager (check.sh's step of the
    # same name): a change of the manager shows here and in no test of the crate.
    part "paths monitor" bash scripts/paths-monitor.sh
fi
# check.sh's kit test of stage B (beside its k5net-remove test): a reboot between the run
# sheet's B and D starts nothing.
part "boot hold test" bash dist/v0.1/test/boot-hold-destdir-test.sh
# The monitor step, taken from check.sh as it stands: its lines up to the next step.
monitor_step() {
    local block
    block="$(awk '/^step "k5-roster: the model.s monitors judge/{f=1; next} f && /^step /{exit} f' scripts/check.sh)"
    [ -n "$block" ] || { echo "the monitor step is not in scripts/check.sh"; return 9; }
    (
        set -euo pipefail
        step() { echo "== $*"; }
        echo "== k5-roster: the model's monitors judge the logs our code writes for the tier 2 cases"
        eval "$block"
    )
}
part "monitor step" monitor_step

join() { local IFS=,; echo "$*" | sed 's/,/, /g'; }
line="== pre-check result: ${#failed[@]} failed"
[ "${#failed[@]}" -eq 0 ] || line="$line (steps $(join "${failed[@]}"))"
[ "${#known[@]}" -eq 0 ] || line="$line; ${#known[@]} failed as expected (steps $(join "${known[@]}"))"
[ "${#surprised[@]}" -eq 0 ] || line="$line; ${#surprised[@]} EXPECTED TO FAIL AND PASSED (steps $(join "${surprised[@]}"))"
echo "$line"
exit "$first"
