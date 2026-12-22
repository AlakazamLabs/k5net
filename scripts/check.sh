#!/usr/bin/env bash
# The gate every k5net build runs. Fails loudly: the first failing step stops it.
# Run it on a compute node, never on a dev Mac (see docs/scaffolding.md).
#
# Scope: the compile steps (fmt, clippy, test, doc, package) cover the crates under
# crates/, one -p per crate. bench/ and spikes/ are measurement code that never ships;
# they are left out of clippy and rustdoc because some of it fails them, and spikes/ out
# of fmt too (bench/cipher is formatted and its fmt is checked), but every
# workspace member is compiled (cargo check, all its targets) in the step "every
# workspace member", where one spike is left out on macOS for the reason given there.
# cargo deny covers the whole workspace, so their dependencies are still checked.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
# A runner's own variables, mapped to the K5NET_* names this tree reads, when the mapping
# file is there (it is kept out of the public tree); without it the defaults apply.
if [ -f scripts/compute-env.sh ]; then . scripts/compute-env.sh; fi

# The two shards. No argument: the whole gate, every step in one run (as on a Mac). With
# --shard 1/2 or --shard 2/2, half of it: shard 1 is the debug build's steps (fmt,
# clippy, the tests, the features, the models, the graphs, doc, deny, vet, package);
# shard 2 the steps of the other profiles and of app/ (the release k5net and the kit's
# tests, the soaks, fuzz/, the fast providers, the fuzz-profile roster test, the
# approver's check, the app). Every step is in exactly one shard: the two blocks below.
# A shard's run ends "== gate shard N/2 passed", never "== gate passed": THE GATE PASSES
# ONLY WHEN BOTH SHARDS PASS ON THE SAME COMMIT (scripts/gate.sh --pair judges two
# short logs).
shard=all
case "$#:${1:-}:${2:-}" in
    0::) ;;
    2:--shard:1/2) shard=1 ;;
    2:--shard:2/2) shard=2 ;;
    *) echo "usage: scripts/check.sh [--shard 1/2|--shard 2/2]" >&2; exit 2 ;;
esac
in_shard() { [ "$shard" = all ] || [ "$shard" = "$1" ]; }

# Each step's wall time: when a step begins, the one before it ends and its seconds are
# printed as "TIME <n>s (at <total>s) <title>"; when the script ends, by a pass or a
# failure, the last step's line, then every step again, slowest first, under "TIME
# summary". The status is the script's own (the trap only prints). The lines begin with
# "TIME ", not "== ", so the list of steps reads as before (scripts/gate.sh keeps them).
step_names=()
step_secs=()
step_name="before the first step (the tools, the versions)"
step_start=$SECONDS
step_close() {
    [ -n "$step_name" ] || return 0
    local d=$((SECONDS - step_start))
    step_names+=("$step_name")
    step_secs+=("$d")
    echo "TIME ${d}s (at ${SECONDS}s) $step_name"
    step_name=""
}
step_summary() {
    local st=$? i
    step_close
    echo
    echo "TIME summary: ${SECONDS}s in all, exit $st; each step, slowest first:"
    for i in "${!step_names[@]}"; do
        printf '%s\t%s\n' "${step_secs[$i]}" "${step_names[$i]}"
    done | sort -t "$(printf '\t')" -k1,1nr | while IFS="$(printf '\t')" read -r secs name; do
        printf 'TIME %6ss  %s\n' "$secs" "$name"
    done
    exit "$st"
}
trap step_summary EXIT
step() {
    step_close
    step_name="$*"
    step_start=$SECONDS
    echo
    echo "== $*"
}

pkgs=()
names=()
for dir in crates/*/; do
    name="$(basename "$dir")"
    names+=("$name")
    pkgs+=(-p "$name")
done
if [ "${#names[@]}" -eq 0 ]; then
    echo "no crates found under crates/" >&2
    exit 1
fi

echo "== commit: $(git rev-parse HEAD)"
echo "== crates: ${names[*]}"
echo "== shard: $([ "$shard" = all ] && echo "the whole gate" || echo "$shard/2")"
cargo --version
rustc --version
# The test step's runner (the node's own; a node without it fails here, at once).
cargo nextest --version

# cargo-deny, pinned, installed into the target dir if the node lacks it. The target
# dir's tools come first on PATH, BEFORE the look for each tool: a warm target dir keeps
# what an earlier gate installed there, and it is used, not installed again. A copy there
# counts only at the pinned version (a changed pin installs the new one); the node's own
# copy elsewhere on PATH is used as before.
deny_version=0.22.0
tools="${CARGO_TARGET_DIR:-$root/target}/tools"
export PATH="$tools/bin:$PATH"
have_tool() { # <program> <pinned version>
    local at
    at="$(command -v "$1" 2>/dev/null)" || return 1
    case "$at" in
        "$tools/bin/"*) "$at" --version 2>/dev/null | grep -qxF "$1 $2" ;;
        *) return 0 ;;
    esac
}
if ! have_tool cargo-deny "$deny_version"; then
    step "install cargo-deny $deny_version"
    cargo install --locked cargo-deny --version "$deny_version" --root "$tools"
fi
cargo deny --version

# cargo-vet, pinned, installed the same way.
vet_version=0.10.3
if ! have_tool cargo-vet "$vet_version"; then
    step "install cargo-vet $vet_version"
    cargo install --locked cargo-vet --version "$vet_version" --root "$tools"
fi
cargo vet --version

if in_shard 1; then

step "cargo fmt --check (crates/, bench/cipher)"
cargo fmt --check "${pkgs[@]}" -p cipher-bench

step "mutation scripts: every mutation's text is still in the code it is aimed at"
# No gate runs the mutation scripts (mutate.sh, mutate-*.sh, in scripts/ or beside the
# tests they are for), so one whose text the code has left behind stops at that mutation
# and nobody sees it. This reads the scripts and the code, applies nothing and runs no
# test (scripts/check-mutations.py says what shape a script must have).
python3 scripts/check-mutations.py --self-test
python3 scripts/check-mutations.py

step "the public scan: no private range, real name, mail address, public IP or path into K2 state"
# The scan is kept with the private copy of this tree and runs only where it exists.
if [ -f scripts/public-scan.sh ]; then
    bash scripts/public-scan.sh
else
    echo "the public scan: not part of this tree; skipped"
fi

step "every workspace member, and by name every target a default build skips"
# A lesson from an earlier slice: a field added to a shared type passed a workspace check and
# failed later, at the soak step, in a test = false target; and bench/cipher, a workspace
# member outside crates/, had stopped compiling unseen. So, before anything runs: (1) every
# workspace member with all its targets (bench/ and spikes/ too); (2) every target that
# step skips, each by name with its own required features, read from the manifests, so a
# new one is compiled without being listed here: each test = false target (--all-targets
# leaves them out) and each target behind required-features. A target that cannot build
# on this OS is left out only by the table in scripts/skipped-targets.sh, each with its
# reason, and the table fails if a name in it no longer exists.
os="$(uname -s)"
ws_exclude=()
if [ "$os" = Darwin ]; then
    # Linux only: raw TUN and namespace syscalls (spikes/linux-tun/README.md).
    ws_exclude=(--exclude linux-tun-spike)
fi
cargo check --workspace "${ws_exclude[@]}" --all-targets --locked
# The targets that step skips, each by name with its features, LINTED with clippy
# (-D warnings), not only compiled (job 85 found network_host built and never linted):
# scripts/skipped-targets.sh, which the pre-check runs too.
bash scripts/skipped-targets.sh
echo "every workspace member compiled"

step "cargo clippy --all-targets --locked -- -D warnings (crates/)"
cargo clippy "${pkgs[@]}" --all-targets --locked -- -D warnings

step "cargo nextest run --locked, then cargo test --doc --locked (crates/)"
# Every test target with no required feature, k5-net's tests/real_node.rs among them (the
# real nodes' rotation, promotion, device-key and join tests): it runs here, on Linux and
# macOS alike. cargo nextest runs the same tests as cargo test (each in a process of its
# own, binaries at once: .config/nextest.toml), all but the doc tests, which cargo test
# --doc runs after it (the compile_fail tests named in the steps below among them).
# A test file that serializes its tests with a process-wide lock must have its group of
# one thread in .config/nextest.toml, or its tests would run at once: each one found is
# looked for there.
python3 -I - <<'SERIAL'
import glob, re, sys, tomllib
cfg = tomllib.load(open(".config/nextest.toml", "rb"))
groups = cfg.get("test-groups", {})
by_filter = {o.get("filter"): o.get("test-group") for o in cfg.get("profile", {}).get("default", {}).get("overrides", [])}
lock = re.compile(r"^static [A-Z_]+: (std::sync::)?Mutex<\(\)>", re.M)
found, bad = 0, []
for f in sorted(glob.glob("crates/*/tests/*.rs")):
    if not lock.search(open(f).read()):
        continue
    found += 1
    crate, binary = f.split("/")[1], f.split("/")[-1][:-3]
    g = by_filter.get("package(=%s) & binary(=%s)" % (crate, binary))
    if g is None or groups.get(g, {}).get("max-threads") != 1:
        bad.append(f)
for f in bad:
    print("FAILURE: %s serializes its tests with a process-wide lock and has no group of one thread in .config/nextest.toml" % f, file=sys.stderr)
if found == 0:
    sys.exit("FAILURE: no test file with a process-wide lock found: the check is not looking at the files")
if bad:
    sys.exit(1)
print("each of the %d test files with a process-wide lock runs one test at a time under nextest" % found)
SERIAL
# The roster's and the signer's case tests (k5-roster's ka, kb, kd, kc; k5-signer's ks)
# write each case's log to K5_ROSTER_LOGS: the monitor step below judges these logs and
# does not run the tests again.
roster_logs="$(mktemp -d)"
K5_ROSTER_LOGS="$roster_logs" cargo nextest run "${pkgs[@]}" --locked
cargo test "${pkgs[@]}" --locked --doc

step "k5-p: the test-hooks feature is off by default, and nothing turns it on"
# Three checks. (1) The manifest's default feature set is empty. (2) No manifest in the
# repository but k5-p's own names the feature. (3) The default build has no
# k5p::test_hooks: a compile_fail doc test in crates/k5-p/src/lib.rs, run by the
# cargo test step above, fails if that path resolves.
if ! grep -qxF 'default = []' crates/k5-p/Cargo.toml; then
    echo "crates/k5-p/Cargo.toml: the default feature set is not empty" >&2
    exit 1
fi
if grep -rn --include=Cargo.toml -F 'test-hooks' . | grep -v '^\./crates/k5-p/Cargo.toml:'; then
    echo "a manifest other than k5-p's names the test-hooks feature" >&2
    exit 1
fi
if ! grep -qF 'compile_fail' crates/k5-p/src/lib.rs; then
    echo "crates/k5-p/src/lib.rs has lost its compile_fail test for k5p::test_hooks" >&2
    exit 1
fi

step "k5-p with test-hooks: clippy and the tests that need it"
cargo clippy -p k5-p --all-targets --locked --features test-hooks -- -D warnings
cargo test -p k5-p --locked --features test-hooks --test negatives --test clocked

step "K5P interop: the reference's driver against k5-p's peer, both ways, equal to its oracle"
# tools/k5p-ref/INTEROP.md §4. Every scenario in every suite it names, with k5-p as peer
# B and then as peer A: the driver checks each run and compares its transcript with the
# committed ref-ref oracle (the wall-clock scenario has none: its bytes are not compared,
# INTEROP.md §7). It exits 1 on a failed check, a line that differs from the oracle's, or
# a peer's ERR, and that fails the gate. Beside its exit status the counts are checked
# against the tree: a run for every scenario and suite, and an oracle comparison for
# every oracle file, so that none can drop out unseen. No scenario is excused.
cargo build -p k5-p --locked --features test-hooks --example interop_peer
interop_peer="$(cargo metadata --no-deps --format-version 1 --locked | python3 -I -c '
import json, sys
print(json.load(sys.stdin)["target_directory"])')/debug/examples/interop_peer"
interop_runs="$(python3 -I -c '
import glob, json
print(sum(len(json.load(open(f))["suites"]) for f in glob.glob("tools/k5p-ref/interop/scenarios/*.json")))')"
interop_oracles="$(ls tools/k5p-ref/interop/oracle | wc -l | tr -d ' ')"
interop_out="$(mktemp -d)"
for side in b a; do
    echo "-- k5-p as peer $side ($interop_runs runs, $interop_oracles with an oracle)"
    (cd tools/k5p-ref && python3 -I interop/driver.py --all "--$side" "$interop_peer" \
        --compare interop/oracle --out "$interop_out/$side") | tee "$interop_out/$side.txt"
    interop_passed="$(grep -c '^CHECKS PASS ' "$interop_out/$side.txt" || true)"
    interop_equal="$(grep -c '^EQUAL TO THE ORACLE ' "$interop_out/$side.txt" || true)"
    if [ "$interop_passed" != "$interop_runs" ] || [ "$interop_equal" != "$interop_oracles" ]; then
        echo "interop, k5-p as peer $side: $interop_passed runs passed their checks (the scenarios name $interop_runs) and $interop_equal equal the oracle (it has $interop_oracles files)" >&2
        exit 1
    fi
done

step "k5-net: dev-static-peers is off by default, nothing else names it, and a release build refuses it"
# Four checks, as for k5-p's test-hooks. (1) The default feature set is empty. (2) No
# manifest but k5-net's names the feature (host-tests, in the same manifest, implies it).
# (3) A release build with it on fails to compile with the compile_error! of
# crates/k5-net/src/lib.rs. Then the code behind it is linted and tested.
if ! grep -qxF 'default = []' crates/k5-net/Cargo.toml; then
    echo "crates/k5-net/Cargo.toml: the default feature set is not empty" >&2
    exit 1
fi
if grep -rn --include=Cargo.toml -F 'dev-static-peers' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-static-peers feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-static-peers >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-static-peers compiled" >&2
    exit 1
fi
if ! grep -qF 'must never be on in a release build' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-static-peers failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
# (4): the static-peer stand-ins (the stand-in list and relayed path) exist only
# with the feature. A compile_fail doc test in crates/k5-net/src/paths.rs, run by the cargo
# test step above without the feature, fails if `paths::STANDIN_HUB` resolves; and a
# build without the feature (what a release builds) is linted here.
if ! grep -qF 'compile_fail' crates/k5-net/src/paths.rs; then
    echo "crates/k5-net/src/paths.rs has lost its compile_fail test for the stand-ins" >&2
    exit 1
fi
cargo clippy -p k5-net --all-targets --locked -- -D warnings
cargo clippy -p k5-net --all-targets --locked --features dev-static-peers -- -D warnings
cargo test -p k5-net --locked --features dev-static-peers --lib
if [ "$(uname -s)" = Linux ]; then
    # The data loop's own tests (macOS runs them below): traffic through two loops, lanes
    # across cores, and the count of allocations in steady state, which must be zero on
    # every lane.
    cargo test -p k5-net --locked --features dev-static-peers --test dataplane --test dataplane_alloc --test lanes -- --nocapture
    # The first-light host tests (Linux only) must build; they run on a lent box.
    cargo clippy -p k5-net --all-targets --locked --features host-tests -- -D warnings
fi
if [ "$(uname -s)" = Darwin ]; then
    # Every host program (the macOS first light, the daemon's host program, the perf and
    # two-Mac helpers…) must build; they run on lent Macs. The list is read from the
    # manifest: every test target of k5-net that needs host-tests, except the Linux first
    # light, which doesn't build here. So a new one is linted without being listed here.
    host_tests="$(cargo metadata --no-deps --format-version 1 --locked | python3 -I -c '
import json, sys
m = json.load(sys.stdin)
p = next(p for p in m["packages"] if p["name"] == "k5-net")
names = {t["name"] for t in p["targets"]
         if "test" in t["kind"] and "host-tests" in (t.get("required-features") or [])}
linux_only = {"first_light"}
if not linux_only <= names:
    sys.exit("not a host-tests target of k5-net any more: " + ", ".join(sorted(linux_only - names)))
mac = sorted(names - linux_only)
if not mac:
    sys.exit("no host-tests targets of k5-net found in the manifest")
print(" ".join("--test " + n for n in mac))
')"
    echo "host programs linted here: $host_tests"
    # shellcheck disable=SC2086
    cargo clippy -p k5-net --locked --features host-tests $host_tests -- -D warnings
    # The data loop's own tests here too: traffic through two loops (dataplane), lanes
    # (lanes), and the count of allocations in steady state, with metrics on too.
    cargo test -p k5-net --locked --features dev-static-peers --test dataplane --test dataplane_alloc --test lanes -- --nocapture
fi
# The daemon in-process (Linux and macOS): two daemons over stand-in interfaces, every
# command through the real control socket, SIGTERM, and the search of everything logged
# and printed for key material; and the app's socket (tests/app_socket.rs: the status
# contract, crates/k5-net-ctl/STATUS-JSON.md, and its refusals); and the log's rotation
# (tests/log_rotation.rs: the program itself, its log file moved aside and opened again
# on SIGHUP; on macOS by newsyslog with the shipped entry).
cargo test -p k5-net --locked --features dev-static-peers --test daemon --test app_socket --test log_rotation -- --nocapture

step "k5-net: dev-owed-events is off by default, nothing else names it, a release build refuses it, and its test passes"
# As for dev-static-peers (the default feature set is checked empty there). The test it
# exists for (job 72f): node_send acts on the events its output carries.
if grep -rn --include=Cargo.toml -F 'dev-owed-events' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-owed-events feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-owed-events >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-owed-events compiled" >&2
    exit 1
fi
if ! grep -qF 'the `dev-owed-events` feature is for tests only' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-owed-events failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
cargo clippy -p k5-net --all-targets --locked --features dev-owed-events -- -D warnings
cargo test -p k5-net --locked --features dev-owed-events --test relay -- --exact node_send_acts_on_the_promotion_its_output_carries

step "k5-net: dev-relay-hooks is off by default, nothing else names it, a release build refuses it, and the test that needs it runs"
# Job 92d. The relay's test hooks (Dataplane::drop_relayed_paths_for_test) exist only with
# this feature. (1) The default feature set is empty (checked in the step above too). (2)
# No manifest but k5-net's names the feature. (3) A release build with it on fails to
# compile with the compile_error! of crates/k5-net/src/lib.rs. (4) k5-net is linted with
# it, all targets. (5) The tests that use the hooks (tests/relay.rs: the envelope guard of
# job 92c; job 92e's EN40 (c), a handshake started on a named relayed path, and the
# EN38 replay's check of S's old name in (b); behind the feature, so the plain cargo
# test step above leaves them, or that part, out) run with it, and each one's own
# result line must say ok.
if ! grep -qxF 'default = []' crates/k5-net/Cargo.toml; then
    echo "crates/k5-net/Cargo.toml: the default feature set is not empty" >&2
    exit 1
fi
if grep -rn --include=Cargo.toml -F 'dev-relay-hooks' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-relay-hooks feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-relay-hooks >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-relay-hooks compiled" >&2
    exit 1
fi
if ! grep -qF '`dev-relay-hooks` feature is for tests only' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-relay-hooks failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
cargo clippy -p k5-net --all-targets --locked --features dev-relay-hooks -- -D warnings
hooks_tests=(
    an_envelope_under_a_name_the_path_table_does_not_hold_is_dropped_not_judged_direct
    en40_c_lane_1_under_the_old_name_keeps_the_cookie
    en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark
)
hooks_log="$(mktemp)"
cargo test -p k5-net --locked --features dev-relay-hooks --test relay -- --exact "${hooks_tests[@]}" 2>&1 | tee "$hooks_log"
for hooks_test in "${hooks_tests[@]}"; do
    if ! grep -qxF "test $hooks_test ... ok" "$hooks_log"; then
        echo "tests/relay.rs: $hooks_test did not run and pass with dev-relay-hooks" >&2
        exit 1
    fi
done
rm -f "$hooks_log"

step "k5-net: dev-shared-clock is off by default, nothing else names it, a release build refuses it, and the test that needs it runs"
# The shared clock (src/clock.rs, `clock::advance_shared`): one offset added to every
# reading of the process's clock, so a test moves every daemon of its process at once.
# As for dev-relay-hooks: (1) the default feature set is empty (checked above); (2) no
# manifest but k5-net's names it; (3) a release build with it fails by its
# compile_error!; (4) k5-net is linted with it, all targets; (5) the tests behind it in
# tests/network.rs run with it, each alone (the offset is the whole process's), and each one's
# own result line must say ok.
if grep -rn --include=Cargo.toml -F 'dev-shared-clock' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-shared-clock feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-shared-clock >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-shared-clock compiled" >&2
    exit 1
fi
if ! grep -qF '`dev-shared-clock` feature is for tests only' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-shared-clock failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
cargo clippy -p k5-net --all-targets --locked --features dev-shared-clock -- -D warnings
clock_tests=(
    the_shared_clock_moves_every_daemons_clock_at_once
    past_the_retiring_hold_the_host_signs_with_the_brand_new_key_with_no_restart
    a_held_reroot_applies_on_both_hubs_and_a_veto_at_one_reaches_the_other
)
# Each in a process of its own: the offset one moves is the whole process's.
for clock_test in "${clock_tests[@]}"; do
    clock_log="$(mktemp)"
    cargo test -p k5-net --locked --features dev-shared-clock --test network -- --exact "$clock_test" 2>&1 | tee "$clock_log"
    if ! grep -qxF "test $clock_test ... ok" "$clock_log"; then
        echo "tests/network.rs: $clock_test did not run and pass with dev-shared-clock" >&2
        exit 1
    fi
    rm -f "$clock_log"
done

step "k5-net: dev-release-test-key is off by default, nothing else names it, a release build refuses it, and k5-net is linted with it"
# The release test key (src/release.rs): a test build trusts it on a test network alone,
# so a test build can be upgraded. A production build neither contains nor accepts it
# (the release review's condition 2): (1) the default feature set is empty (checked
# above); (2) no manifest but k5-net's names it; (3) a release build with it fails by its
# compile_error!; (4) k5-net is linted with it, all targets.
if grep -rn --include=Cargo.toml -F 'dev-release-test-key' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-release-test-key feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-release-test-key >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-release-test-key compiled" >&2
    exit 1
fi
if ! grep -qF '`dev-release-test-key` feature is for tests only' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-release-test-key failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
cargo clippy -p k5-net --all-targets --locked --features dev-release-test-key -- -D warnings

step "k5-net: dev-upgrade-broken is off by default, nothing else names it, a release build refuses it, and k5-net builds with it"
# The broken version of the bring-up test's upgrade stage (dist/v0.1/test/bringup-test.sh,
# stage U): `k5net run` never comes up. (1) the default feature set is empty (checked
# above); (2) no manifest but k5-net's names it; (3) a release build with it fails by its
# compile_error!; (4) k5-net is linted with it, all targets.
if grep -rn --include=Cargo.toml -F 'dev-upgrade-broken' . | grep -v '^\./crates/k5-net/Cargo.toml:'; then
    echo "a manifest other than k5-net's names the dev-upgrade-broken feature" >&2
    exit 1
fi
release_log="$(mktemp)"
if cargo check -p k5-net --release --locked --features dev-upgrade-broken >"$release_log" 2>&1; then
    echo "a release build of k5-net with dev-upgrade-broken compiled" >&2
    exit 1
fi
if ! grep -qF '`dev-upgrade-broken` feature is for tests only' "$release_log"; then
    cat "$release_log" >&2
    echo "the release build with dev-upgrade-broken failed, but not by its compile_error!" >&2
    exit 1
fi
rm -f "$release_log"
cargo clippy -p k5-net --all-targets --locked --features dev-upgrade-broken -- -D warnings

step "k5-net-io: the host tests (a real TUN or utun) build; they run on lent machines"
cargo clippy -p k5-net-io --all-targets --locked --features host-tun-tests -- -D warnings

step "k5-net-io: send errors made to order (feature inject, the soak test's)"
cargo clippy -p k5-net-io --all-targets --locked --features inject -- -D warnings
cargo test -p k5-net-io --locked --features inject --test inject

step "LK2: the explicit-state checker, its mutations, and the real gate on the same events"
walks="$(mktemp)"
python3 -I model/checker/filter_check.py --walks "$walks"
K5P_GATE_WALKS="$walks" cargo test -p k5-p --locked --features test-hooks --test gate_model -- --nocapture
rm -f "$walks"

step "Key update: the explicit-state checker, its mutations, and the real lane on the same events"
walks="$(mktemp)"
python3 -I model/checker/lane_check.py --walks "$walks"
K5P_LANE_WALKS="$walks" cargo test -p k5-p --locked --features test-hooks --test lane_model -- --nocapture
rm -f "$walks"

step "paths: the model's walks through the real path manager, judged by the model's monitor"
# PA1 to PA4, PA6 and PA8 of the paths spec, on every gate: the checker's 435 walks are given
# to the real PathManager, and the monitor judges what it did (scripts/paths-monitor.sh).
bash scripts/paths-monitor.sh

step "cargo doc --no-deps --locked, RUSTDOCFLAGS=-D warnings (crates/)"
RUSTDOCFLAGS="-D warnings" cargo doc "${pkgs[@]}" --no-deps --locked

step "the daemon's graph: hkdf and aes-gcm never, hmac and sha2 by exactly the allowed paths, no development provider"
# k5-net depends on k5-control (the release review): the rules and their
# reasons are in the script, which prints every failure before it fails.
bash scripts/daemon-graph.sh

step "k5-node: the test-only nonce setter (test-nonce) is in no shipped feature graph"
# `test-nonce` lets a test set the node's next nonce (the reference's records have fixed
# nonces). It is off by default, named by no manifest but k5-node's own (where only its
# dev-dependency on itself turns it on), and in no feature graph of k5-node or of the
# daemon, on any target, with or without the daemon's dev-static-peers. A release build
# with it does not compile (crates/k5-node/src/lib.rs); this covers a debug one too.
if ! grep -qxF 'default = []' crates/k5-node/Cargo.toml || ! grep -qxF 'test-nonce = []' crates/k5-node/Cargo.toml; then
    echo "FAILURE: crates/k5-node/Cargo.toml: the default feature set is not empty, or test-nonce turns something on" >&2
    exit 1
fi
if grep -rn --include=Cargo.toml -F 'test-nonce' . | grep -v '^\./crates/k5-node/Cargo.toml:'; then
    echo "FAILURE: a manifest other than k5-node's names the test-nonce feature" >&2
    exit 1
fi
for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin; do
    for of in "-p k5-node" "-p k5-net" "-p k5-net --features dev-static-peers"; do
        # shellcheck disable=SC2086
        feats="$(cargo tree $of -e features,normal --locked --target "$t" --prefix none | sed 's/ (\*)$//' | sort -u)"
        echo "$feats" | grep -q '^k5-node ' || { echo "FAILURE: k5-node is not in the graph of '$of' for $t: the check is not looking at the crate" >&2; exit 1; }
        found="$(echo "$feats" | grep -E '^k5-node feature "test-nonce"' || true)"
        if [ -n "$found" ]; then
            echo "FAILURE: in the shipped feature graph of '$of' for $t: $found" >&2
            exit 1
        fi
    done
    echo "$t: k5-node and the daemon (with and without dev-static-peers) ship without test-nonce"
done

step "k5-control: what ships has no chosen rnd, no second library, and reaches hmac and sha2 only by the allowed paths"
# (1) `vector-rnd` (a chosen ML-DSA rnd, for the vectors) is off by default and named by
# no manifest but k5-control's own, where only its dev-dependency on itself turns it on.
# (2) On each target, the features of k5-control's normal graph have no `vector-rnd` and
# no aws-lc-rs `unstable` (the second library is a dev-dependency of the tests).
# (3) The release review's rule: hmac only through rfc6979 from ecdsa (ecdsa 0.17.1 keeps
# verification behind the feature that brings it), sha2 only through ed25519-dalek, and
# no hkdf or aes-gcm at all. Each path found is printed; any other fails with its name.
if ! grep -qxF 'default = []' crates/k5-control/Cargo.toml || ! grep -qxF 'vector-rnd = []' crates/k5-control/Cargo.toml; then
    echo "crates/k5-control/Cargo.toml: the default feature set is not empty, or vector-rnd turns something on" >&2
    exit 1
fi
if grep -rn --include=Cargo.toml -F 'vector-rnd' . | grep -v '^\./crates/k5-control/Cargo.toml:'; then
    echo "a manifest other than k5-control's names the vector-rnd feature" >&2
    exit 1
fi
# The crates that depend directly on $2 in k5-control's normal graph for target $1,
# sorted, on one line; empty if $2 is not in the graph.
dependents() {
    local out
    out="$(cargo tree -p k5-control -e normal --locked --target "$1" -i "$2" --prefix depth 2>/dev/null || true)"
    echo "$out" | sed -n 's/^1\([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' ' | sed 's/ $//'
}
for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin; do
    feats="$(cargo tree -p k5-control -e features,normal --locked --target "$t" --prefix none | sed 's/ (\*)$//' | sort -u)"
    echo "$feats" | grep -q '^ed25519-dalek ' || { echo "ed25519-dalek is not in k5-control's graph for $t: the check is not looking at the crate" >&2; exit 1; }
    found="$(echo "$feats" | grep -E '^(k5-control feature "vector-rnd"|aws-lc-rs feature "unstable")' || true)"
    if [ -n "$found" ]; then
        echo "in k5-control's shipped feature graph for $t:" >&2
        echo "$found" >&2
        exit 1
    fi
    while IFS='|' read -r crate allowed; do
        got="$(dependents "$t" "$crate")"
        case "|$allowed|" in
            *"|$got|"*) echo "$t: $crate <- ${got:-(not in the graph)}" ;;
            *) echo "$t: $crate is reached from '$got'; allowed: '$allowed'" >&2; exit 1 ;;
        esac
    done <<'PATHS'
hmac|rfc6979
rfc6979|ecdsa
ecdsa|k5-control p256
p256|k5-control
sha2|ed25519-dalek
ed25519-dalek|k5-control
hkdf|
aes-gcm|
PATHS
done

step "k5-roster: the model's monitors judge the logs our code writes for the tier 2 cases"
# The test harness builds each case's real objects, gives them to k5-roster, and writes
# the log in the case's format. The test itself requires each log to equal the case's
# trace line for line; here each log is also judged by the model's monitor, run as an
# outside program. A pass is exit 0 AND the monitor's own last line. (The monitors are
# by the model's author, as this crate is: crates/k5-roster/README.md says what that
# does and does not show.) The logs are left in the job's temporary directory.
# The logs: in the whole gate the test step's run of every test wrote them (its
# $roster_logs), and the tests are not run again here; each log is still counted and
# judged below. Run alone (scripts/precheck.sh's monitor part), this step runs each
# case test itself, as before.
if [ -n "${roster_logs:-}" ]; then
    roster_case_test() { echo "$1 tests/$2.rs: its logs are the test step's run's, in $roster_logs"; }
else
    roster_logs="$(mktemp -d)"
    roster_case_test() { K5_ROSTER_LOGS="$roster_logs" cargo test -p "$1" --locked --test "$2"; }
fi
roster_case_test k5-roster ka
judged=0
for log in "$roster_logs"/t2-ka-*.log; do
    [ -f "$log" ] || { echo "no log case logs were written to $roster_logs" >&2; exit 1; }
    verdict="$(python3 -B model/checker/control_check.py --monitor "$log" | tail -1)"
    if [ "$verdict" != "RESULT: the trace keeps the properties of part KA" ]; then
        echo "$(basename "$log"): the monitor says: $verdict" >&2
        python3 -B model/checker/control_check.py --monitor "$log" >&2 || true
        exit 1
    fi
    judged=$((judged + 1))
done
[ "$judged" -eq 19 ] || { echo "the monitor judged $judged log-case logs, not 19" >&2; exit 1; }
echo "part KA: the monitor passed $judged logs"
roster_case_test k5-roster kb
judged=0
for log in "$roster_logs"/t2-kb-*.log; do
    [ -f "$log" ] || { echo "no re-root case logs were written to $roster_logs" >&2; exit 1; }
    # One TICK is one second and a hold is 86,400: --spec-numbers.
    verdict="$(python3 -B model/checker/control_reroot.py --monitor "$log" --spec-numbers | tail -1)"
    if [ "$verdict" != "RESULT: the trace keeps the properties of part KB" ]; then
        echo "$(basename "$log"): the monitor says: $verdict" >&2
        python3 -B model/checker/control_reroot.py --monitor "$log" --spec-numbers >&2 || true
        exit 1
    fi
    judged=$((judged + 1))
done
[ "$judged" -eq 28 ] || { echo "the monitor judged $judged re-root-case logs, not 28" >&2; exit 1; }
echo "part KB: the monitor passed $judged logs"
roster_case_test k5-roster kd
judged=0
for log in "$roster_logs"/t2-kd-*.log; do
    [ -f "$log" ] || { echo "no notice case logs were written to $roster_logs" >&2; exit 1; }
    verdict="$(python3 -B model/checker/control_kd.py --monitor "$log" --spec-numbers | tail -1)"
    if [ "$verdict" != "RESULT: the trace keeps the properties of part KD" ]; then
        echo "$(basename "$log"): the monitor says: $verdict" >&2
        python3 -B model/checker/control_kd.py --monitor "$log" --spec-numbers >&2 || true
        exit 1
    fi
    judged=$((judged + 1))
done
[ "$judged" -eq 53 ] || { echo "the monitor judged $judged notice-case logs, not 53" >&2; exit 1; }
echo "part KD: the monitor passed $judged logs"
roster_case_test k5-roster kc
judged=0
for log in "$roster_logs"/t2-kc-*.log; do
    [ -f "$log" ] || { echo "no time case logs were written to $roster_logs" >&2; exit 1; }
    verdict="$(python3 -B model/checker/control_kc_time.py --monitor "$log" --spec-numbers | tail -1)"
    if [ "$verdict" != "RESULT: the trace keeps the properties of part KC (time)" ]; then
        echo "$(basename "$log"): the monitor says: $verdict" >&2
        python3 -B model/checker/control_kc_time.py --monitor "$log" --spec-numbers >&2 || true
        exit 1
    fi
    judged=$((judged + 1))
done
[ "$judged" -eq 25 ] || { echo "the monitor judged $judged time-case logs, not 25" >&2; exit 1; }
echo "part KC (time): the monitor passed $judged logs"
roster_case_test k5-signer ks
judged=0
for log in "$roster_logs"/t2-ks-*.log; do
    [ -f "$log" ] || { echo "no signer case logs were written to $roster_logs" >&2; exit 1; }
    verdict="$(python3 -B model/checker/control_kc_signer.py --monitor "$log" --spec-numbers | tail -1)"
    if [ "$verdict" != "RESULT: the trace keeps the properties of part KC (the signer)" ]; then
        echo "$(basename "$log"): the monitor says: $verdict" >&2
        python3 -B model/checker/control_kc_signer.py --monitor "$log" --spec-numbers >&2 || true
        exit 1
    fi
    judged=$((judged + 1))
done
[ "$judged" -eq 18 ] || { echo "the monitor judged $judged signer-case logs, not 18" >&2; exit 1; }
echo "part KC (the signer): the monitor passed $judged logs"

step "k5-roster: what ships has no P-256 signing and no test-only feature"
# The harness signs the cases' P-256 token with p256's `ecdsa` feature, a
# dev-dependency. The release review's condition: prove, per target, that the feature is
# off in every shipped feature graph, so that feature unification cannot turn signing on.
for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin; do
    for crate in k5-roster k5-control k5-signer k5-node; do
        feats="$(cargo tree -p "$crate" -e features,normal --locked --target "$t" --prefix none | sed 's/ (\*)$//' | sort -u)"
        echo "$feats" | grep -q '^p256 ' || { echo "p256 is not in $crate's graph for $t: the check is not looking at the crate" >&2; exit 1; }
        found="$(echo "$feats" | grep -E '^(p256 feature "(ecdsa|sha256)"|ecdsa feature "(signing|sha2)"|k5-control feature "vector-rnd"|aws-lc-rs )' || true)"
        if [ -n "$found" ]; then
            echo "in $crate's shipped feature graph for $t:" >&2
            echo "$found" >&2
            exit 1
        fi
    done
    echo "$t: k5-roster and k5-control ship without p256's ecdsa (signing), without vector-rnd, without aws-lc-rs"
done

step "no tauri, wry, tao, webkit or webview crate in any daemon or protocol graph"
# The release review's condition for the app: the app is its
# own workspace (app/), and none of its webview crates may reach this one. Every member
# here, every kind of dependency (normal, build, dev), every target; and Cargo.lock.
graph="$(cargo tree --workspace --locked -e all --target all --prefix none --format '{p}' | awk '{print $1}' | sort -u)"
n_graph="$(echo "$graph" | grep -c . || true)"
if [ "$n_graph" -lt 50 ]; then
    echo "FAILURE: cargo tree listed $n_graph crates: the check is not looking at the graph" >&2
    exit 1
fi
found="$(echo "$graph" | grep -E '^(tauri|wry|tao|webkit|webview|javascriptcore)' || true)"
if [ -n "$found" ]; then
    echo "FAILURE: in the daemon workspace's graph: $found" >&2
    exit 1
fi
if grep -E '^name = "(tauri|wry|tao|webkit|webview|javascriptcore)' Cargo.lock; then
    echo "FAILURE: in Cargo.lock (above)" >&2
    exit 1
fi
echo "none in the $n_graph crates of the daemon workspace's graph, nor in its Cargo.lock"

step "THIRD-PARTY-NOTICES for the daemon binary match Cargo.lock"
# The licence texts every k5net binary carries, aws-lc-sys's LICENSE among them.
python3 -I scripts/notices.py --check

step "cargo deny --all-features check (whole workspace)"
cargo deny --all-features check

# Every dependency version is recorded in supply-chain/: public supply-chain audits are
# imported where they exist, and the rest are recorded exemptions. --locked reads the
# imported audits from supply-chain/imports.lock and fetches nothing, so a dependency
# that is added or changes version without being recorded fails here. This is a record
# of versions, not a security or cryptography review of any of them.
step "cargo vet --locked (whole workspace)"
cargo vet --locked

for name in "${names[@]}"; do
    step "cargo package --list --locked -p $name"
    cargo package --list --locked -p "$name"
done

fi

if in_shard 2; then

step "v0.1: k5net-remove (the run sheet's F1) under a stand-in root, with the release k5net"
# dist/v0.1/test/remove-destdir-test.sh: install, run (the real daemon), remove, and the
# footprint diff, in a directory of its own with stand-ins for the system's commands; the
# root test is the operator's (dist/v0.1/test/remove-root-test.sh).
cargo build --release --locked -p k5-net --bin k5net
bash dist/v0.1/test/remove-destdir-test.sh "${CARGO_TARGET_DIR:-$PWD/target}/release/k5net" crates/k5-net/src/units/k5net-remove

step "v0.1: a reboot between the run sheet's B and D starts nothing (B1's and T1's own lines under a stand-in root)"
# dist/v0.1/test/boot-hold-destdir-test.sh: stage B's commands taken from RUN-SHEET.md
# and run under a stand-in root with stand-ins for systemctl and launchctl: on macOS
# nothing in /Library/LaunchDaemons and the property list staged beside the program, on
# Linux no k5net unit linked into a target's wants; then D1's lines, which start it.
bash dist/v0.1/test/boot-hold-destdir-test.sh

step "v0.1: the signer key sealed straight into its credential (T2), with the release k5net and a stand-in systemd-creds"
# dist/v0.1/test/sealed-key-test.sh: the key found in no file, argument or environment;
# the record opens the credential; one that won't open stops the daemon and the record;
# failed sealing leaves nothing. The release build is the step above's.
sh dist/v0.1/test/sealed-key-test.sh "${CARGO_TARGET_DIR:-$PWD/target}/release/k5net"

step "v0.1: the signer host's check (the run sheet's T0) under a stand-in root"
# dist/v0.1/test/signer-host-check-test.sh: each kind of host (a TPM or none, systemd 250
# or older, nftables active or not), what the check says, and that it runs only commands
# that read and writes nothing. Its real run is on the signer's host, by its operator.
sh dist/v0.1/test/signer-host-check-test.sh

step "k5-net: the soak test for two minutes (tests/soak.rs), and its minimizer on a planted failure"
# Three machines of two lanes and a helper each, a schedule of faults from a seed made of
# the commit (printed: a failure replays from it), every invariant checked as it runs. A
# failure prints its schedule up to the failure; the long soaks run in their own jobs.
cargo test -p k5-net --locked --features dev-static-peers --test soak -- --self-test --seed 1
soak_seed=$((16#$(git rev-parse --short=8 HEAD)))
cargo test -p k5-net --locked --features dev-static-peers --test soak -- --seconds 120 --seed "$soak_seed"

step "k5-net: the whole stack soaked for 180 seconds (tests/soak_stack.rs)"
# Two hubs, three members, the signer (the daemon's own signer role) and a machine
# outside the roster, each a whole daemon with its real node, the network made by its own
# tools; once settled, two machines join, a lease changes and one joiner is removed
# through the key-file approver; then a fixed seed's events (its first: a member restart
# while the signer is silent, then a cut of a direct path), every invariant checked as it
# runs.
# Optimized as the long soaks are (profile host-test). The daemons' own log goes to a
# file, printed only if the soak fails; any invariant that fails fails the gate.
stack_seed=3301
stack_out="$(mktemp)"
stack_err="$(mktemp)"
echo "soak_stack seed $stack_seed"
if ! cargo test -p k5-net --locked --profile host-test --test soak_stack -- \
    --seconds 180 --seed "$stack_seed" >"$stack_out" 2>"$stack_err"; then
    cat "$stack_out"
    tail -40 "$stack_err" >&2
    echo "FAILURE soak_stack seed $stack_seed" >&2
    exit 1
fi
grep -E '^(EVENT|INVARIANT|FAILURE)' "$stack_out" || true
grep -qx "SOAK-STACK PASSED seed $stack_seed" "$stack_out" || {
    cat "$stack_out"
    echo "FAILURE soak_stack seed $stack_seed: no PASSED line" >&2
    exit 1
}
echo "== soak_stack: $(grep -x "SOAK-STACK PASSED seed $stack_seed" "$stack_out")"
rm -f "$stack_out" "$stack_err"

step "fuzz/: fmt, clippy, and every target for 30 seconds on a fixed seed"
# fuzz/ is not under crates/, so the steps above don't cover it. The 30 seconds are a
# check that the targets build and run, not a fuzzing campaign.
cargo fmt --check -p k5-p-fuzz
cargo clippy -p k5-p-fuzz --all-targets --locked -- -D warnings
cargo test -p k5-p-fuzz --locked
cargo run -p k5-p-fuzz --bin k5p-fuzz --profile fuzz --locked -- all --seconds 30 --seed 1

step "k5-p-crypto: both fast providers against the development provider; allocations per call"
# The equivalence and allocation tests need both fast providers (required-features), so
# they are built here, on every platform, whatever the daemon's own features are.
cargo clippy -p k5-p-crypto --all-targets --locked --features ring,aws-lc,dev-provider -- -D warnings
cargo test -p k5-p-crypto --locked --features ring,aws-lc,dev-provider -- --nocapture
# Every way the crate is built somewhere: the interface alone, each fast provider alone
# (what a binary that ships has), and the development provider alone.
for feats in "" ring aws-lc dev-provider; do
    cargo clippy -p k5-p-crypto --lib --locked --no-default-features ${feats:+--features "$feats"} -- -D warnings
done

step "K5P under each fast provider: known answers, k5-p's tests and vectors, the key-update walks, the crypto fuzz targets"
# With --cfg k5p_crypto_test_provider="<p>", the name k5p_crypto::RustCrypto names that
# provider (crates/k5-p-crypto/src/lib.rs, "A cfg for tests"), so every test and fuzz
# target written against it runs unchanged. test_cfg checks that the cfg took. Each
# provider gets a target dir of its own: RUSTFLAGS changes rebuild everything.
lane_walks="$(mktemp)"
python3 -I model/checker/lane_check.py --walks "$lane_walks"
for prov in ring aws-lc; do
    echo "-- provider $prov"
    ptarget="${CARGO_TARGET_DIR:-$root/target}/provider-$prov"
    pflags="--cfg k5p_crypto_test_provider=\"$prov\""
    # test_cfg is compiled out when the cfg didn't take, so its own line is looked for:
    # no line, no pass.
    cfg_out="$(mktemp)"
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" K5P_CRYPTO_EXPECT="$prov" \
        cargo test -p k5-p-crypto --locked --features "$prov" --test test_cfg --test provider -- --nocapture 2>&1 | tee "$cfg_out"
    case "$prov" in ring) pmod=ring_provider::Ring ;; aws-lc) pmod=awslc_provider::AwsLc ;; esac
    grep -q "^k5p_crypto::RustCrypto is k5p_crypto::$pmod\$" "$cfg_out" || {
        echo "the test cfg for $prov did not take: test_cfg did not run or named another provider" >&2
        exit 1
    }
    rm -f "$cfg_out"
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" \
        cargo test -p k5-p --locked --features "k5-p-crypto/$prov"
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" \
        cargo test -p k5-p --locked --features "test-hooks k5-p-crypto/$prov" --test negatives
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" K5P_LANE_WALKS="$lane_walks" \
        cargo test -p k5-p --locked --features "test-hooks k5-p-crypto/$prov" --test lane_model -- --nocapture
    # The data loop and the daemon, end to end, under the forced provider
    # (Selected::at_start_up follows the cfg, not the CPU).
    if [ "$(uname -s)" = Linux ]; then
        RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" \
            cargo test -p k5-net --locked --features "dev-static-peers k5-p-crypto/$prov" --test dataplane --test lanes
    fi
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" \
        cargo test -p k5-net --locked --features "dev-static-peers k5-p-crypto/$prov" --test daemon
    RUSTFLAGS="$pflags" CARGO_TARGET_DIR="$ptarget" \
        cargo run -p k5-p-fuzz --bin k5p-fuzz --profile fuzz --locked --features "k5-p-crypto/$prov" -- \
        session_receive,endpoint_pair,lane,responder,initiator,dataplane_receive --seconds 30 --seed 1
done
rm -f "$lane_walks"

step "k5-roster: a branch of 5,000 entries (the first 4,096 are kept), in the fuzz profile"
# NEG-CN32's third variant makes and judges 5,000 signed entries: minutes unoptimized.
# The fuzz profile is optimized and keeps debug assertions and overflow checks on.
cargo test -p k5-roster --locked --profile fuzz --features long-tests --test limits_long

step "the Mac approver: its test-only access controls never ship, and its Enclave tests (macOS)"
# The release review's condition (job 94): k5-enclave's dev-no-biometry and k5-net's
# dev-approver-test are off by default, named by no other manifest, off in k5-net's
# shipped feature graph on every target, and refused by a release build
# (scripts/approver-feature-check.sh). On macOS the Secure Enclave path runs with the
# test-only access controls (no Touch ID on a compute Mac): k5-enclave's tests, the
# approver's own with the Enclave, and the same operations through the helper (`k5net
# __enclave-helper`, the child a root approver runs them in), each by its own "... ok"
# line. These run as the node's user; the run as root is scripts/enclave-root-run.sh.
bash scripts/approver-feature-check.sh
if [ "$(uname -s)" = Darwin ]; then
    cargo clippy -p k5-enclave -p k5-net --all-targets --locked \
        --features k5-enclave/dev-no-biometry,k5-net/dev-approver-test -- -D warnings
    approver_log="$(mktemp)"
    cargo test -p k5-enclave --locked --features dev-no-biometry -- --test-threads 1 2>&1 | tee "$approver_log"
    cargo test -p k5-net --locked --features dev-approver-test --lib -- tools::approver tools::standby --test-threads 1 2>&1 | tee -a "$approver_log"
    cargo test -p k5-net --locked --features dev-approver-test --test enclave_as_user -- --test-threads 1 2>&1 | tee -a "$approver_log"
    for t in a_key_is_made_loads_back_as_itself_and_signs_what_verifies \
        the_vectors_p256_case_signed_by_the_enclave_verifies \
        every_signature_leaves_with_s_in_the_lower_half another_keys_blob_is_refused \
        the_access_control_is_read_back_and_must_match with_no_user_to_ask_nothing_is_signed \
        a_touch_id_key_is_not_made_where_there_is_no_touch_id \
        a_touch_id_or_password_key_is_made_and_loads_as_itself \
        tools::approver::tests::enclave::a_touch_id_or_password_key_opens_as_itself_and_as_nothing_else \
        a_seed_sealed_to_an_enclave_key_opens_with_that_key_alone \
        with_no_user_to_ask_nothing_is_decrypted \
        tools::approver::tests::enclave::enroll_open_approve_swap_and_replace \
        tools::approver::tests::enclave::a_refused_touch_id_signs_nothing \
        tools::approver::tests::a_new_approver_directory_is_kept_out_of_time_machine \
        tools::standby::tests::enclave::create_seals_a_seed_that_opens_to_its_public_half_and_show_reprints_it \
        tools::standby::tests::enclave::show_refuses_a_swapped_blob_a_wrong_public_half_and_an_open_file \
        tools::standby::tests::enclave::a_default_standby_records_touch_id_or_password \
        the_program_answers_through_the_frame the_helper_refuses_what_is_no_request \
        enclave::make_load_sign_and_decrypt_through_the_helper \
        enclave::the_enclaves_errors_come_back_typed \
        enclave::the_approvers_files_stay_this_processs_and_its_key_signs; do
        if ! grep -qE "^test $t \.\.\. ok$" "$approver_log"; then
            echo "the Enclave test $t did not run and pass" >&2
            exit 1
        fi
    done
    echo "the Enclave tests ran and passed, each by name"
fi

step "the app (app/scripts/check.sh: its own workspace and npm tree)"
bash app/scripts/check.sh

fi

if [ "$shard" = all ]; then
    step "gate passed"
else
    step "gate shard $shard/2 passed: half the gate; the gate passes only when shard $((3 - shard))/2 passes on the same commit"
fi
