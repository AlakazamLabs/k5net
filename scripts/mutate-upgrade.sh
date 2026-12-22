# Upgrade with rollback (milestone 6; the release review's conditions 2 to 4):
# the release's signature unchecked, a version not newer taken, a file's hash unchecked,
# a file the manifest does not list taken, a link taken, setgid taken, the test key taken
# off a test network, a rollback run over a format the previous version can't read, the
# judge healthy with no hub session, no rollback at the limit, and the signer's limit
# shortened; and the key-statement chain: a link unchecked, the statements' label the
# release's, the chain not followed, a chain signed by another key than its end, and the
# test key not said; and the units: names' oneshot starting /usr/local/bin/k5net, names'
# units not written by a first install, their path unit not enabled, and adopt not
# rewriting a member's units. Each must make every test named for it fail; unmutated
# they pass.
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads.
#   bash scripts/mutate-upgrade.sh          every mutation, then unmutated
#   bash scripts/mutate-upgrade.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-upgrade.sh prove    only the mutation meant to survive and its
#                                           test unmutated: "1 survived", exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
R=crates/k5-net/src/release.rs
U=crates/k5-net/src/upgrade.rs
I=crates/k5-net/src/install.rs
C=crates/k5-net/src/tools/upgrade.rs
H=crates/k5-net/src/units/k5net-hosts.service
FILES=("$R" "$U" "$I" "$C" "$H")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
SIG="-p k5-net --lib release::tests::both_signatures_and_the_label_are_required"
EXACT="-p k5-net --lib release::tests::a_package_is_exactly_its_manifest"
TESTKEY="-p k5-net --lib release::tests::a_signed_package_checks_and_the_test_key_is_a_test_networks"
NEWER="-p k5-net --lib release::tests::newer_only_formats_read_and_a_rollback_only_where_it_reads"
JUDGE="-p k5-net --lib upgrade::tests::healthy_is_what_held_before_by_role"
LIMIT="-p k5-net --lib upgrade::tests::the_watcher_commits_or_rolls_back_at_the_limit"
SLOW="-p k5-net --lib upgrade::tests::a_crash_loop_or_silence_rolls_back_and_the_signer_has_180_s"
ADOPT="-p k5-net --lib install::tests::a_v0_1_install_is_adopted_by_the_tool"
OWNED="-p k5-net --lib install::tests::a_directory_writable_by_others_is_refused"
STAGED="-p k5-net --lib install::tests::a_staged_package_is_exactly_its_manifest_or_nothing_is_left"
ONE="-p k5-net --lib install::tests::one_upgrade_at_a_time"
FLOW="-p k5-net --lib tools::upgrade::tests::an_upgrade_is_committed_and_a_broken_one_rolled_back_by_its_watcher"
ADOPTFLOW="-p k5-net --lib tools::upgrade::tests::adopt_restarts_through_current_and_is_judged_healthy"
FIRST="-p k5-net --lib tools::upgrade::tests::a_first_install_lays_out_versions_once"
PENDINGT="-p k5-net --lib tools::upgrade::tests::adopt_without_a_daemon_to_judge_does_nothing"
SIGNER="-p k5-net --lib tools::upgrade::tests::the_signer_is_not_upgraded_with_a_next_key_or_a_held_reroot"
MAC="-p k5-net --lib tools::upgrade::tests::a_mac_package_is_checked_by_team_and_gatekeeper_before_its_quarantine_goes"
CHAIN="-p k5-net --lib release::tests::a_release_key_is_replaced_through_a_chain_of_statements"
CHAINCLI="-p k5-net --lib release::tests::the_command_line_makes_and_signs_through_a_chain"
KEYS="-p k5-net --lib release::tests::the_build_says_its_release_keys"
EVERY="-p k5-net --lib tools::upgrade::tests::every_unit_we_ship_starts_current_and_the_tool_knows_it"
n=0
TEST_LIMIT=1800
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$rc"
  [ "$rc" -eq 124 ] && st="$rc caught (timeout)"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^error" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [$1] test exit $st"
  return "$rc"
}
skip() { # name: whether this mutation is not chosen
  n=$((n + 1))
  if [ "$ONLY" = prove ]; then [ "$1" = "$PROVE" ] || return 0
  elif [ "$1" = "$PROVE" ]; then return 0
  elif [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return 0 ;; esac
  fi
  return 1
}
mutate() { # name file old new tests...
  local name="$1"
  skip "$name" && return 0
  shift
  local file="$1" old="$2" new="$3"
  shift 3
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -16
  local t rc
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
    rc=${PIPESTATUS[0]}
    [ "$rc" -ne 0 ] || echo "=== MUTATION $n: NOT CAUGHT by [$t]"
    mutation_saw "$rc" "$KEEP/test-out.txt"
  done
  mutation_end
}
unmutated() { # test
  run "$1" | sed "s/^=== \[/=== UNMUTATED: [/"
  local rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$1]" "$rc" "$KEEP/test-out.txt"
}
PROVE="a comment worded otherwise (meant to survive)"
mutate "the release's signature unchecked" \
  "$R" '            Ok(last) if hybrid_verify(&last, LABEL, text.as_bytes(), sig).is_ok() => {' '            Ok(last) if hybrid_verify(&last, LABEL, text.as_bytes(), sig).is_ok() || true => {' \
  "$SIG"
mutate "a version not newer taken" \
  "$R" '    if m.version <= current {' '    if m.version < current {' \
  "$NEWER"
mutate "a file's hash unchecked" \
  "$R" '        if &p.hash(&[&bytes]) != sha {' '        if false && &p.hash(&[&bytes]) != sha {' \
  "$EXACT"
mutate "a file the manifest does not list taken" \
  "$R" '        if !m.files.iter().any(|(p, _)| p == path) {' '        if false && !m.files.iter().any(|(p, _)| p == path) {' \
  "$EXACT"
mutate "a link taken" \
  "$R" '                return Err(format!("{path}: not a regular file (a link or a device)"));' '                continue;' \
  "$EXACT"
mutate "setgid taken" \
  "$R" '    if mode & 0o6000 != 0 {' '    if mode & 0o4000 != 0 {' \
  "$EXACT"
mutate "the test key taken off a test network" \
  "$R" '    if kind == KeyKind::Test && !test_network {' '    if false && kind == KeyKind::Test && !test_network {' \
  "$TESTKEY"
mutate "a rollback run over a format the previous version can't read" \
  "$R" '            .is_some_and(|f| f.reads(*v))
        {
            return Err(format!(
                "the previous version' '            .is_some_and(|f| f.reads(*v) || true)
        {
            return Err(format!(
                "the previous version' \
  "$NEWER"
mutate "the judge healthy with no hub session" \
  "$U" '                now.hub_sessions > 0 || before.hub_sessions == 0,
                "no normal session with a hub",
            );
            need(
                now.heartbeat_fresh' '                true,
                "no normal session with a hub",
            );
            need(
                now.heartbeat_fresh' \
  "$JUDGE" "$LIMIT"
mutate "no rollback at the limit" \
  "$U" '        } else if look.secs >= limit(self.role) {' '        } else if false && look.secs >= limit(self.role) {' \
  "$LIMIT" "$SLOW"
mutate "the signer's limit shortened to 120 s" \
  "$U" '        Role::Signer => 180,' '        Role::Signer => 120,' \
  "$SLOW"
mutate "adopt over a program writable by others" \
  "$I" '    check_owned(layout, &bin)?;' '    let _ = &bin;' \
  "$ADOPT"
mutate "a directory writable by others taken" \
  "$I" '    if !meta.file_type().is_symlink() && meta.permissions().mode() & 0o022 != 0 {' '    if false && !meta.file_type().is_symlink() && meta.permissions().mode() & 0o022 != 0 {' \
  "$OWNED"
mutate "a refused package's staging left behind" \
  "$I" '    if staged.is_err() {' '    if false && staged.is_err() {' \
  "$STAGED"
mutate "two upgrades at once" \
  "$I" '    match file.try_lock() {' '    match Ok::<(), fs::TryLockError>(()) {' \
  "$ONE"
mutate "an upgrade taken while one is being judged" \
  "$C" '    if layout.lib().join(PENDING).exists() {
        return Err(Fail::no(' '    if false && layout.lib().join(PENDING).exists() {
        return Err(Fail::no(' \
  "$PENDINGT"
mutate "the watcher run from the new version" \
  "$C" '    let watcher = previous_dir.join("k5net")' '    let watcher = new_dir.join("k5net")' \
  "$FLOW"
mutate "no switch back when the watcher rolls back" \
  "$C" '                install::switch_back(layout).map_err(Fail::no)?;' '                let _ = layout;' \
  "$FLOW"
mutate "a first install over a unit there" \
  "$C" '        if fs::symlink_metadata(&to).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: a first install never writes over a unit.' '        if false && fs::symlink_metadata(&to).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: a first install never writes over a unit.' \
  "$FIRST"
mutate "adopt not restarted through current" \
  "$C" '        sys.run("systemctl", &["restart", service(cfg)])
            .map_err(Fail::no)?;' '        let _ = service(cfg);' \
  "$ADOPTFLOW"
mutate "the signer upgraded with a next key kept" \
  "$C" '    if next_file.exists() || next_cred.exists() {' '    if false && (next_file.exists() || next_cred.exists()) {' \
  "$SIGNER"
mutate "a Mac package with a refused signature taken" \
  "$C" '    .map_err(|why| format!("the program'"'"'s code signature: {why}"))?;' '    .ok();' \
  "$MAC"
mutate "the Mac's team not pinned" \
  "$C" '        format!("=anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");' '        format!("=anchor apple generic{}", &team[..0]);' \
  "$MAC"
mutate "a key statement unchecked" \
  "$R" '        if hybrid_verify(&at, KEY_LABEL, &key_bytes(&s.key), &s.sig).is_err() {' '        if false && hybrid_verify(&at, KEY_LABEL, &key_bytes(&s.key), &s.sig).is_err() {' \
  "$CHAIN"
mutate "the statements signed under the release's label" \
  "$R" 'pub const KEY_LABEL: &[u8] = b"k5net release key";' 'pub const KEY_LABEL: &[u8] = b"k5net release";' \
  "$CHAIN"
mutate "the chain not followed" \
  "$R" '        match follow(root, &m.keys) {' '        match follow(root, &m.keys[..0]) {' \
  "$CHAIN" "$CHAINCLI"
mutate "a chain signed by another key than its end" \
  "$R" '    if chain.last().is_some_and(|s| &s.key != key.public()) {' '    if chain.last().is_some_and(|s| &s.key != key.public() && false) {' \
  "$CHAIN"
mutate "the test key not said" \
  "$R" '        "; and the TEST key (a test build: trusted on a test network alone)"' '        ""' \
  "$KEYS"
mutate "names' oneshot starts /usr/local/bin/k5net" \
  "$H" 'ExecStart=/usr/local/lib/k5net/current/k5net hosts-apply --config /etc/k5net/k5net.conf' 'ExecStart=/usr/local/bin/k5net hosts-apply --config /etc/k5net/k5net.conf' \
  "$EVERY"
mutate "names' path unit not written by a first install" \
  "$C" '            ("k5net-hosts.path", "etc/systemd/system/k5net-hosts.path"),' '            // (taken out)' \
  "$EVERY" "$FIRST"
mutate "names' path unit not enabled" \
  "$C" '            sys.run("systemctl", &["enable", "--now", "k5net-hosts.path"])' '            sys.run("systemctl", &["enable", "k5net-hosts.path"])' \
  "$FIRST"
mutate "adopt does not rewrite a member's units" \
  "$C" '    for (signer, mac) in [(false, false), (true, false), (false, true)] {' '    for (signer, mac) in [(true, false), (false, true)] {' \
  "$EVERY" "$ADOPTFLOW"
mutate "a comment worded otherwise (meant to survive)" \
  "$U" '/// Restarts of the new process that make a crash loop.' '/// Restarts of the new process that are a crash loop.' \
  "$SLOW"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$SLOW"
else
  for t in "$SIG" "$EXACT" "$TESTKEY" "$NEWER" "$JUDGE" "$LIMIT" "$SLOW" "$ADOPT" "$OWNED" "$STAGED" "$ONE" "$FLOW" "$ADOPTFLOW" "$FIRST" "$PENDINGT" "$SIGNER" "$MAC" "$CHAIN" "$CHAINCLI" "$KEYS" "$EVERY"; do unmutated "$t"; done
fi
mutation_finish
