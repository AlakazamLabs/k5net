# A first install starts nothing (tools/upgrade.rs, `first_install`): made to start the
# daemon, or to have it started at the next boot, in each of three ways, the test
# a_first_install_lays_out_versions_once must fail; unmutated it passes. Each mutation
# has the Mac's call and Linux's, so the script judges the host it runs on: run it on
# both. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-net/src/tools/upgrade.rs
KEEP=$(mktemp -d)
cp "$C" "$KEEP/upgrade.rs" || exit 9
run() {
  cargo test --locked -p k5-net --lib -- --exact tools::upgrade::tests::a_first_install_lays_out_versions_once >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^error(\[|:)|the first install started" "$KEEP/out" | cut -c1-90
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  cp "$KEEP/upgrade.rs" "$C" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "the install loads the daemon (bootstrap), or enables it" $C '    log(layout, &format!("installed {version} in {}", dir.display()));' '    let _ = if mac {
        sys.run("launchctl", &["bootstrap", "system", LAUNCHD_PLIST_AT])
    } else {
        sys.run("systemctl", &["enable", "k5net.service"])
    };
    log(layout, &format!("installed {version} in {}", dir.display()));'
mutate "the install loads the daemon the old way (load), or starts it" $C '    log(layout, &format!("installed {version} in {}", dir.display()));' '    let _ = if mac {
        sys.run("launchctl", &["load", "-w", LAUNCHD_PLIST_AT])
    } else {
        sys.run("systemctl", &["start", "k5net.service"])
    };
    log(layout, &format!("installed {version} in {}", dir.display()));'
mutate "the install kicks the daemon off, or enables it now" $C '    log(layout, &format!("installed {version} in {}", dir.display()));' '    let _ = if mac {
        sys.run("launchctl", &["kickstart", "-k", "system/dev.k5net.daemon"])
    } else {
        sys.run("systemctl", &["enable", "--now", "k5net.service"])
    };
    log(layout, &format!("installed {version} in {}", dir.display()));'
cp "$KEEP/upgrade.rs" "$C" || exit 9
mutation_finish
