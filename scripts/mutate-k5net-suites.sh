# K5P §4.1 (drafts 88, 89) and control §3.3 (draft 116) in k5-net and k5-node: each
# peer's Member carries its record's list, a static peer this machine's, and the byte a
# machine writes is 3 with hardware AES and 2 without; two lists with no suite in common
# are counted, logged and shown by `status`; the node says its own record's list and its
# join hub's (interface v2.16, OwnSuites and JoinHub), and the data loop takes both. Each
# mutation must make a test fail: crates/k5-net/tests/suites.rs, the daemon's status
# test, the node's own tests, or the unit tests named below. Unmutated they pass. The
# files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
D=crates/k5-net/src/dataplane.rs
N=crates/k5-net/src/node/mod.rs
C=crates/k5-net/src/control.rs
R=crates/k5-net/src/node/run.rs
NO=crates/k5-node/src/node.rs
J=crates/k5-node/src/node/joiner.rs
FILES="$D $N $C $R $NO $J"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
# The runs, each with its own log: k5-net's suites tests and its unit tests, the daemon's
# status test, and the node's two.
RUNS="suites lib daemon node joiner"
run() {
  cargo test --locked -p k5-net --no-fail-fast --test suites >"$KEEP/suites" 2>&1
  st_suites=$?
  cargo test --locked -p k5-net --no-fail-fast --lib -- the_suites_written a_record_carries_its_suites >"$KEEP/lib" 2>&1
  st_lib=$?
  cargo test --locked -p k5-net --no-fail-fast --features dev-static-peers --test daemon -- a_peer_with_no_suite_in_common >"$KEEP/daemon" 2>&1
  st_daemon=$?
  cargo test --locked -p k5-node --no-fail-fast --test node -- own_suites >"$KEEP/node" 2>&1
  st_node=$?
  cargo test --locked -p k5-node --no-fail-fast --test joiner -- join_hub >"$KEEP/joiner" 2>&1
  st_joiner=$?
  for r in $RUNS; do grep -E "^test .* FAILED$|^error(\[|:)|panicked at" "$KEEP/$r" | cut -c1-200; done
  echo "=== $1: test exits suites $st_suites, lib $st_lib, daemon $st_daemon, node $st_node, joiner $st_joiner"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st_suites" "$KEEP/suites"
  mutation_saw "$st_lib" "$KEEP/lib"
  mutation_saw "$st_daemon" "$KEEP/daemon"
  mutation_saw "$st_node" "$KEEP/node"
  mutation_saw "$st_joiner" "$KEEP/joiner"
  mutation_end
}
mutate "an admitted peer's Member built without its record's list" $D '        let mut m = Member::new(*peer, record.static_key, kem)
            .hub(record.hub)
            .suites(record_suites(record));' '        let mut m = Member::new(*peer, record.static_key, kem).hub(record.hub);'
mutate "a hub tried as a member built without its record's list" $D '                Member::new(*hub, record.static_key, kem)
                    .hub(true)
                    .suites(record_suites(record)),' '                Member::new(*hub, record.static_key, kem).hub(true),'
mutate "a static peer built without this machine's list" $D 'Member::new(peer.id, peer.static_key, peer.kem_key.clone()).suites(self.ep.suites());' 'Member::new(peer.id, peer.static_key, peer.kem_key.clone());'
mutate "the record written as 3 whatever the CPU" $N '    if hardware_aes() {
        k5p::wire::Suites::BOTH.byte()' '    if true {
        k5p::wire::Suites::BOTH.byte()'
mutate "no suite in common neither counted nor logged" $D '        if self.ep.suite_with(peer) == Some(None) {' '        if false {'
mutate "OwnSuites not said" $NO '            self.suites_said = Some(suites);
            out.push(Effect::OwnSuites(suites));' '            self.suites_said = Some(suites);'
mutate "JoinHub not said" $J '            out.push(Effect::JoinHub {
                suites: record.suites,
            });' '            let _ = record;'
mutate "OwnSuites not given to the endpoint" $D '        c.ep.set_suites(suites_of(suites));' '        let _ = suites;'
mutate "JoinHub not given to the endpoint" $D '            c.ep.join_hub_suites(&principal, suites_of(suites));' '            let _ = (principal, suites);'
mutate "a new endpoint not given the own suites" $R '        if let Some(suites) = self.own_suites {
            pl.own_suites(suites, now_ms);
        }' ''
mutate "the status line missing for no suite in common" $C '                let _ = writeln!(t, "  {NO_SUITE_IN_COMMON}");' '                let _ = &t;'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
for r in $RUNS; do
  eval "s=\$st_$r"
  mutation_unmutated "UNMUTATED, $r" "$s" "$KEEP/$r"
done
mutation_finish
