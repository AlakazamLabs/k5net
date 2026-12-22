# The fleet's starting policy (dist/v0.1/fleet-policy.conf): the shipped file,
# its placeholder refusal, the oracle written from the design's table, and the policy's
# matching, through real data loops and real handshakes. Each mutation must make the
# tests named for it fail; unmutated they pass. The files are changed in this job's copy
# only and put back. Each mutation is one command in the shape
# scripts/check-mutations.py reads: mutate "name" FILE 'text there now' 'text put in'
# WHICH, WHICH being file (network.rs's unit tests of the shipped file), loops
# (tests/policy.rs's fleet tests), sessions (tests/policy_sessions.rs's fleet test) or
# net (tests/network.rs's test network, whose rule is in a rules file).
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-net/src/tools/network.rs
F=dist/v0.1/fleet-policy.conf
O=crates/k5-net/tests/policy_fleet/oracle.rs
M=crates/k5-net/src/policy/mod.rs
C=crates/k5-control/src/policy.rs
FILES="$N $F $O $M $C"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # which
  case "$1" in
    file) set -- -p k5-net --lib -- tools::network::tests::the_shipped_fleet_policy tools::network::tests::a_placeholder_uncommented ;;
    loops) set -- -p k5-net --test policy -- the_fleet_policy ;;
    sessions) set -- -p k5-net --test policy_sessions -- the_fleet_policy ;;
    net) set -- -p k5-net --test network -- a_test_network_is_made_by_its_tools_and_a_machine_joins_it ;;
  esac
  timeout 30m cargo test --locked --no-fail-fast "$@" --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|panicked at|^error(\[|:)" "$KEEP/out" | cut -c1-220 | head -8
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  return $st
}
mutate() { # name file old new which
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  st=$?
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a placeholder uncommented is accepted (read as a value)" $N "    if let Some(p) = words.iter().find(|w| w.contains('<') || w.contains('>')) {" "    if let Some(p) = words.iter().find(|_| false) {" file
mutate "the shipped file widened (laptop to any member)" $F 'rule role:laptop role:server tcp 22' 'rule role:laptop any tcp 22' file
mutate "the shipped file widened, through the loops" $F 'rule role:laptop role:server tcp 22' 'rule role:laptop any tcp 22' loops
mutate "a service row shipped uncommented" $F '# rule role:server role:server tcp <PORT>' 'rule role:server role:server tcp 9443' file
mutate "the oracle's admin row without Screen Sharing" $O '    if from == Admin && [SSH, SCREEN_SHARING, PING].contains(&probe) {' '    if from == Admin && [SSH, PING].contains(&probe) {' loops
mutate "a role matched one off (the data loop)" $M '            Party::Role(r) => *r == m.role,' '            Party::Role(r) => *r == m.role || *r + 1 == m.role,' loops
mutate "any member includes the signer (the data loop)" $M '        if m.role == SIGNER_ROLE {
            return false;
        }
        match p {' '        if false && m.role == SIGNER_ROLE {
            return false;
        }
        match p {' loops
mutate "the signer's row admits a member (the session row)" $C '        Row::Signer
    } else if may_talk(' '        Row::MayTalk
    } else if may_talk(' sessions
mutate "a rules file named in network.conf read as nothing" $N '                rule_lines.extend(rule_file_lines(&file.display().to_string(), &text)?);' '                let _ = rule_file_lines(&file.display().to_string(), &text)?;' net
restore
for w in file loops sessions net; do
  echo "=== UNMUTATED: $w"
  run "$w"
  mutation_unmutated "UNMUTATED $w" "$?" "$KEEP/out"
done
mutation_finish
