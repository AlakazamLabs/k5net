# Each mutation of may_talk (crates/k5-control/src/policy.rs) must make the AV5 test
# fail; unmutated it passes. The job's git directory is read-only: the file is kept aside.
set -o pipefail
. scripts/lib/mutations.sh
F=crates/k5-control/src/policy.rs
KEEP=$(mktemp -d)
cp "$F" "$KEEP/policy.rs" || exit 9
mutate() { # name file old new
  cp "$KEEP/policy.rs" "$F" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/policy.rs" "$F" | head -4
  cargo test --locked -p k5-control --test policy av5_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test |^test result|panicked|may_talk\(|§2 at" "$KEEP/out" | cut -c1-300
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "one direction only" "$F" 'forward || back' 'forward'
mutate "the signer's machine matches like any member" "$F" 'if role == SIGNER_ROLE {' 'if false && role == SIGNER_ROLE {'
mutate "a role end matches any role" "$F" '1 => (1..=4).contains(&who[0]) && role == who[0],' '1 => (1..=4).contains(&who[0]),'
mutate "a member end matches any member" "$F" '2 => peer_id == who,' '2 => true,'
mutate "a machine may talk to itself" "$F" 'if a == b {
        return false;
    }
    let (Some(role_a)' 'let (Some(role_a)'
mutate "the table asks may_talk at a hub" "$F" '} else if is_hub(a) {
        Row::AtHub
    } else if is_hub(b) {' '} else if is_hub(b) {'
mutate "a pair with no rule gets the may-talk row" "$F" 'Row::NoRule
    }
}' 'Row::MayTalk
    }
}'
cp "$KEEP/policy.rs" "$F" || exit 9
# The node's use of the table (crates/k5-node/src/node.rs), one mutation a row it lowers.
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
mutate_node() { # name file old new test-binary filter
  cp "$KEEP/node.rs" "$N" || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/node.rs" "$N" | head -4
  cargo test --locked -p k5-node --test "$5" "$6" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test |^test result|panicked|at [a-z ]*$" "$KEEP/out" | cut -c1-300
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate_node "members no rule connects are admitted" "$N" '        .allows()
    }

    /// Whether this node has told the daemon' '        .allows()
            && false
    }

    /// Whether this node has told the daemon' policy ac4_
mutate_node "members no rule connects are admitted (the rule-change test)" "$N" '        .allows()
    }

    /// Whether this node has told the daemon' '        .allows()
            && false
    }

    /// Whether this node has told the daemon' policy a_rule_added
mutate_node "the machine of the signer has sessions with members" "$N" '        if self.role == Role::Signer {
            return true;
        }' '        if self.role == Role::Signer {
            return false;
        }' policy ac4_
mutate_node "a SessionUp for an unadmitted peer is taken" "$N" '                if self.stage == Stage::Running && !self.admitted(&peer) {' '                if false && self.stage == Stage::Running && !self.admitted(&peer) {' policy a_session_the_daemon_reports
cp "$KEEP/node.rs" "$N" || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-control --test policy 2>&1 | grep -E "^test |^test result"
cargo test --locked -p k5-node --test policy >"$KEEP/out" 2>&1
st=$?
grep -E "^test |^test result" "$KEEP/out"
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
