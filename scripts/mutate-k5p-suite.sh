# K5P drafts 88 and 89 in k5-p (rows N90, N91, N92): the suite of an INIT follows from
# the two lists and from nothing else; a responder answers any suite it lists; a joiner
# starts in suite 2; a join session is renewed at REKEY_AFTER with nothing to send.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
R=crates/k5-p/src/responder.rs
S=crates/k5-p/src/session.rs
W=crates/k5-p/src/wire.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$R" "$KEEP/responder.rs" && cp "$S" "$KEEP/session.rs" && cp "$W" "$KEEP/wire.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/responder.rs" "$R" && cp "$KEEP/session.rs" "$S" && cp "$KEEP/wire.rs" "$W" || exit 9; }
run() {
  # The rows' own tests, and the tests of a list that changes under an attempt and
  # of a CONF in a suite no longer listed.
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked --test endpoint -- n90_ n91_ n92_ k4_9_7_ an_attempt_under_way a_conf_in_a_suite >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "N90: the suite is this machine's own first, whatever the peer lists" $W '        let both = Suites(self.0 & other.0);' '        let both = Suites(self.0 | (other.0 & 0));'
mutate "N90 (a): a handshake given up is tried again in the other suite both list" $E '        let Some(suite) = suite_for(self.suites, state) else {
            return Err(Refused::NotAllowed);
        };' '        let Some(suite) = suite_for(self.suites, state) else {
            return Err(Refused::NotAllowed);
        };
        let suite = if state.initiator.not_before() > 0
            && self.suites.has(Suite::ChaChaPoly)
            && state.member.suites.has(Suite::ChaChaPoly)
        {
            Suite::ChaChaPoly
        } else {
            suite
        };'
mutate "N90 (d): with no suite in common the initiator offers suite 2" $E '        _ => own.pair(state.member.suites),' '        _ => Some(
            own.pair(state.member.suites)
                .unwrap_or(Suite::ChaChaPoly),
        ),'
mutate "N90: this machine's new list is not taken" $E '    pub fn set_suites(&mut self, suites: Suites) {
        self.suites = suites;' '    pub fn set_suites(&mut self, suites: Suites) {
        let _ = suites;'
mutate "draft 89: a record that changes keeps its old list" $E '            state.member = member;' '            let held = state.member.suites;
            state.member = member;
            state.member.suites = held;'
mutate "N91 (a): the responder answers a suite it does not list" $R '        if !directory.lists(init.suite()) {' '        if !directory.lists(init.suite()) && init.suite() != init.suite() {'
mutate "draft 88, the CONF: the responder takes a CONF in a suite it does not list" $R '        if !directory.lists(conf.suite()) {' '        if !directory.lists(conf.suite()) && conf.suite() != conf.suite() {'
mutate "N91 (b): a responder that lists both answers suite 1 only" $E '        self.suites.has(suite)
    }' '        self.suites.has(suite) && (suite == Suite::AesGcm || !self.suites.has(Suite::AesGcm))
    }'
mutate "N92: a joiner's first handshake follows its own list" $E '        Some(Join::Hub { suites: None, .. }) => Some(Suite::ChaChaPoly),' '        Some(Join::Hub { suites: None, .. }) => own.pair(Suites::BOTH),'
mutate "N92: a joiner never takes its hub's list" $E '                *held = Some(suites);' '                let _ = (&held, suites);'
mutate "N92, CQ-88-1: no renewal is due for a join session with nothing to send" $S '                    || (matches!(slot, Slot::RestrictedMine) && s.kind == Kind::Join)
            })
            .filter(|s| !s.renewed())' '                    || (matches!(slot, Slot::RestrictedMine) && s.kind == Kind::Join && s.renewed())
            })
            .filter(|s| !s.renewed())'
mutate "K4.9.7, CQ-88-1: a join session past REKEY_AFTER is renewed only when the joiner next sends" $E '        let renewed = [Slot::Current, Slot::ControlOnly, Slot::RestrictedMine];' '        let renewed = [Slot::Current, Slot::ControlOnly, Slot::ControlOnly];'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
