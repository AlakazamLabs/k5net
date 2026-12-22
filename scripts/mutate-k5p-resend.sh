# Paths draft 27 (§9: "which datagram is a resend is told by its cause and not by the
# clock"): k5-p marks what its §9.1 timer resends, on the step and on each datagram it
# hands over, and nothing else.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
I=crates/k5-p/src/initiator.rs
E=crates/k5-p/src/endpoint.rs
cp "$I" "$KEEP/initiator.rs" && cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/initiator.rs" "$I" && cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test initiator --test endpoint -- resend_ >"$KEEP/out" 2>&1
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
mutate "resend: the timer's INIT again is not marked" $I '                Ok(Step::resending(send))' '                Ok(Step::sending(send))'
mutate "resend: the cookie request sent again alone is not marked" $I '                    return Ok(Step::resending(vec![request.to_vec()]));' '                    return Ok(Step::sending(vec![request.to_vec()]));'
mutate "resend: a repeated CONF is marked" $I '                    return Ok(Step::sending(vec![a.conf.clone()]));' '                    return Ok(Step::resending(vec![a.conf.clone()]));'
mutate "resend: every step that sends is marked" $I '    fn sending(send: Vec<Vec<u8>>) -> Self {
        Step {
            send,
            event: Event::None,
            resend: false,' '    fn sending(send: Vec<Vec<u8>>) -> Self {
        Step {
            send,
            event: Event::None,
            resend: true,'
mutate "resend: the endpoint does not carry the mark to the datagram" $E '        let resend = step.resend;' '        let resend = false;'
mutate "resend: the endpoint marks every handshake datagram of a step" $E '        let resend = step.resend;' '        let resend = true;'
# The resend is built for the address named before the timer fires, and resend_due says
# when that is (K5P's interface; paths §9: each resend on the next relayed path).
mutate "resend_due: the first resend is said to be due at the second one" $I '            Phase::AwaitResp(a) if !a.resent_1 => Some(a.started_ms + RESEND_1_MS),' '            Phase::AwaitResp(a) if !a.resent_1 => Some(a.started_ms + RESEND_2_MS),'
mutate "resend_due: the second resend is never said to be due" $I '            Phase::AwaitResp(a) if !a.resent_2 => Some(a.started_ms + RESEND_2_MS),
            _ => None,' '            Phase::AwaitResp(a) if !a.resent_2 => None,
            _ => None,'
mutate "resend_due: the give-up is said to be a resend" $I '            Phase::AwaitResp(a) if !a.resent_2 => Some(a.started_ms + RESEND_2_MS),
            _ => None,' '            Phase::AwaitResp(a) if !a.resent_2 => Some(a.started_ms + RESEND_2_MS),
            Phase::AwaitResp(a) => Some(a.started_ms + GIVE_UP_MS),
            _ => None,'
mutate "a resend goes whole though the address it goes to is marked small" $I '        let small = self.small_path(now_ms);
        let target = self.target;
        match &mut self.phase {' '        let small = false;
        let target = self.target;
        match &mut self.phase {'
mutate "a resend carries no cookie of the address it goes to" $I '        let cookie = self.live_cookie(now_ms);
        let small = self.small_path(now_ms);
        let target = self.target;' '        let cookie = None;
        let small = self.small_path(now_ms);
        let target = self.target;'
mutate "resends_due lists a peer whose resend is not due yet" $E '            .filter(|(_, state)| state.initiator.resend_due().is_some_and(|at| at <= now_ms))' '            .filter(|(_, state)| state.initiator.resend_due().is_some())'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
