# The mutations of `k5net suspend` and `k5net reinstate` (control §7; tools::suspend,
# node::suspensions, and what k5-node remembers of other notices). Each must make the
# test named for it fail; unmutated they pass.
# Run from the repository root on a compute node. The verdicts and the exit are
# scripts/lib/mutations.sh's.
set -o pipefail
. scripts/lib/mutations.sh
S=crates/k5-net/src/tools/suspend.rs
T=crates/k5-net/src/node/suspensions.rs
R=crates/k5-net/src/node/run.rs
A=crates/k5-net/src/appsock.rs
N=crates/k5-node/src/node.rs
FILES=("$S" "$T" "$R" "$A" "$N")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
LOST="-p k5-net --test network a_lost_machine_is_cut_off_with_the_signer_down_and_let_back_in"
HUB="-p k5-net --test network cutting_a_hub_off_takes_two_approvers"
PROMPT="-p k5-net --lib tools::approver::tests::a_suspension_says_which_machine_and_what_undoing_takes"
STALE="-p k5-net --lib tools::suspend::tests::stale_knowledge_is_read_from_the_status"
HEAD="-p k5-net --lib node::tests::the_last_head_is_a_hubs_or_the_signers"
OTHERS="-p k5-node --test doorback another_notice_against_a_suspended_machine_is_remembered_by_its_id"
run() { # test's cargo words
  # shellcheck disable=SC2086
  cargo test --locked $1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test result|panicked at|^error" "$KEEP/out" | cut -c1-200
  grep -A1 "panicked at" "$KEEP/out" | grep -v "panicked at\|^--" | cut -c1-200
}
mutate() { # name file old new test
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  mutation_verdict "$1" "$st" "$KEEP/out"
}

# ---- The approval count.
mutate "more key files than the notice needs are taken" "$S" 'token_files.len() != left' 'token_files.len() < left' "$LOST"
mutate "fewer key files than the notice needs are taken" "$S" 'token_files.len() != left' 'token_files.len() > left' "$LOST"
mutate "one approval is taken for the whole of a hub's notice" "$S" 'let whole = have + records.len() >= need;' 'let whole = have + records.len() >= 1;' "$HUB"
mutate "one key approves twice" "$S" 'if records[..i].contains(record) || notice.approvals.iter().any(|(k, _)| k == record) {' 'if records[..i].contains(record) {' "$HUB"
mutate "the prompt counts the approvals from nought" "$S" '            have + 1,' '            have,' "$PROMPT"
# ---- Stale knowledge.
mutate "stale knowledge signs all the same" "$S" 'if !o.has("stale") {' 'if false {' "$LOST"
mutate "an old HEAD is fresh" "$S" 'Ok(s) if s <= HEAD_FRESH_S => None,' 'Ok(_) => None,' "$STALE"
mutate "no HEAD at all is fresh" "$S" 'Err(_) => Some("no HEAD has come since this machine'"'"'s daemon started".into()),' 'Err(_) => None,' "$STALE"
mutate "a member's HEAD is fresh knowledge" "$R" '.is_some_and(|(r, _, _)| r.hub || r.role == SIGNER)' '.is_some()' "$HEAD"
# ---- The epoch and the notice's signatures.
mutate "the notice is stamped with epoch 0" "$S" 'epoch: log.last_reroot_epoch(),' 'epoch: 0,' "$HUB"
mutate "a file's approvals are not verified" "$S" '            n.verify(p).map_err(|_| {' '            Ok::<(), ()>(()).map_err(|_| {' "$HUB"
# ---- The target.
mutate "a machine suspended already is signed against again" "$S" 'machine.notices().iter().find(|n| n.peer_id == peer)' 'machine.notices().iter().find(|n| n.peer_id == peer && n.epoch == u64::MAX)' "$LOST"
mutate "this machine and an approver's need no yes of their own" "$S" 'switch.filter(|s| !o.has(s))' 'switch.filter(|_| false)' "$LOST"
mutate "the yes may name another machine" "$S" '&& !c.eq_ignore_ascii_case(&hex::encode(&peer))' '&& c.is_empty()' "$LOST"
mutate "the prompt leaves out what it means for a hub" "$S" 'if st.hubs.iter().any(|h| &h.peer_id == peer) {' 'if false {' "$PROMPT"
# ---- What is known, and the reinstate.
mutate "whom the notice was sent to is not counted" "$R" 'self.suspensions.given(&peer, &body);' 'let _ = &body;' "$HUB"
mutate "a refused notice is said to have cut the machine off" "$S" 'if code == 0 && (said.starts_with("acted on") || said == "held already") {' 'if code == 0 || !said.is_empty() {' "$LOST"
mutate "a notice's arrival is not kept across a restart" "$T" 'if self.arrived != before {' 'if false {' "$LOST"
mutate "a suspended member is removed in the app's document" "$A" '                || v.suspensions.iter().any(|s| &s.peer == id)' '                || v.suspensions.iter().any(|s| &s.peer == id && s.hub)' "$LOST"
mutate "the reinstate leaves out the other notices" "$S" 'Ok(status) => ids.extend(notices_in(&status, &peer)),' 'Ok(_) => {}' "$LOST"
mutate "another good notice is forgotten" "$N" 'if *why == NoticeRefusal::Repeat {' 'if false && *why == NoticeRefusal::Repeat {' "$OTHERS"
mutate "any refused notice is remembered" "$N" 'if *why == NoticeRefusal::Repeat {' 'if *why == *why {' "$OTHERS"
restore
for t in "$LOST" "$HUB" "$PROMPT" "$STALE" "$HEAD" "$OTHERS"; do
  run "$t"
  mutation_unmutated "UNMUTATED ${t##* }" "$st" "$KEEP/out"
done
mutation_finish
