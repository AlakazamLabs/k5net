# The re-root tool's mutations, part 2 (control §5.3, §5.4; the release review's
# conditions for the standby's move): the transport key taken unsigned, the move file
# opened with no binding, the standby's record saved after its signature, the laptop's
# sealed copy destroyed without the receipt's check or for a switch its log does not name,
# the moved key lent after the retiring re-root, a known signer key taken as brand-new, one
# approval alone offered for a brand-new key, the transport key kept after the take, and
# doctor saying ok for a standby that no longer loads; a seed that is not the switch's
# active key taken, and doctor silent on a
# sealed signer key that is not the active one; and `key --check` saying the active key
# whatever key it opens; a switch that leaves the old signer's machine in unasked, and a
# transport key of any member with the role signer taken; the take judging nothing by the
# host's own roster, or not by its rule; a receipt made again for another transport key or
# by a key that is not the moved one; the host's log of the move without the transport
# key's hash; the standby's record deleted at the move, or a kept one not read by
# cosign-standby; and a receipt for another transport key than the one sealed to taken.
# Each must make every test named for it fail; unmutated they pass. (The decrypt's access
# is the standby tool's script's.)
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads.
#   bash scripts/mutate-reroot-switch.sh          every mutation, then unmutated
#   bash scripts/mutate-reroot-switch.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-reroot-switch.sh prove    only the mutation meant to survive and its
#                                                 test unmutated: "1 survived", exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
H=crates/k5-net/src/tools/handover.rs
R=crates/k5-net/src/tools/reroot.rs
S=crates/k5-net/src/tools/standby.rs
N=crates/k5-net/src/node/run.rs
C=crates/k5-net/src/control.rs
U=crates/k5-net/src/run.rs
FILES=("$H" "$R" "$S" "$N" "$C" "$U")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
SEAL="-p k5-net --lib tools::handover::tests::the_seed_is_sealed_to_the_transport_key_and_opens_there_alone"
MOVED="-p k5-net --lib tools::handover::tests::the_sealed_copy_goes_only_after_a_receipt_that_verifies"
RECORD="-p k5-net --lib tools::handover::tests::the_standby_saves_its_record_before_it_signs"
TO="-p k5-net --lib tools::handover::tests::only_the_member_named_with_to_receives_the_key"
TAKE="-p k5-net --lib tools::handover::tests::the_host_takes_only_the_seed_of_the_switchs_active_key"
RECEIPT="-p k5-net --lib tools::handover::tests::a_lost_receipt_is_made_again_by_the_moved_key_alone"
RESTORED="-p k5-net --lib tools::handover::tests::a_sealed_copy_restored_after_the_move_signs_no_second_switch_on_its_head"
STALE="-p k5-net --lib node::tests::a_sealed_signer_key_that_is_not_the_active_one_is_said_with_its_command"
KEYS="-p k5-net --lib node::tests::a_sign_now_lends_the_active_one_of_two_signer_keys_and_the_moved_one_goes"
PLAN="-p k5-net --lib tools::reroot::tests::the_switch_and_the_brand_new_key_are_plan_lines"
DOCTOR="-p k5-net --lib tools::standby::tests::doctor_says_a_standby_that_no_longer_loads_is_a_failure"
# Through real daemons: the switch, the move, the receipt, and the retiring re-root held.
NET="-p k5-net --test network the_standby_switch_moves_the_key_and_a_brand_new_key_retires_it"
n=0
# Each run is bounded, its build included.
TEST_LIMIT=1800
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$rc"
  [ "$rc" -eq 124 ] && st="$rc caught (timeout)"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$KEEP/test-out.txt" | cut -c1-240
  # A mutated tool can write its default output (k5net-<id>.cosigned, with .file and
  # .move) into the crate's folder, the tests' working directory. Each is said and
  # removed, so the tree is left clean and the next run does not find it there.
  local left
  for left in crates/k5-net/k5net-*.cosigned*; do
    [ -e "$left" ] || continue
    echo "=== [$1] left $left (removed)"
    rm -f -- "$left"
  done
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
mutate() { # name file old new [+ file old new]... tests...
  local name="$1"
  skip "$name" && return 0
  shift
  local edits=("$1" "$2" "$3") files=("$1"); shift 3
  while [ "${1:-}" = + ]; do
    edits+=(+ "$2" "$3" "$4"); files+=("$2"); shift 4
  done
  restore
  mutation_apply "$name" "${edits[@]}" || return 0
  echo "=== MUTATION $n: $name"
  local f
  for f in "${files[@]}"; do diff "$KEEP/$f" "$f" | head -16; done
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
# The one mutation meant to survive (`prove`): a comment's words.
PROVE="a comment worded otherwise (meant to survive)"
mutate "the transport key taken unsigned" \
  "$H" '    if !t.verify(&member.device) {' '    if false && !t.verify(&member.device) {' \
  "$NET"
mutate "the move file opened with no binding" \
  "$H" '        &bound,
        &mut seed[..],' '        &[],
        &mut seed[..],' \
  "$SEAL"
mutate "the standby's record saved after its signature" \
  "$H" '    medium.prepare(p, key, own, entry).map_err(refusal)?;
    save(medium.records())?;' '    medium.prepare(p, key, own, entry).map_err(refusal)?;' \
  "$RECORD"
mutate "the sealed copy destroyed without the receipt's check" \
  "$H" '    if !r.verify(&moved) {' '    if false && !r.verify(&moved) {' \
  "$MOVED"
mutate "a receipt for a switch the log does not name taken" \
  "$H" '    if cosigned.is_empty() {' '    if false && cosigned.is_empty() {' \
  "$MOVED"
mutate "the moved key lent after the retiring re-root" \
  "$N" '        if ed_of(&self.p, &current) == Some(active) {' '        if true {' \
  "$KEYS"
mutate "a known signer key taken as brand-new" \
  "$R" '                if machine.signer_keys().contains(&key) {' '                if false {' \
  "$PLAN"
mutate "one approval alone offered for a brand-new key" \
  "$R" '    if brand_new && held.is_some() {' '    if false && held.is_some() {' \
  "$NET"
mutate "the transport key kept after the take" \
  "$H" '    destroy(&secret_place(cfg))?;' '    let _ = secret_place(cfg);' \
  "$NET"
mutate "doctor says ok for a standby that no longer loads" \
  "$S" '        StandbyAtStart::Fails(e) => (
            "fail",' '        StandbyAtStart::Fails(e) => (
            "ok",' \
  "$DOCTOR"
mutate "a seed that is not the switch's active key taken" \
  "$H" '    if key.public() != &state.signer {' '    if false && key.public() != &state.signer {' \
  "$TAKE"
mutate "doctor silent on a sealed signer key that is not the active one" \
  "$C" '    view.signer_key_stale
        .as_ref()
        .map(|what| ("fail", what.clone()))' '    let _ = &view.signer_key_stale;
    None' \
  "$STALE"
mutate "key --check says the active key whatever key it opens" \
  "$U" '    if &key == active {' '    if true || &key == active {' \
  "$NET"
mutate "a switch that leaves the old signer's machine in, unasked" \
  "$R" '                if !*keep {' '                if false && !*keep {' \
  "$PLAN"
mutate "a transport key of any member with the role signer taken" \
  "$H" '    if member.peer_id != named.peer_id {' '    if false && member.peer_id != named.peer_id {' \
  "$TO"
mutate "a take that judges nothing by the host's own roster" \
  "$H" '    let state = judge_take(p, &machine, &entry)?;' '    let _ = &machine;
    let Ok(Change::Reroot { state, .. }) = entry.body.change(p) else {
        return Err(Fail::no("not a re-root"));
    };
    let state = *state;' \
  "$TAKE"
mutate "a switch the host's roster refuses by its rule taken" \
  "$H" '        if !machine.held().contains(&id) {' '        if false {' \
  "$TAKE"
mutate "a receipt made again for another transport key" \
  "$H" '        taken.reroot_id,
        taken.transport_hash,
    )?;' '        taken.reroot_id,
        [0; 32],
    )?;' \
  "$RECEIPT"
mutate "a receipt made again by a key that is not the moved one" \
  "$H" '    if fp != taken.moved_fp {' '    if false && fp != taken.moved_fp {' \
  "$RECEIPT"
mutate "the host's log of the move without the transport key's hash" \
  "$H" '"{TAKEN} re-root {}; transport key {}; transport hash {}; moved key {}; network {}; \' '"{TAKEN} re-root {}; transport key {}; hash {}; moved key {}; network {}; \' \
  "$TAKE" "$RECEIPT"
mutate "the standby's record deleted at the move" \
  "$H" '        fs::rename(&record, &kept)
            .map_err(' '        fs::remove_file(&record)
            .map_err(' \
  "$MOVED" "$RESTORED"
mutate "a kept record of a moved standby not read by cosign-standby" \
  "$H" '        .chain(moved.iter())' '        .chain(moved.iter().take(0))' \
  "$RESTORED"
mutate "a receipt for another transport key than the one sealed to taken" \
  "$H" '        .any(|l| l.ends_with(&format!("; transport hash {hash}")))' '        .any(|_| true)' \
  "$MOVED"
mutate "a comment worded otherwise (meant to survive)" \
  "$H" '/// The label of the receipt'"'"'s signature.' '/// The label of the signature of the receipt.' \
  "$MOVED"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  unmutated "$MOVED"
else
  for t in "$SEAL" "$MOVED" "$RECORD" "$TO" "$TAKE" "$RECEIPT" "$RESTORED" "$KEYS" "$STALE" "$PLAN" "$DOCTOR" "$NET"; do unmutated "$t"; done
fi
mutation_finish
