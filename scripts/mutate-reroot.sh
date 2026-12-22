# The re-root tool's mutations, part 1 (control §4.3, §5.6; §1's enrolment, draft 117):
# the enrolment fingerprint under zeros for a running network, the tool's own value shown
# at a refusal, a record listed with no fingerprint compared, the approving key taken
# from the new state's list, the "k5r approve" label on a re-root, the approvals in the
# wrong order, a veto in force left out, a lifted id not carried, base_epoch from the
# head's epoch, the epoch without its 2^40, one approval accepted where hold_one is 0, a
# veto of the device's own key offered, a warning line left off the prompt, and a
# re-root's or a veto's digest other than the one its prompt was made for, a prompt that
# cannot hold the warning block reported as fitting, and the keys added left out of the
# short warning block, and promote naming the new key by its birth fingerprint. Each must
# make every test named for it fail; unmutated they pass. (The standby medium's record is
# part 2's, and has no mutation here.)
# Run from the repository root on a Linux compute node. Each file is kept aside and put
# back. Each mutation is one command in the shape scripts/check-mutations.py reads:
# mutate "name" FILE 'text there now' 'text put in', then the runs that must catch it.
# The verdicts and the exit are scripts/lib/mutations.sh's ('every': each run named for a
# mutation must catch it): a run whose tests did not build ran no test, so a build error
# is never a catch.
#   bash scripts/mutate-reroot.sh          every mutation, then unmutated
#   bash scripts/mutate-reroot.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-reroot.sh prove    only the mutation meant to survive (a comment
#                                          changed) and its test unmutated: the summary
#                                          must say "1 survived" and the exit 1
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
R=crates/k5-net/src/tools/reroot.rs
N=crates/k5-net/src/tools/network.rs
E=crates/k5-control/src/entry.rs
V=crates/k5-roster/src/approve.rs
A=crates/k5-net/src/tools/approver.rs
FILES=("$R" "$N" "$E" "$V" "$A")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
CARRY="-p k5-net --lib tools::reroot::tests::a_body_carries_over_what_the_plan_does_not_name"
HELD="-p k5-net --lib tools::reroot::tests::two_approvals_apply_one_is_held_and_a_veto_drops_it"
FP="-p k5-net --lib tools::reroot::tests::a_record_is_listed_only_with_its_fingerprint_under_the_network"
PROMPT="-p k5-net --lib tools::reroot::tests::every_warning_line_is_in_the_prompt"
PROMOTE="-p k5-net --lib tools::approver::tests::promote_waits_for_the_roster_to_list_the_new_key"
LARGEST="-p k5-net --lib tools::reroot::tests::the_largest_authority_change_fits_the_prompt_in_short"
CV2="-p k5-net --test reroot_vectors cv2_e9_is_built_byte_for_byte"
CV10="-p k5-net --test reroot_vectors cv10_and_cv11_are_shown_whole"
CV17="-p k5-net --test reroot_vectors cv17_vetoes_are_built_as_the_record"
CN178="-p k5-net --test enrol_vectors cn178_replayed_from_the_references_record"
# Through real daemons: a held re-root vetoed, a veto left out, an approver replaced.
NET="-p k5-net --test network a_reroot_replaces_an_approver_and_a_held_one_is_vetoed"
# The tools on a saved roster (no daemon): hold_one 0, and no veto of one's own key.
OFF="-p k5-net --test network one_approval_alone_is_refused_where_the_base_allows_no_held_form"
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
mutate "the enrolment fingerprint under zeros for a running network" \
  "$R" '                let record = super::network::enrol_typed(p, &network, &file, typed.as_deref())' '                let record = super::network::enrol_typed(p, &[0; 32], &file, typed.as_deref())' \
  "$FP" "$NET"
mutate "the tool's own fingerprint shown when the typed one is refused" \
  "$N" '             nothing was built",
            file.display()
        ));
    }
    Ok(record)' '             nothing was built {}",
            file.display(),
            super::key_fp_under(p, network_id, &record)
        ));
    }
    Ok(record)' \
  "$FP" "$CN178" "$NET"
mutate "a record listed with no fingerprint compared" \
  "$R" '                let record = super::network::enrol_typed(p, &network, &file, typed.as_deref())
                    .map_err(at)?;' '                let _ = &typed;
                let record = super::approver::read_record_file(&file)
                    .map(|(_, r)| r)
                    .map_err(|f| at(f.msg))?;' \
  "$FP" "$NET"
mutate "the approving key taken from the new state's list" \
  "$R" '    if !base.admin.contains(&record) || !matches!(record[0], 1 | 2) {' '    if !new_admin.contains(&record) || !matches!(record[0], 1 | 2) {' \
  "$NET"
mutate "the k5r approve label on a re-root" \
  "$E" '            b"k5r reroot"' '            b"k5r approve"' \
  "$HELD" "$CV2"
mutate "the approvals in descending order of key record" \
  "$R" '    let entry = SignedEntry {
        body,
        approvals,' '    approvals.reverse();
    let entry = SignedEntry {
        body,
        approvals,' \
  "$NET"
mutate "a veto in force left out of the list" \
  "$R" '        .filter(|(vetoed, by)| state.admin.contains(vetoed) && state.admin.contains(by))' '        .filter(|_| false)' \
  "$CARRY" "$NET"
mutate "a lifted id not carried over" \
  "$R" '    let mut new = own.clone();' '    let mut new = own.clone();
    new.lifted.clear();' \
  "$CARRY" "$CV2"
mutate "base_epoch taken from the head's epoch" \
  "$R" '        base_epoch: log.last_reroot_epoch(),' '        base_epoch: log.head_epoch(),' \
  "$CARRY" "$CV2"
mutate "the epoch without its 2^40" \
  "$R" '        .checked_add(EPOCH_STEP + u64::from(random))' '        .checked_add(1 + u64::from(random))' \
  "$CARRY" "$CV2"
mutate "one approval accepted where the base's hold_one is 0" \
  "$R" '        if base.policy.hold_one == 0 {' '        if false && base.policy.hold_one == 0 {' \
  "$OFF"
mutate "a veto of the device's own key offered (the tool's check and the review's)" \
  "$R" '    if vetoed == me {' '    if false && vetoed == me {' \
  + "$V" '            if &veto.vetoed == this_device {' '            if false && &veto.vetoed == this_device {' \
  "$OFF" "$NET"
mutate "a warning line left off the prompt" \
  "$R" '        for w in &warning {' '        for w in warning.iter().skip(1) {' \
  "$PROMPT"
mutate "a re-root's digest other than the one its prompt was made for" \
  "$A" '        let prepared = Prepared {
            reason,
            digest: shown.digest,' '        let prepared = Prepared {
            reason,
            digest: {
                let mut d = shown.digest;
                d[0] ^= 1;
                d
            },' \
  "$HELD" "$CV10"
mutate "a veto's digest other than the one its prompt was made for" \
  "$A" '        let digest = shown.digest;' '        let digest = {
            let mut d = shown.digest;
            d[0] ^= 1;
            d
        };' \
  "$CV17"
mutate "a prompt that cannot hold the warning block reported as fitting" \
  "$R" '        let fits = prompt.chars().count() <= approver::MAX_PROMPT;' '        let fits = true;' \
  "$LARGEST"
mutate "the keys added left out of the short warning block" \
  "$R" '            lines.push(format!("ADDS keys {}", added.join(", ")));' '            let _ = &added;' \
  "$LARGEST"
mutate "promote names the new key by its birth fingerprint" \
  "$A" '    let shown = super::listed_key_fp(p, machine.log(), &new.record);' '    let shown = fingerprint(p, &new.record);' \
  "$PROMOTE"
mutate "a comment worded otherwise (meant to survive)" \
  "$R" '    /// The prompt'"'"'s head: always whole.' '    /// The head of the prompt: always whole.' \
  "$PROMPT"
restore
echo "=== UNMUTATED"
if [ "$ONLY" = prove ]; then
  # The prove mutation's own test, unmutated: the one thing then wrong is the survivor.
  unmutated "$PROMPT"
else
  for t in "$CARRY" "$HELD" "$FP" "$PROMPT" "$LARGEST" "$PROMOTE" "$CV2" "$CV10" "$CV17" "$CN178" "$NET" "$OFF"; do unmutated "$t"; done
fi
mutation_finish
