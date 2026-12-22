# Paths drafts 29 and 30: a member whose NAT gives it another address (PN57 to PN61);
# relay draft 27: the open when a session with a hub counts again, and a repeated grant
# that restarts probing (EN19, EN44). Each mutation must make the named tests fail;
# unmutated they pass. Run from the repository root on a compute node
# (`bash scripts/mutate-nat-rebind.sh`). The job's git directory is read-only: each file
# is kept aside and put back.
#   - k5-net-path: a hub path's keepalive counted from the last thing sent (PN57); no
#     request when a handshake with a hub starts (PN58, and the rebinding through three
#     loops); no re-probe of the relayed paths through a hub that probes after a new
#     list (PN59, and the rebinding); the hub's path in use not probed when a member's
#     list changes (§6, said in draft 29); a failed response keeping the candidate for
#     its peer alone (PN60); the other hubs not asked when a hub's report changes
#     (PN61).
#   - k5-net: no open when a dead session with a hub counts again (EN44).
#   - k5-net-relay: a grant with the same set_no says nothing (EN19, and EN44 through
#     three loops); k5-net-path: a repeated grant restarts no path (EN19's paths half).
set -o pipefail
. scripts/lib/mutations.sh
M=crates/k5-net-path/src/manager.rs
D=crates/k5-net/src/dataplane.rs
R=crates/k5-net-relay/src/member.rs
KEEP=$(mktemp -d)
for f in "$M" "$D" "$R"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "$M" "$D" "$R"; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # what, cargo test's arguments...
  local what=$1
  shift
  timeout 20m cargo test --locked "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at" "$KEEP/out" | cut -c1-200 | head -12
  echo "=== $what: test exit $st"
}
mutate() { # name file old new [+ file old new]..., then cargo test's arguments
  local name=$1
  local places=("$2" "$3" "$4")
  shift 4
  while [ "${1:-}" = + ]; do
    places+=(+ "$2" "$3" "$4")
    shift 4
  done
  restore
  mutation_apply "$name" "${places[@]}" || return 0
  echo "=== MUTATION: $name"
  run "MUTATION: $name" "$@"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
NEG="-p k5-net-path --test negatives"
REBIND="-p k5-net --test relay a_members_nat_rebinding_is_learnt_by_the_hub_and_relaying_resumes"
GAP="-p k5-net --test relay a_gap_with_the_hub_reopens_the_relayed_paths_at_once_and_a_rekey_does_not"
mutate "a hub path's keepalive counts from the last thing sent" "$M" '                    let last = if to_hub { p.last_req } else { p.last_sent };' '                    let last = p.last_sent;' + "$M" '                                let last = if q.hub { p.last_req } else { p.last_sent };' '                                let last = p.last_sent;' $NEG pn57
mutate "no request when a handshake with a hub starts" "$M" '        if q.hub {
            let tables: Vec<Table>' '        if false && q.hub {
            let tables: Vec<Table>' $NEG pn58
mutate "no request when a handshake with a hub starts, through three loops" "$M" '        if q.hub {
            let tables: Vec<Table>' '        if false && q.hub {
            let tables: Vec<Table>' $REBIND
mutate "no re-probe of the relayed paths after a new list" "$M" '            && std::mem::take(&mut q.list_unasked);' '            && std::mem::take(&mut q.list_unasked)
            && false;' $NEG pn59
mutate "no re-probe of the relayed paths after a new list, through three loops" "$M" '            && std::mem::take(&mut q.list_unasked);' '            && std::mem::take(&mut q.list_unasked)
            && false;' $REBIND
mutate "the hub's path in use not probed when a list changes" "$M" '                    if t != Table::Pair || current.contains(&Some(p.id)) {
                        p.probe_now = true;' '                    if t != Table::Pair || current.contains(&Some(p.id)) {
                        p.probe_now = false;' $NEG a_hub_probes_the_path_in_use_when_a_members_list_changes
mutate "a failed response keeps the candidate for its peer" "$M" '                        tb.observed_by_peer.remove(&id);' '' $NEG pn60
mutate "the other hubs are not asked" "$M" '                        p.ask_now = true;
                        p.ask_hub = true;' '' $NEG pn61
mutate "no open when a dead session with a hub counts again" "$D" '        if hub_touched {
            self.hub_counts(now_ms);
        }' '' $GAP
mutate "a grant with the same set_no says nothing" "$R" '                        return (Change::Repeated { hub: *hub, peer }, Vec::new());' '                        return (Change::None, Vec::new());' -p k5-net-relay --test relay grants_closes_and_sizes_follow_the_set_number
mutate "a grant with the same set_no says nothing, through three loops" "$R" '                        return (Change::Repeated { hub: *hub, peer }, Vec::new());' '                        return (Change::None, Vec::new());' $GAP
mutate "a repeated grant restarts no path" "$M" '                if matches!(p.via, Via::Relayed(r) if of(r)) && p.state == State::Probing {
                    p.sched_n = 0;
                    p.next_req = now;' '                if matches!(p.via, Via::Relayed(r) if of(r)) && p.state == State::Probing {' $NEG en19
restore
run "UNMUTATED k5-net-path" $NEG -- pn57 pn58 pn59 pn60 pn61 a_hub_probes_the_path_in_use_when_a_members_list_changes en19
mutation_unmutated "UNMUTATED k5-net-path" "$st" "$KEEP/out"
run "UNMUTATED k5-net-relay" -p k5-net-relay --test relay grants_closes_and_sizes_follow_the_set_number
mutation_unmutated "UNMUTATED k5-net-relay" "$st" "$KEEP/out"
run "UNMUTATED k5-net" -p k5-net --test relay -- a_members_nat_rebinding_is_learnt_by_the_hub_and_relaying_resumes a_gap_with_the_hub_reopens_the_relayed_paths_at_once_and_a_rekey_does_not
mutation_unmutated "UNMUTATED k5-net" "$st" "$KEEP/out"
mutation_finish
