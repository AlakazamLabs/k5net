# The mutations of the hub's door carrying the suspended machine's address list (K5P
# draft 109, paths draft 32) and of the machine behind it asking what is on hold (control
# draft 147): each direction of each frame, the trimming, the list of a member that knows,
# the asks. Each must make the test named for it fail; unmutated they pass.
# Run from the repository root on a compute node. The verdicts and the exit are
# scripts/lib/mutations.sh's.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-p/src/ctypes.rs
M=crates/k5-net-path/src/manager.rs
N=crates/k5-node/src/node.rs
FILES=("$C" "$M" "$N")
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
AT_HUB="-p k5-p --test endpoint n5b_"
AT_MEMBER="-p k5-p --test endpoint n7"
TABLE="-p k5-p --test ctypes the_suspended_members_door"
TRIM="-p k5-net-path --test door pn64_"
WORLD="-p k5-net-path --test door pn63_"
ASKS="-p k5-node --test held cn201_"
LOST="-p k5-net --test network a_lost_machine_is_cut_off_with_the_signer_down_and_let_back_in"
run() { # test's cargo words
  # shellcheck disable=SC2086
  cargo test --locked $1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED|^test result|^error" "$KEEP/out" | cut -c1-200
}
mutate() { # name file old new test
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "$5"
  mutation_verdict "$1" "$st" "$KEEP/out"
}

# ---- The four directions, at the endpoints and in the table.
mutate "the hub's end takes no CAND" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::No,' "$AT_HUB"
mutate "the hub's end sends a CAND" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::Both,' "$AT_HUB"
mutate "the hub's end sends no CAND_ACK" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubSends,' '        (Yes, WithHub, WithHub, WithHub),
        D::No,' "$AT_HUB"
mutate "the hub's end takes a CAND_ACK" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubSends,' '        (Yes, WithHub, WithHub, WithHub),
        D::Both,' "$AT_HUB"
mutate "the member's end sends no CAND" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::No,' "$AT_MEMBER"
mutate "the member's end takes a CAND" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::Both,' "$AT_MEMBER"
mutate "the member's end takes no CAND_ACK" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubSends,' '        (Yes, WithHub, WithHub, WithHub),
        D::No,' "$AT_MEMBER"
mutate "the member's end sends a CAND_ACK" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubSends,' '        (Yes, WithHub, WithHub, WithHub),
        D::Both,' "$AT_MEMBER"
mutate "both ways, in the table" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::Both,' "$TABLE"

# ---- The list at the hub's end.
mutate "a list at the door is dropped whole" "$M" '        let door = s.kind == SessionKind::ControlOnly;' '        let door = false;' "$TRIM"
mutate "every limited session's list is trimmed" "$M" '        let door = s.kind == SessionKind::ControlOnly;' '        let door = !s.kind.is_normal();' "$TRIM"
mutate "five records are used" "$M" '                && out.len() < wire::CAND_MAX_LIMITED' '                && out.len() <= wire::CAND_MAX_LIMITED' "$TRIM"
mutate "another lane's records are used" "$M" '                && r.lane == 0
                && out.len()' '                && r.lane < 8
                && out.len()' "$TRIM"
mutate "the host records are used first" "$M" '    for kind in [CandKind::Reflexive, CandKind::Host] {' '    for kind in [CandKind::Host, CandKind::Reflexive] {' "$TRIM"
mutate "an address listed twice counts twice" "$M" '                && !out.iter().any(|x| x.addr == r.addr)' '' "$TRIM"
mutate "the trimmed list's paths are made host first" "$M" '            order.clone_from(&kept);' '            order.rotate_left(0);' "$TRIM"

# ---- The list of a member that knows.
mutate "a member that knows sends its normal session's list" "$M" '        self.suspended && q.hub' '        false && q.hub' "$TRIM"
mutate "it sends one on the older session too" "$M" '        !self.behind(q) || q.carries_control()' '        true || q.carries_control()' "$TRIM"
mutate "the same records in another order are a new list" "$M" '                    && wanted.iter().all(|r| sent.contains(r)))' '                    && wanted.iter().all(|r| !sent.contains(r)))' "$WORLD"
mutate "the hub's end takes no CAND: whole daemons" "$C" '        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,' '        (Yes, WithHub, WithHub, WithHub),
        D::No,' "$LOST"

# ---- What is on hold is asked for.
mutate "no ask on a session" "$N" '        if behind {
            self.ask_behind(peer, out);
        }' '' "$ASKS"
mutate "no ask when the notice comes" "$N" '                if self.is_hub(&peer) {
                    self.ask_behind(peer, out);
                }' '' "$ASKS"
mutate "an ask is never sent again" "$N" '            self.door_tick(out);' '' "$ASKS"
mutate "an answered ask goes on" "$N" '            self.door_asks.remove(&hub);
            if let Some(ask) = self.held_asked.get_mut(&hub) {' '            if let Some(ask) = self.held_asked.get_mut(&hub) {' "$ASKS"
mutate "a reinstated machine goes on asking" "$N" '            self.door_asks.clear();' '' "$ASKS"
mutate "an older session's end takes the ask with it" "$N" '        if !door {
            self.held_asked.remove(&peer);
        }' '        self.held_asked.remove(&peer);' "$ASKS"
mutate "a veto does not go through the door" "$N" 'ctype == SUSPENSION || ctype == OBJECTION' 'ctype == SUSPENSION' "$ASKS"
restore
for t in "$AT_HUB" "$AT_MEMBER" "$TABLE" "$TRIM" "$WORLD" "$ASKS" "$LOST"; do
  run "$t"
  mutation_unmutated "UNMUTATED ${t##* }" "$st" "$KEEP/out"
done
mutation_finish
