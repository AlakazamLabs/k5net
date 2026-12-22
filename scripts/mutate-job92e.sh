# Job 92e's mutations (K5P §4.6, §4.8, L254 and L271; relay §5: each relayed path has
# its own cookie and mark): k5-p keeps the cookie and the small_path mark per handshake
# target address, and the data loop gives it the path's address. One for each harm the
# tests guard against.
# Each must make its test fail; unmutated they pass. Run from the repository root on a
# compute node (Linux); each file is kept aside and put back. Each mutation is one
# command in the shape scripts/check-mutations.py reads: mutate "name" FILE 'text there
# now' 'text put in', then the runs that must catch it.
#   bash scripts/mutate-job92e.sh          every mutation, then unmutated
#   bash scripts/mutate-job92e.sh 2        only mutation 2 (and unmutated)
#   bash scripts/mutate-job92e.sh 1,3      only those (and unmutated)
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-p/src/initiator.rs crates/k5-net/src/dataplane.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
# k5-p through two endpoints: a target that moves keeps each address's cookie and mark;
# direct, relayed, direct within 120 s; a mark on a relayed name; DEAD_AFTER forgets the
# cookie of every address.
KEEPS="-p k5-p --test endpoint a_new_handshake_target_keeps_each_addresss_cookie_and_mark"
DRD="-p k5-p --test endpoint direct_relayed_direct_the_second_direct_init_carries_mac2"
MARK="-p k5-p --test endpoint a_mark_on_a_relayed_name_leaves_the_direct_init_whole"
DEAD="-p k5-p --test endpoint dead_after_forgets_the_cookie_of_every_address"
# k5-p's initiator by itself: the same rules, the give-up's, and the bound.
SPMOVE="-p k5-p --test small_path forgetting_the_cookies_keeps_the_mark_and_a_new_target_forgets_neither"
SPEVERY="-p k5-p --test small_path forgetting_the_cookies_forgets_every_addresss"
SPGIVE="-p k5-p --test small_path a_given_up_fragmented_handshake_forgets_only_that_addresss_cookie"
SPMARK="-p k5-p --test small_path a_mark_is_for_the_address_it_is_set_for"
SPBOUND="-p k5-p --test small_path the_addresses_kept_are_bounded_and_the_target_is_never_dropped"
# Through three daemons: EN40 (a) (the record's world: A's handshakes go to S's name,
# marked small, with its cookie).
EN40A="-p k5-net --test relay en40_a_a_new_path_under_the_old_name_has_no_mark_and_the_cookie"
# Through three daemons with the hook (feature dev-relay-hooks): EN40 (c), the INIT
# started on S's name after the grant; the EN38 replay, whose (b) starts one under S's
# old name.
EN40C="-p k5-net --features dev-relay-hooks --test relay en40_c_lane_1_under_the_old_name_keeps_the_cookie"
EN38RECH="-p k5-net --features dev-relay-hooks --test relay en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark"
n=0
# The script's own exit is scripts/lib/mutations.sh's: 1 if a mutation was not applied,
# a run (mutated or not) ran no test, a test named for a mutation passed under it, or an
# unmutated run failed; else 0. Each verdict is printed as it comes and the script goes on.
# Each run is bounded, its build included: a mutation that makes a test hang is caught,
# not a job that eats its whole time.
TEST_LIMIT=20m
said() { # status: a timeout (124) is a hang, which a mutation's test catches
  if [ "$1" -eq 124 ]; then echo "$1 caught (timeout)"; else echo "$1"; fi
}
run() { # what
  local rc st
  # shellcheck disable=SC2086
  timeout "$TEST_LIMIT" cargo test --locked $1 -- --test-threads 1 >"$KEEP/test-out.txt" 2>&1
  rc=$?
  st="$(said "$rc")"
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^  left|^ right|assertion|^error" "$KEEP/test-out.txt" | cut -c1-240
  echo "=== [$1] test exit $st"
  return "$rc"
}
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$n,"*) ;; *) return ;; esac; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -12
  local t rc
  # Each test named for it must catch it.
  mutation_begin "$name" every
  for t in "$@"; do
    run "$t" | sed "s/^=== \[/=== MUTATION $n: [/"
    rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ]; then echo "=== MUTATION $n: NOT CAUGHT by [$t]"; fi
    mutation_saw "$rc" "$KEEP/test-out.txt"
  done
  mutation_end
}
mutate "a target change forgets the cookie again (the address before's)" \
  crates/k5-p/src/initiator.rs '        self.target = to;' '        self.kept.forget_cookie(&self.target);
        self.target = to;' \
  "$KEEPS" "$DRD" "$SPMOVE"
mutate "a target change forgets the mark again (the address before's)" \
  crates/k5-p/src/initiator.rs '        self.target = to;' '        self.kept.clear_small(&self.target);
        self.target = to;' \
  "$KEEPS" "$SPMOVE"
mutate "set_small_path ignores the address and marks the peer's target" \
  crates/k5-p/src/initiator.rs 'self.kept.write(self.target, to).small_until_ms' 'self.kept.write(self.target, self.target).small_until_ms' \
  "$MARK" "$SPMARK"
mutate "DEAD_AFTER forgets only the current address's cookie" \
  crates/k5-p/src/initiator.rs '        self.kept.forget_cookies();' '        self.kept.forget_cookie(&self.target);' \
  "$DEAD" "$SPEVERY"
mutate "the give-up forgets every address's cookie" \
  crates/k5-p/src/initiator.rs '                        self.kept.forget_cookie(to);' '                        let _ = to;
                        self.kept.forget_cookies();' \
  "$SPGIVE"
mutate "eviction drops the current target's entry" \
  crates/k5-p/src/initiator.rs '.position(|h| h.addr != target)' '.position(|_| true)' \
  "$SPBOUND"
mutate "no bound: an address more is kept beyond ADDRESSES_MAX" \
  crates/k5-p/src/initiator.rs '                if self.list.len() >= ADDRESSES_MAX' '                if false' \
  "$SPBOUND"
mutate "the data loop does not give K5P the target's address" \
  crates/k5-net/src/dataplane.rs '        self.ep.handshake_target_changed(peer, &at);' '' \
  "$EN40A"
mutate "the cookie forgotten with the path (with its mark, when the path is removed)" \
  crates/k5-p/src/initiator.rs '            h.small_until_ms = None;' '            h.small_until_ms = None;
            h.cookie = None;' \
  "$EN40C" "$EN38RECH" "$EN40A"
restore
echo "=== UNMUTATED"
for t in "$KEEPS" "$DRD" "$MARK" "$DEAD" "$SPMOVE" "$SPEVERY" "$SPGIVE" "$SPMARK" "$SPBOUND" "$EN40A" "$EN40C" "$EN38RECH"; do
  run "$t" | sed "s/^=== \[/=== UNMUTATED: [/"
  rc=${PIPESTATUS[0]}
  mutation_unmutated "UNMUTATED: [$t]" "$rc" "$KEEP/test-out.txt"
done
mutation_finish
