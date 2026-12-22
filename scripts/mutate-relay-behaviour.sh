# Relay rows through real data loops (tests/relay_behaviour.rs): EN13 (a member's flood
# through the hub spends its own names' budgets), EN24 (a handshake goes on a relayed path
# in Probing, an IP packet does not), EN43 (the hub's figure is forwardable whatever
# its limits are set to), and the behaviour tests EB1, EB4, EB5 and EB6. Each
# mutation must make its test fail; unmutated they pass. The files are changed in this
# job's copy only and put back.
# shellcheck disable=SC2086
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
NA=crates/k5-net-relay/src/name.rs
HB=crates/k5-net-relay/src/hub.rs
PM=crates/k5-net-path/src/manager.rs
FA=crates/k5-net-relay/src/fair.rs
DP=crates/k5-net/src/dataplane.rs
FILES="$NA $HB $PM $DP $FA"
for f in $FILES; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in $FILES; do cp "$KEEP/$f" "$f" || exit 9; done; }
run() { # cargo test arguments
  timeout 20m cargo test --locked --no-fail-fast "$@" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)|panicked at|timed out at" "$KEEP/out" | cut -c1-240 | head -8
  return $st
}
mutate() { # name file old new [+ file old new]... cargo-test-arguments...
  local name="$1"
  local edits=("$2" "$3" "$4")
  shift 4
  while [ "${1:-}" = "+" ]; do
    edits+=("$1" "$2" "$3" "$4")
    shift 4
  done
  restore
  mutation_apply "$name" "${edits[@]}" || return 0
  echo "=== MUTATION: $name"
  run "$@"
  st=$?
  echo "=== MUTATION: $name: test exit $st"
  mutation_verdict "$name" "$st" "$KEEP/out"
}
T="-p k5-net --test relay_behaviour --"
mutate "relay §5: a name's first 8 bytes are the hub alone, not the pair" $NA '    let pair = p.hash(&[b"k5p relay pair", hub, peer]);' '    let pair = p.hash(&[b"k5p relay pair", hub, hub]);' $T en13_
mutate "relay §1: a relayed path in Probing carries data" $PM '        matches!(self.state, State::Validated | State::Suspect)' '        matches!(self.state, State::Validated | State::Suspect | State::Probing)' $T en24_
mutate "relay §1: a handshake goes on no relayed path in Probing" $PM '                .filter(|p| p.lane == 0)
                .filter_map(|p| match p.via {
                    Via::Relayed(r) => Some((r, p.usable())),' '                .filter(|p| p.lane == 0 && p.usable())
                .filter_map(|p| match p.via {
                    Via::Relayed(r) => Some((r, p.usable())),' $T en24_
mutate "relay §4 step 4: the hub forwards whatever the source" $HB '        if !source_ok(&from) {' '        if false && !source_ok(&from) {' $T eb4_
mutate "paths §5: a path that loses most of what it carries is still used" $PM '                    p.demoted_until = now + LOSS_DEMOTE_MS;' '' $T eb6_
mutate "relay §7 and §4 step 4: a removed machine's set lives on and its source is not checked" $HB '            if talk {
                continue;
            }' '            if talk || !talk {
                continue;
            }' + $HB '        if !source_ok(&from) {' '        if false && !source_ok(&from) {' $T eb1_
mutate "relay §6: the set's bucket is held to relay-depth" $HB '    setting.max(datagram)' '    setting' $T en43_
mutate "relay §6 (draft 26): a set's bucket has no floor of 1322" $HB '        (u64::from(size) + crate::envelope::HEADER as u64).max(u64::from(size::FORWARD_FLOOR));' '        u64::from(size) + crate::envelope::HEADER as u64;' -p k5-net-relay --test relay -- each_sets_bucket
mutate "relay §6 (draft 26): every set's bucket at the largest set's depth" $HB '            buckets: [Bucket::new(self.cfg.rate, self.depth_for(fig), now_ms); 2],' '            buckets: [Bucket::new(self.cfg.rate, self.depth_for(self.sizes.keys().next_back().copied().unwrap_or(fig).max(fig)), now_ms); 2],' -p k5-net-relay --test relay -- each_sets_bucket
mutate "relay §6 (draft 26): the link's bucket no deeper than its queue" $FA '                cap + cap_for(bits_per_second),' '                cap,' + $FA '            self.bucket.set_depth(cap + cap_for(self.bits_per_second));' '            self.bucket.set_depth(cap);' $T en42_
mutate "relay §6 (draft 26): the link's floor is 1,536 again" $FA 'pub const MIN_QUEUE: u64 = crate::size::FORWARD_FLOOR as u64;' 'pub const MIN_QUEUE: u64 = 1_536;' -p k5-net-relay --lib -- a_links_bound
mutate "paths §9: a handshake goes on the first relayed path whatever its state" $PM '            if usable {
                0
            } else if hub_live(r) {' '            if true || usable {
                0
            } else if hub_live(r) {' $T pn56_a_
mutate "paths §9: a handshake's resends stay on its first relayed path" $PM '            p.turn = p.turn.wrapping_add(1);' '            let _ = p;' $T pn56_b_
mutate "paths §9 (draft 27): a due resend is built for the path it went before" $DP '        self.resends_due(now_ms);
        let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);' '        let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);' + $DP '            self.resends_due(now_ms);
            let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);' '            let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);' $T pn56_b_fragmented
mutate "paths §9 (draft 27): every transmission's first datagram taken for a resend" $DP '                    self.paths.handshake_sent(&id, i);' '                    self.paths.handshake_sent(&id, i);
                    self.paths.resend_due(&id, now_ms);' $T a_cookie_reply_slower
restore
echo "=== UNMUTATED"
for t in "$T"; do
  # shellcheck disable=SC2086
  run $t
  st=$?
  echo "=== UNMUTATED [$t]: test exit $st"
  mutation_unmutated "UNMUTATED [$t]" "$st" "$KEEP/out"
done
mutation_finish
