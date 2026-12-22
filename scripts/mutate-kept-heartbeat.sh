# Control draft 121 in k5-node (§6.2 "A heartbeat that comes before its entry is kept",
# §8.2; row CN179): a heartbeat that names a head the machine does not hold, at an epoch
# above its head's, is kept in one slot, starts the catch-up, and is judged again after
# each entry or re-root the machine applies; it is gone after 150 seconds. And draft 122
# (§8.2): no HEAD when a re-root makes a machine that was Behind Synced; and draft 124:
# a re-root below the epoch the machine was shown leaves it Behind (CN181); and draft 126:
# the second slot, for the first heartbeat of the key a re-root makes active (CN185).
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
N=crates/k5-node/src/node.rs
cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test keptbeat --test held -- cn179_ cn181_ cn185_ a_heartbeat_kept_for_a_held_re_root >"$KEEP/out" 2>&1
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
mutate "CN179 (a): a heartbeat that comes before its entry is not kept" $N '                if epoch > head_epoch && self.kept_live()' '                if epoch > head_epoch && issued == 0 && self.kept_live()'
mutate "CN179 (a): the kept heartbeat is not judged again after an entry" $N '        // A heartbeat that came before this entry is judged again (control §6.2).
        self.kept_beat_again(p, out);
        if reroot {' '        if reroot {'
mutate "CN179 (a): the catch-up does not start from a heartbeat that is not accepted" $N '            .is_some_and(|m| m.log().network_id() == beat.network_id)
        {
            self.head_shown(beat.epoch, beat.head, peer, out);
        }' '            .is_some_and(|m| m.log().network_id() == beat.network_id)
        {
        }'
mutate "CN179 (b): a heartbeat with a lower issued takes the slot" $N 'self.kept_live().is_none_or(|kept| issued > kept.issued)' 'self.kept_live().is_none_or(|kept| issued != kept.issued)'
mutate "CN179 (c): a kept heartbeat is kept for ever" $N '        self.kept_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= KEPT_BEAT_SECS)' '        self.kept_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= u64::MAX)'
mutate "CN179 (c): a kept heartbeat is gone at 150 seconds" $N '        self.kept_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= KEPT_BEAT_SECS)' '        self.kept_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) < KEPT_BEAT_SECS)'
mutate "CN179 (e): a kept heartbeat refused for another reason stays" $N '            _ if how == Judged::First => self.kept_beat = None,' '            _ if how == Judged::First => {}'
mutate "CN179 (f): a kept heartbeat whose head is still not held is dropped" $N '            [Did::Timed(Timed::Refuse(HeartbeatRefusal::Head))] if how == Judged::First => {}' '            [Did::Timed(Timed::Refuse(HeartbeatRefusal::Head))] if how == Judged::First => self.kept_beat = None,'
mutate "CN179 (g): a heartbeat is kept whatever epoch it shows" $N '                if epoch > head_epoch && self.kept_live()' '                if epoch + 1 > head_epoch && self.kept_live()'
mutate "a held re-root: the kept heartbeat is not judged again when its hold ends" $N '            // A heartbeat that came before this re-root is judged again (control §6.2).
            self.kept_beat_again(p, out);' '            // A heartbeat that came before this re-root is judged again (control §6.2).'
mutate "CN179 (g): a heartbeat dropped for its issued shows no epoch" $N '            .is_some_and(|m| m.log().network_id() == beat.network_id)' '            .is_some_and(|m| {
                m.log().network_id() == beat.network_id
                    && m.time().0.is_none_or(|top| beat.issued >= top)
            })'
mutate "draft 122: a re-root that makes the machine Synced sends a HEAD" $N '            self.write_est(p, out);
            self.synced_by_reroot();
        }' '            self.write_est(p, out);
        }'
mutate "draft 122: no HEAD when ordinary entries bring the head to the epoch shown" $N '            self.catch_up = None;
            let peers = self.order.clone();
            for peer in peers {
                self.head_to(peer, out);
            }' '            self.catch_up = None;'
mutate "CN181: a re-root below the epoch shown marks the machine Synced" $N '            && mine >= catch_up.target
        {
            self.catch_up = None;
        }' '            && mine >= catch_up.target.min(mine)
        {
            self.catch_up = None;
        }'
mutate "CN185 (a): a heartbeat of the next generation is not kept" $N '                    && Some(signer_gen) == next_gen
                    && epoch > head_epoch =>' '                    && Some(signer_gen) == next_gen
                    && epoch > u64::MAX =>'
mutate "CN185 (b): the second slot is taken from a session that is no hub's" $N '                if how == Judged::Arrived
                    && from_hub
                    && Some(signer_gen) == next_gen' '                if how == Judged::Arrived
                    && Some(signer_gen) == next_gen'
mutate "CN185 (c): a heartbeat for the second slot empties the first" $N '                self.next_beat = Some(KeptBeat {' '                self.kept_beat = None;
                self.next_beat = Some(KeptBeat {'
mutate "CN185 (c): the second slot is judged at an ordinary entry" $N '        if reroot {
            // And the second slot'"'"'s, at a re-root only (draft 126).
            self.next_beat_judge(p, out);
        }' '        self.next_beat_judge(p, out);'
mutate "CN185 (d): the second slot's heartbeat is kept after its judging" $N '        self.heartbeat_judge(p, kept.peer, &kept.body, of, Judged::Second, out);
    }' '        self.heartbeat_judge(p, kept.peer, &kept.body, of, Judged::Second, out);
        self.next_beat = Some(kept);
    }'
mutate "CN185 (e): the first to arrive holds the second slot" $N '                self.next_beat = Some(KeptBeat {' '                let _ = self.next_beat.get_or_insert(KeptBeat {'
mutate "CN185 (f): the second slot's heartbeat is kept for ever" $N '        self.next_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= KEPT_BEAT_SECS)' '        self.next_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= u64::MAX)'
mutate "CN185 (g): any higher generation fills the second slot" $N '                    && Some(signer_gen) == next_gen
                    && epoch > head_epoch =>' '                    && Some(signer_gen) > next_gen.map(|g| g - 1)
                    && epoch > head_epoch =>'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
