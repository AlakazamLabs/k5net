# The paths audit's mutations (tests/audit.rs): each breaks one rule of
# spec/k5p-paths-v1.md one way, in crates/k5-net-path/src, and the named test of
# tests/audit.rs must fail; unmutated, every test of tests/audit.rs passes. Run from the
# repository root: bash crates/k5-net-path/mutate-paths.sh. The job's git directory may be
# read-only: each file is kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
D=crates/k5-net-path/src
KEEP=$(mktemp -d)
cp "$D/manager.rs" "$KEEP/manager.rs" || exit 9
cp "$D/timing.rs" "$KEEP/timing.rs" || exit 9
restore() {
  cp "$KEEP/manager.rs" "$D/manager.rs" || exit 9
  cp "$KEEP/timing.rs" "$D/timing.rs" || exit 9
}
mutate() { # name file old new [+ file old new]... test-filter (the shape scripts/check-mutations.py reads)
  restore
  local file="$2" filter="${!#}"
  mutation_apply "$1" "${@:2:$#-2}" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$file")" "$file" | head -6
  cargo test --locked -p k5-net-path --test audit "$filter" >"$KEEP/out" 2>&1
  local st=$?
  grep -E "^test |^test result|panicked at|error(\[|:)" "$KEEP/out" | cut -c1-300
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
M=$D/manager.rs
T=$D/timing.rs
# §5 L145, hysteresis within a rank.
mutate "hysteresis: 20 % made strict" $M 'let lower = sb * 5 <= sc * 4 &&' 'let lower = sb * 5 < sc * 4 &&' s5_hysteresis
mutate "hysteresis: 2 ms made 1 ms" $M 'sc.saturating_sub(sb) >= 2_000;' 'sc.saturating_sub(sb) >= 1_000;' s5_hysteresis
mutate "hysteresis: 3 s made 2 s" $T 'pub const SAME_RANK_FOR_MS: u64 = 3_000;' 'pub const SAME_RANK_FOR_MS: u64 = 2_000;' s5_hysteresis
# §5 L145, a better rank after 1 second.
mutate "a better rank at once" $T 'pub const BETTER_RANK_FOR_MS: u64 = 1_000;' 'pub const BETTER_RANK_FOR_MS: u64 = 0;' s1_s5_ranks
mutate "the best by round-trip time before rank" $M 'let key = |p: &Path| (p.eff_rank(now), p.eff_srtt_us(), p.id);' 'let key = |p: &Path| (p.eff_srtt_us(), p.eff_rank(now), p.id);' s1_s5_ranks
# §4 L116, L126, L129.
mutate "rto before a measurement 1 s" $T 'pub const RTO_INITIAL_MS: u64 = 500;' 'pub const RTO_INITIAL_MS: u64 = 1_000;' s4_rto_before
mutate "Suspect's gap rto, not rto / 2" $M 'p.suspect_next = now + (rto / 2).max(SUSPECT_GAP_MIN_MS);' 'p.suspect_next = now + rto.max(SUSPECT_GAP_MIN_MS);' s4_a_suspect
mutate "Suspect's gap floor 25 ms" $T 'pub const SUSPECT_GAP_MIN_MS: u64 = 50;' 'pub const SUSPECT_GAP_MIN_MS: u64 = 25;' s4_a_suspect
mutate "Suspect for 2 rto" $M 'if now >= p.suspect_since + (3 * rto).max(SUSPECT_FOR_MIN_MS) {' 'if now >= p.suspect_since + (2 * rto).max(SUSPECT_FOR_MIN_MS) {' s4_a_suspect
mutate "Suspect's floor 500 ms" $T 'pub const SUSPECT_FOR_MIN_MS: u64 = 1_000;' 'pub const SUSPECT_FOR_MIN_MS: u64 = 500;' s4_a_suspect
mutate "the schedule restarts at its 2-second gap" $T 'pub const SCHEDULE_RESTART: u32 = 3;' 'pub const SCHEDULE_RESTART: u32 = 4;' s4_a_suspect
mutate "a size probe makes a path Suspect" $M 'Purpose::Live | Purpose::WatchCheck => {' 'Purpose::Live | Purpose::WatchCheck | Purpose::Raise(_) => {' s4_an_unanswered
# §4 L131, L136.
mutate "admit no keeps the paths" $M 't.paths.clear();' '' s4_admit
mutate "admit yes brings no relayed path back" $M '                self.add_roster_paths(&mut q, t, now);
                self.add_relay_paths(&mut q, t, now);
            }
        }
        self.peers.insert(peer, q);
    }

    fn on_session_up(' '                self.add_roster_paths(&mut q, t, now);
            }
        }
        self.peers.insert(peer, q);
    }

    fn on_session_up(' s4_admit
mutate "a closed relayed path kept" $M 't.paths.retain(|p| p.via != via);' 'let _ = via;' s4_a_closed
# §6 L162, L165.
mutate "the 5-second measurement every 10" $T 'pub const MEASURE_MS: u64 = 5_000;' 'pub const MEASURE_MS: u64 = 10_000;' s6_measurement
mutate "the path in use every 2 seconds" $T 'pub const IN_USE_MS: u64 = 1_000;' 'pub const IN_USE_MS: u64 = 2_000;' s6_measurement
mutate "the path in use probed while packets arrive" $M '&& p.last_auth.is_none_or(|a| now >= a + IN_USE_MS);' ';' s6_measurement
mutate "every path probed when the list changes" $M 'if t != Table::Pair || current.contains(&Some(p.id)) {' 'if true {' s6_measurement
mutate "keepalives on every path (the tick and its deadline)" $M '.is_none_or(|a| !locals.iter().any(|l| l.addr.ip == a.ip)),' '.is_none_or(|_| true),' + $M '.is_none_or(|a| !self.locals.iter().any(|l| l.addr.ip == a.ip)),' '.is_none_or(|_| true),' s6_keepalives
mutate "keepalives every 30 seconds" $T 'pub const KEEPALIVE_MS: u64 = 25_000;' 'pub const KEEPALIVE_MS: u64 = 30_000;' s6_keepalives
mutate "a refused packet makes no traffic" $M '        q.last_ip = Some(now);
        let (mut c, mut d) = Self::choose(q, lane, now);' '        let (mut c, mut d) = Self::choose(q, lane, now);' s6_a_packet_handed
mutate "a lane above the count probed" $M 'let lane_ok = tb.paths[i].lane < lanes;' 'let lane_ok = true;' s5_a_lane_above
mutate "a hub session kept open only when normal" $M '        let keep_open = traffic || q.hub || self.cfg.hub;
        let raise = traffic || self.hub_sizes(q, t);' '        let keep_open = traffic || ((q.hub || self.cfg.hub) && t == Table::Pair);
        let raise = traffic || self.hub_sizes(q, t);' s6_a_control_only
# §7.2.
mutate "a tag may be zero" $M 'let used = |t: [u8; 4]| t == [0; 4] || peer.pair.paths.iter().any(|p| p.tag == t);' 'let used = |t: [u8; 4]| peer.pair.paths.iter().any(|p| p.tag == t && t != [0; 4]);' s7_2_tags
mutate "a tag need not be unique" $M 'let used = |t: [u8; 4]| t == [0; 4] || peer.pair.paths.iter().any(|p| p.tag == t);' 'let used = |t: [u8; 4]| t == [0; 4];' s7_2_tags
# §7.3.
mutate "a report a second" $T 'pub const REPORT_EVERY_MS: u64 = 500;' 'pub const REPORT_EVERY_MS: u64 = 1_000;' s7_3_reports
mutate "a report's tags by naming alone" $M 'std::cmp::Reverse(x.rate(now)),' '' s7_3_reports
mutate "loss: exactly half is fewer" $M 'if sent >= LOSS_MIN_SENT && rx * 2 < sent {' 'if sent >= LOSS_MIN_SENT && rx * 2 <= sent {' s5_a_path_that_loses
mutate "loss: 19 sent is enough" $T 'pub const LOSS_MIN_SENT: u64 = 20;' 'pub const LOSS_MIN_SENT: u64 = 19;' s5_a_path_that_loses
mutate "loss: over 2 seconds" $T 'pub const LOSS_WINDOW_MS: u64 = 3_000;' 'pub const LOSS_WINDOW_MS: u64 = 2_000;' s5_a_path_that_loses
mutate "loss: ranked last for 30 seconds" $T 'pub const LOSS_DEMOTE_MS: u64 = 60_000;' 'pub const LOSS_DEMOTE_MS: u64 = 30_000;' s5_a_path_that_loses
mutate "2 % made inclusive" $M 'p.slow = sent >= LOSS_MIN_SENT && sent.saturating_sub(rx) * 50 > sent;' 'p.slow = sent >= LOSS_MIN_SENT && sent.saturating_sub(rx) * 50 >= sent;' s7_3_two
mutate "the loss penalty 20 ms" $T 'pub const LOSS_SLOW_PENALTY_MS: u64 = 50;' 'pub const LOSS_SLOW_PENALTY_MS: u64 = 20;' s7_3_two
# §8 L263, L271.
mutate "a size tried twice" $T 'pub const MTU_TRIES: u8 = 3;' 'pub const MTU_TRIES: u8 = 2;' s8_a_size
mutate "tries half a second apart" $T 'pub const MTU_RETRY_MS: u64 = 1_000;' 'pub const MTU_RETRY_MS: u64 = 500;' s8_a_size
mutate "a failed size blocked for 1 minute" $T 'pub const MTU_BLOCK_MS: u64 = 600_000;' 'pub const MTU_BLOCK_MS: u64 = 60_000;' s8_a_size
mutate "small_path never cleared" $M 'if s == SMALL_PATH_SIZE && p.mtu.small_set {' 'if false && s == SMALL_PATH_SIZE && p.mtu.small_set {' s8_a_size
# §1 L42, L45.
mutate "the pair table erased with any normal session" $M 'if q.normal().is_none() {' 'if true {' s1_the_pair_table
mutate "a hub sends lists" $M 'if self.cfg.hub || !q.admitted {' 'if !q.admitted {' s1_a_hub
# §7.1.
mutate "point-to-point and tunnel addresses listed" $M 'l.kind == IfaceKind::Normal' 'l.kind != IfaceKind::Loopback' s7_1_what
mutate "loopback listed" $M '&& !l.addr.is_loopback()' '' s7_1_what
mutate "a CAND on an older session taken" $M 'if !newest || same.is_some_and(|l| cand.generation <= l.generation) {' 'if same.is_some_and(|l| cand.generation <= l.generation) {' s7_1_a_cand_on
mutate "paths made in the list's order" $M '            .filter(|r| r.kind == CandKind::Host.byte())
            .copied()
            .collect();
        order.extend(kept.iter().filter(|r| r.kind != CandKind::Host.byte()));' '            .copied()
            .collect();' s7_1_paths_are_made
mutate "paths made 10 ms apart" $T 'pub const CAND_STAGGER_MS: u64 = 20;' 'pub const CAND_STAGGER_MS: u64 = 10;' s7_1_paths_are_made
mutate "a changed list sent at once" $M 'let may_new = a.sent.is_none() || now >= a.sent_at + CAND_EVERY_MS;' 'let may_new = true;' s7_1_a_changed
mutate "reserved IPv4 records taken" $M '|| a.is_v4_reserved()' '' s7_1_reserved
mutate "the same-NAT claim ignored" $M 'return !(on_link || behind_one_nat);' 'return !on_link;' s7_1_reserved
# §2 L89.
mutate "a failed address check retires the request" $M 'o.counters.response_address += 1;' 'o.counters.response_address += 1;
                        tb.reqs.remove(ri);' s2_padding
# §3 L104, L106.
mutate "probing on a quiet session" $M 'traffic || keep_open || (tb.control_waiting && !tb.any_usable())' 'true' s3_probing
mutate "a withdrawn Probing path kept" $M '                        p.cause = Cause::Candidate(*x);
                        p.orphan = false;
                        true
                    }
                    None if p.state == State::Probing => false,' '                        p.cause = Cause::Candidate(*x);
                        p.orphan = false;
                        true
                    }
                    None if false => false,' s3_probing
mutate "roster paths in the budget" $M '                        let budgeted = p.direct() && !matches!(p.cause, Cause::Roster);
                        if budgeted {' '                        let budgeted = p.direct();
                        if budgeted {' s3_a_hubs
# §9 L277, L281.
mutate "a new address makes no roster path" $M '                    self.add_roster_paths(&mut q, t, now);
                }
                // The path in use is probed at once' '                }
                // The path in use is probed at once' s9_a_new
mutate "a new address makes no candidate path" $M 'self.add_candidate_path(&mut q, t, &r, l, now);' 'let _ = (&r, l);' s9_a_new
mutate "the hint not written when its path fails" $M 'Self::refresh_hint(q, Some(addr), now, o.actions);' 'let _ = addr;' s9_the_hint
restore
echo "=== UNMUTATED"
cargo test --locked -p k5-net-path --test audit >"$KEEP/out" 2>&1
st=$?
grep -E "^test |^test result" "$KEEP/out"
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
