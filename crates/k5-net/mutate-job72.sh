#!/usr/bin/env bash
# Job 72's behaviours against planted faults, one or more per behaviour item. Run from
# the repository's root, on a tree nobody else is building:
#     bash crates/k5-net/mutate-job72.sh
#
# Each fault is planted by an exact replacement (each text must be found exactly once, or
# the fault counts as NOT PLANTED), the named test runs alone with the command given, the
# file is put back, and the fault must make that test fail. First and last, every named
# test runs unmutated and must pass. Each part prints its own line ("MUTATION <name>:
# caught by …"); the exit status is 0 only if all of that held.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 9
. scripts/lib/mutations.sh
log="$(mktemp)"
backup="$(mktemp)"

# The tests: a name, then the cargo arguments that run it alone.
declare -A cmd
cmd[relay_member_lease]="-p k5-net --test relay -- --exact two_members_talk_through_a_hub_and_a_removal_cuts_them_off"
cmd[relay_member_en33]="-p k5-net --test relay -- --exact en33_en34_a_grant_closed_at_once_makes_the_asker_wait_and_a_kept_set_ends_it"
cmd[relay_member_hint]="-p k5-net --test relay -- --exact a_kept_hint_reaches_the_path_manager_with_the_admit"
cmd[orphan]="-p k5-net-relay --test relay -- --exact a_grant_while_the_lease_is_out_leaves_no_orphan_set"
cmd[en33]="-p k5-net-relay --test relay -- --exact en33_en34_a_set_closed_soon_after_its_grant_makes_the_asker_wait"
cmd[en32]="-p k5-net-relay --test vectors -- --exact en32_the_reopens_are_offsets_from_the_first"
cmd[last_answer]="-p k5-net-ctl --lib -- --exact cli::tests::a_last_answer_waits_for_the_late_request"
cmd[cut_write]="-p k5-net-ctl --lib -- --exact cli::tests::an_answer_before_a_cut_write_is_still_read"
cmd[refusal_daemon]="-p k5-net --features dev-static-peers --test daemon -- --exact a_non_root_peer_always_reads_its_refusal"
cmd[locals]="-p k5-net --test locals -- --exact each_local_address_has_its_interfaces_kind"
cmd[netlink_kinds]="-p k5-net-io --lib -- --exact netlink::tests::link_messages_give_each_links_kind"
cmd[pfroute_kinds]="-p k5-net-io --lib -- --exact pfroute::tests::ifinfo_gives_each_links_kind"
cmd[hint_wire]="-p k5-net --features dev-static-peers --test dataplane -- --exact the_hint_is_handed_to_the_key_store_when_written"
cmd[hint_file]="-p k5-net --lib -- --exact keyfile::tests::hints_are_kept_with_the_keys_in_version_3"
cmd[tx_panic]="-p k5-net --features dev-static-peers --test dataplane -- --exact a_panic_on_the_tun_side_under_the_lock_drops_its_batch_and_the_loop_goes_on"
cmd[s2]="-p k5-net --test policy_vectors -- --exact s2_lease"
cmd[s4]="-p k5-net --test policy_vectors -- --exact s4_lifetimes"
cmd[s6w]="-p k5-net --test policy_vectors -- --exact s6_rules_in_words"
cmd[lease_out_init]="-p k5-net --test relay -- --exact a_restart_with_a_kept_hint_starts_no_handshake_while_the_lease_is_out"
cmd[randomness]="-p k5-net --lib -- --exact control::tests::a_broken_source_of_randomness_is_an_alarm"

# run TEST: 0 if it ran and passed, 1 if it ran and failed, 2 if it did not run.
run() {
    local t="$1"
    # shellcheck disable=SC2086
    cargo test --locked ${cmd[$t]} >"$log" 2>&1
    local rc=$?
    if ! grep -q '^test result: ' "$log"; then
        return 2
    fi
    if ! grep -qE '^test result: ok\. 1 passed' "$log" && [ "$rc" -eq 0 ]; then
        return 2
    fi
    [ "$rc" -eq 0 ] && return 0 || return 1
}

unmutated() {
    local t rc
    for t in "${!cmd[@]}"; do
        run "$t"
        rc=$?
        mutation_unmutated "UNMUTATED $t" "$rc" "$log"
        if [ "$rc" -ne 0 ]; then
            tail -40 "$log"
            echo "UNMUTATED $t: FAILED (status $rc)"
        else
            echo "UNMUTATED $t: passed"
        fi
    done
}

# mutate NAME FILE OLD NEW [+ FILE OLD NEW]... TEST
# (the shape scripts/check-mutations.py reads; FILE is one file for the whole mutation,
# each OLD exactly once in it, or the fault counts as NOT PLANTED)
mutate() {
    local name="$1" file="$2" t="${!#}"
    set -- "${@:2:$#-2}"
    cp "$file" "$backup"
    if ! mutation_apply "$name" "$@"; then
        cp "$backup" "$file"
        return
    fi
    run "$t"
    local rc=$?
    cp "$backup" "$file"
    touch "$file"
    case "$rc" in
        1) echo "MUTATION $name: caught by $t ($(grep -m1 -E "panicked at|^error" "$log"))" ;;
        0) echo "MUTATION $name: NOT CAUGHT by $t" ;;
        *)
            tail -30 "$log"
            echo "MUTATION $name: $t DID NOT RUN"
            ;;
    esac
    # run's status 2 is a run whose one test did not run: no run is seen.
    mutation_begin "$name"
    [ "$rc" = 2 ] || mutation_saw "$rc" "$log"
    mutation_end
}

unmutated

m=crates/k5-net-relay/src/member.rs
d=crates/k5-net/src/dataplane.rs

# Item 1: the relayed lease running out erases the set (relay draft 12, §7).
mutate "the lease running out erases nothing (the check before draft 12)" "$d" \
    '} else if !view.relayed_ok(&peer) {' \
    '} else if !crate::relay::admitted_member(view.known, &peer)
                    || !crate::relay::may_hold(view.known, view.policy, &view.me, &peer)
                {' \
    relay_member_lease
# Item 1: a grant while the lease is out leaves no orphan.
mutate "a grant closed while the lease is out keeps the set held before" "$m" \
    'let erased = self.erase(hub, &peer);' \
    'let erased = false;' \
    orphan

# Item 2: relay draft 13.
mutate "no wait after a set closed within 10 s of its grant" "$m" \
    '                        self.counters.closed_unkept += 1;
                        self.start_wait(key, now_ms);' \
    '                        self.counters.closed_unkept += 1;' \
    en33
mutate "no wait after a set closed within 10 s of its grant, through the daemon" "$m" \
    '                        self.counters.closed_unkept += 1;
                        self.start_wait(key, now_ms);' \
    '                        self.counters.closed_unkept += 1;' \
    relay_member_en33
mutate "a grant sets the doubling back" "$m" \
    '                self.end_wait(key);
                let replaced' \
    '                self.end_wait(key);
                if let Some(x) = self.waits.get_mut(&key) {
                    x.next = None;
                }
                let replaced' \
    en33
mutate "a grant sets the doubling back, through the daemon" "$m" \
    '                self.end_wait(key);
                let replaced' \
    '                self.end_wait(key);
                if let Some(x) = self.waits.get_mut(&key) {
                    x.next = None;
                }
                let replaced' \
    relay_member_en33
mutate "a set that stood 10 s does not set the doubling back" "$m" \
    '        if stood >= KEPT_MS
            && let Some(x) = self.waits.get_mut(&key)
        {
            x.next = None;
        }' \
    '' \
    en33
mutate "a set that stood 10 s does not set the doubling back, through the daemon" "$m" \
    '        if stood >= KEPT_MS
            && let Some(x) = self.waits.get_mut(&key)
        {
            x.next = None;
        }' \
    '' \
    relay_member_en33

# Item 3: the root-only socket's refusal is delivered.
mutate "the last answer closes at once (nothing drained)" crates/k5-net-ctl/src/local.rs \
    '    let mut left = drain_max;' \
    '    let mut left = 0;' \
    last_answer
mutate "the daemon's refusal closes at once (nothing drained)" crates/k5-net-ctl/src/local.rs \
    '    let mut left = drain_max;' \
    '    let mut left = 0;' \
    refusal_daemon
mutate "the client gives up on a cut write" crates/k5-net-ctl/src/cli.rs \
    'io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset' \
    'io::ErrorKind::Unsupported' \
    cut_write

# Item 5: the interface kinds.
mutate "every interface address is a normal one" "$d" \
    'kind: self.net.kind_of(*index),' \
    'kind: IfaceKind::Normal,' \
    locals
mutate "Linux: a link with no link layer is no tunnel" crates/k5-net-io/src/netlink.rs \
    '        ARPHRD_NONE | ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT | ARPHRD_IPGRE | ARPHRD_IP6GRE' \
    '        ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT | ARPHRD_IPGRE | ARPHRD_IP6GRE' \
    netlink_kinds
mutate "macOS: a utun is no tunnel" crates/k5-net-io/src/pfroute.rs \
    '|| (ty == IFT_OTHER && p2p)' \
    '' \
    pfroute_kinds

# Item 6: the hint in the key store.
mutate "the hint never leaves the path adapter" crates/k5-net/src/paths.rs \
    '                    out.push(Wire::Hint {
                        peer,
                        hint: Some(hint),
                    });' \
    '' \
    hint_wire
mutate "the kept hint is not given with the admit" "$d" \
    '                kept_hint = hint;' \
    '                let _ = hint;' \
    relay_member_hint
mutate "the key file writes no hint line" crates/k5-net/src/keyfile.rs \
    '        for (peer, h) in &self.hints {' \
    '        for (peer, h) in self.hints.iter().take(0) {' \
    hint_file

# Item 6's consequence (a gate run): no handshake toward a member while the lease
# for it is out, though a kept hint gives the INIT a target.
mutate "a handshake toward a member while the lease is out" "$d" \
    '        if !direct && !relayed && self.relay.known.get(&id).is_some_and(|m| !m.hub) {
            return;
        }' \
    '' \
    lease_out_init

# Item 7: EN32.
mutate "after 40 s the re-opens are 70 s apart" "$m" \
    'pub const REOPEN_EVERY_MS: u64 = 60_000;' \
    'pub const REOPEN_EVERY_MS: u64 = 70_000;' \
    en32

# Item 8: a panic on the TUN side.
mutate "a panic on the TUN side goes on up" "$d" \
    '        if let Ok(send) = caught {
            return send;
        }' \
    '        if let Ok(send) = caught {
            return send;
        }
        if let Err(p) = caught {
            std::panic::resume_unwind(p);
        }' \
    tx_panic
mutate "a panic on the TUN side leaves the lane's queues as they were" "$d" \
    '            q.traffic.remap(|_| None);' \
    '' \
    tx_panic

# Item 10: the three policy files.
mutate "§2: every pair's row is may_talk" crates/k5-net/src/policy/mod.rs \
    'k5control::policy::row(&self.roster, |p| self.role_of(p), is_hub, me, peer)' \
    'k5control::policy::Row::MayTalk' \
    s2
mutate "§4.1: an opening entry lives 31 s" crates/k5-net/src/policy/flow.rs \
    '            State::Opening => 30,' \
    '            State::Opening => 31,' \
    s4
mutate "§6: a rule this machine may open is said as one others open" crates/k5-net/src/policy/mod.rs \
    '(true, false) => "out",' \
    '(true, false) => "in",' \
    s6w

# Item 11: K5P draft 66's randomness alarm (needs k5-p's Counters::randomness_broken).
mutate "one index draw that found every index in use raises no alarm" crates/k5-net/src/control.rs \
    '(broken > 0).then(|| {' \
    '(broken > 1).then(|| {' \
    randomness

unmutated
rm -f "$log" "$backup"
mutation_finish
