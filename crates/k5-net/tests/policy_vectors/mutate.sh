#!/usr/bin/env bash
# Policy §8's vectors against fourteen planted faults: ten of the daemon's packet engine
# (crates/k5-net/src/policy/), one of the test's own reading of a vector's rules, and
# three of its reading of the values the files state (k5p-ref 0cd73a45). Run from the repository's root, on a tree nobody else is
# building: bash crates/k5-net/tests/policy_vectors/mutate.sh
#
# First the unmutated run must pass. Then each fault is planted by an exact replacement
# (each text must be found exactly once, or the script stops), the vector tests run, the
# file is put back, and the fault must make the named vector test fail. Every test that
# failed is listed. Last, the unmutated run again. The script's exit status is 0 only if
# all of that held; each part prints its own line ("MUTATION <name>: caught by …").
set -uo pipefail
cd "$(dirname "$0")/../../../.." || exit 9
. scripts/lib/mutations.sh
src=crates/k5-net/src/policy
tests=crates/k5-net/tests/policy_vectors
log="$(mktemp)"
backup="$(mktemp)"

run_tests() {
    cargo test -p k5-net --locked --test policy_vectors -- --test-threads 4 >"$log" 2>&1
}

# mutate NAME FILE OLD NEW [+ FILE OLD NEW]... EXPECTED_TEST
# (the shape scripts/check-mutations.py reads; FILE is one file for the whole mutation,
# each OLD exactly once in it, or the fault counts as not planted)
mutate() {
    local name="$1" file="$2" expect="${!#}"
    set -- "${@:2:$#-2}"
    cp "$file" "$backup"
    if ! mutation_apply "$name" "$@"; then
        cp "$backup" "$file"
        return
    fi
    run_tests
    local rc=$?
    # Put the file back with a new time, so that the next build rebuilds it.
    cp "$backup" "$file"
    touch "$file"
    local fails
    fails="$(grep -E '^test [a-z0-9_]+ \.\.\. FAILED$' "$log" | awk '{print $2}' | tr '\n' ' ')"
    # Caught only by the test named for it: the status given to the verdict is 1 if that
    # test failed, else 0.
    local by=0
    if [ "$rc" -eq 0 ]; then
        echo "MUTATION $name: NOT CAUGHT (the vector tests passed)"
    elif ! grep -qxF "test $expect ... FAILED" "$log"; then
        if ! grep -q '^test result: ' "$log"; then
            tail -30 "$log"
            echo "MUTATION $name: THE TESTS DID NOT RUN (exit $rc)"
        else
            echo "MUTATION $name: NOT CAUGHT BY $expect (failed: ${fails:-none})"
        fi
    else
        by=1
        echo "MUTATION $name: caught by $expect (every failed test: $fails)"
    fi
    mutation_verdict "$name" "$by" "$log"
}

run_tests
rc=$?
grep -E '^test result: ' "$log"
mutation_unmutated "UNMUTATED" "$rc" "$log"
if [ "$rc" -ne 0 ]; then
    tail -60 "$log"
    echo "UNMUTATED RUN FAILED (exit $rc)"
    mutation_finish
fi
echo "UNMUTATED RUN PASSED"

mutate "the new reason undone (every refusal of step 3 is no rule)" "$src/engine.rs" \
    'let (why, reason) = if self.rules.may_talk(peer, &self.me) {' \
    'let (why, reason) = if true {' \
    an20

mutate "a rule's port is ignored" "$src/mod.rs" \
    'let range = |p: u16| rule.port_lo <= p && p <= rule.port_hi;' \
    'let range = |_: u16| true;' \
    an6

mutate "a later fragment passes without its table entry" "$src/engine.rs" \
    '                    Err(e) => Some(e),' \
    '                    Err(FragRefused::NoEntry) => None,
                    Err(e) => Some(e),' \
    an7

mutate "a reply opens a flow" "$src/flow.rs" \
    '        if seg == Seg::EchoReply {
            return Err(Refused::CannotOpen);
        }
        if !allows(end) {' \
    '        if !allows(end) {' \
    an21

mutate "the opener's echo reply is no rule, refused and answered (the fault on an entry: distinct from a reply of no flow)" "$src/flow.rs" \
    '                if seg == Seg::EchoReply {
                    return Err(Refused::CannotOpen);
                }
                // A packet this end may not send on the entry, such as a SYN from the
                // other end: if a rule lets this end open the flow, it becomes an opener.
                if allows(end) {' \
    '                if seg != Seg::EchoReply && allows(end) {' \
    an21

mutate "an unquoted ICMP error passes" "$src/engine.rs" \
    '                None => {
                    self.counts.entry(*peer).or_default().flow += 1;
                    Err(Why::ErrorNoFlow)
                }' \
    '                None => Ok(By::Error),' \
    an15

mutate "the IPv6 routing header is walked over like a destination-options header" "$src/form.rs" \
    '            HOP_BY_HOP | DEST_OPTS => {
                if nh == HOP_BY_HOP && count != 0 {' \
    '            HOP_BY_HOP | DEST_OPTS | ROUTING => {
                if nh == HOP_BY_HOP && count != 0 {' \
    + "$src/form.rs" '            ROUTING => return Err(Drop::RoutingHeader),
' \
    '' \
    an9

mutate "the IPv6 routing header is not looked for (taken as the upper protocol)" "$src/form.rs" \
    '            ROUTING => return Err(Drop::RoutingHeader),
' \
    '' \
    an9

mutate "an entry is still alive at exactly its life" "$src/flow.rs" \
    'now < self.extended.saturating_add(self.state.life_ms())' \
    'now <= self.extended.saturating_add(self.state.life_ms())' \
    an23

mutate "a vector's rules added to R1-R5 (not in place of them)" "$tests/main.rs" \
    'v.opt(NAMED_RULES).map_or_else(|| w.rules.clone(), rules_of)' \
    '{
        let mut all = w.rules.clone();
        if let Some(j) = v.opt(NAMED_RULES) {
            all.extend(rules_of(j));
        }
        all
    }' \
    an24

mutate "a record carries the ports of an unparsed packet" "$src/engine.rs" \
    'self.refuse(now, peer, dir, UNREAD, Reason::NotMember);' \
    'self.refuse(now, peer, dir, (pkt.get(9).copied().unwrap_or(0), pkt.get(20..24).map_or((0, 0), |b| (u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]])))), Reason::NotMember);' \
    + "$src/engine.rs" 'self.refuse(now, peer, dir, UNREAD, r);' \
    'self.refuse(now, peer, dir, (pkt.get(9).copied().unwrap_or(0), pkt.get(20..24).map_or((0, 0), |b| (u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]])))), r);' \
    s6_record_fields

mutate "a fragment's payload read 8 bytes off its offset (the stated values not matched)" "$tests/main.rs" \
    '    (skip < data.len()).then(|| (data[skip..].to_vec(), (off + skip) - header))' \
    '    (skip < data.len()).then(|| (data[skip..].to_vec(), (off + skip + 8) - header))' \
    av10
mutate "the hub's first set number not the stated one (its counter from one more)" "$tests/main.rs" \
    '    let hub = Hub::with_first_counter(Config::default(), &mut rng, counter);' \
    '    let hub = Hub::with_first_counter(Config::default(), &mut rng, counter.wrapping_add(1));' \
    an18
mutate "the hub given the stated path ids in another order" "$tests/main.rs" \
    '    draws.extend(ids.iter().map(|id| id.to_vec()));' \
    '    draws.extend(ids.iter().rev().map(|id| id.to_vec()));' \
    an18
run_tests
rc=$?
grep -E '^test result: ' "$log"
mutation_unmutated "UNMUTATED, AFTER THE MUTATIONS" "$rc" "$log"
if [ "$rc" -ne 0 ]; then
    tail -60 "$log"
    echo "UNMUTATED RUN AFTER THE MUTATIONS FAILED (exit $rc)"
fi
rm -f "$log" "$backup"
mutation_finish
