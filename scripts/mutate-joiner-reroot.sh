set -o pipefail
. scripts/lib/mutations.sh
# The job's git directory is read-only: the two files are kept aside and put back.
KEEP=$(mktemp -d)
cp crates/k5-node/src/node/joiner.rs "$KEEP/joiner.rs" && cp crates/k5-roster/src/reroot.rs "$KEEP/reroot.rs" && cp crates/k5-node/src/node.rs "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/joiner.rs" crates/k5-node/src/node/joiner.rs && cp "$KEEP/reroot.rs" crates/k5-roster/src/reroot.rs && cp "$KEEP/node.rs" crates/k5-node/src/node.rs; }
mutate() { # name file old new test
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -4
  cargo test --locked -p k5-node --test "${6:-join}" "$5" >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test |^test result|panicked|: stopped|it is no member|join:|differs|seconds for" "$KEEP/out" | cut -c1-400
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a held form at or below H is held" crates/k5-node/src/node/joiner.rs 'machine.give_below_head(p, &entry.encode())' 'machine.give(p, &entry.encode())' cn76_
mutate "above H is held" crates/k5-node/src/node/joiner.rs 'if reroot && join.seen_head {' 'if false && reroot && join.seen_head {' cn157_
mutate "no check under no hold" crates/k5-roster/src/reroot.rs 'self.judge(p, &entry, &id, false, true, false)' 'self.judge(p, &entry, &id, false, !unheld, unheld)' a_re_root_below_
mutate "asks again from one epoch above" crates/k5-node/src/node/joiner.rs 'from_epoch: join.chain.last().map_or(0, |last| last.body.epoch),' 'from_epoch: join.chain.last().map_or(0, |last| last.body.epoch + 1),' cn158_
# The reference's fetch records (CN158) under mutations of the fetch.
mutate "asks again from one epoch above (the record)" crates/k5-node/src/node/joiner.rs 'from_epoch: join.chain.last().map_or(0, |last| last.body.epoch),' 'from_epoch: join.chain.last().map_or(0, |last| last.body.epoch + 1),' node_fetch_line joiner
mutate "no ask by count" crates/k5-node/src/node/joiner.rs 'if join.frames >= 64 && matches!(join.stage, JoinStage::Done(_) | JoinStage::Waiting(_)) {' 'if false && join.frames >= 64 && matches!(join.stage, JoinStage::Done(_) | JoinStage::Waiting(_)) {' node_fetch_line joiner
mutate "a repeated announcement starts a second fetch" crates/k5-node/src/node/joiner.rs '            .is_some_and(|m| m.log().holds(&entry_id))' '            .is_some_and(|m| false && m.log().holds(&entry_id))' node_fetch_big joiner
mutate "no ask after a large entry is joined" crates/k5-node/src/node/joiner.rs '            _ if was_big => self.join_ask_log(out),' '            _ if false && was_big => self.join_ask_log(out),' node_fetch_big joiner
# The hub's hold (control draft 87; CN160), with every node real and in the hub's own tests.
mutate "the hub drops an over-limit ask" crates/k5-node/src/node.rs '                    .insert((peer, session), ids[at..].to_vec());' '                    .remove(&(peer, session));' cn160_ big
mutate "the hub drops an over-limit ask (the hub's own test)" crates/k5-node/src/node.rs '                    .insert((peer, session), ids[at..].to_vec());' '                    .remove(&(peer, session));' get_entries_is_answered catchup
mutate "the hub drops an over-limit ask for a part" crates/k5-node/src/node.rs '                .insert((peer, session), (entry_id, offset))
                .is_some()' '                .get(&(peer, session))
                .is_some()' announcements_that_are_not_followed big
# Section 10 step 5 (T2-KD-42): a pass that does not name the machine.
cp crates/k5-roster/src/notice.rs "$KEEP/notice.rs" || exit 9
mutate "a machine honours a pass that does not name it" crates/k5-roster/src/notice.rs '        if !pass.targets.contains(me) {' '        if false && !pass.targets.contains(me) {' the_notice_and_pass_cases kd_node
cp "$KEEP/notice.rs" crates/k5-roster/src/notice.rs || exit 9
# The reference's five chains under the first three mutations.
mutate_sl() { # name file old new
  restore || exit 9
  mutation_apply "$1" "${@:2}" || return 0
  echo "=== $1"
  cargo test --locked -p k5-node --test joiner sl_cn157 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test |^test result|panicked" "$KEEP/out" | cut -c1-300
  echo "=== $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate_sl "SL-CN157 UNDER MUTATION 1" crates/k5-node/src/node/joiner.rs 'machine.give_below_head(p, &entry.encode())' 'machine.give(p, &entry.encode())'
mutate_sl "SL-CN157 UNDER MUTATION 2" crates/k5-node/src/node/joiner.rs 'if reroot && join.seen_head {' 'if false && reroot && join.seen_head {'
mutate_sl "SL-CN157 UNDER MUTATION 3" crates/k5-roster/src/reroot.rs 'self.judge(p, &entry, &id, false, true, false)' 'self.judge(p, &entry, &id, false, !unheld, unheld)'
restore || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node --test join --test joiner --test big --test catchup >"$KEEP/out" 2>&1
st=$?
grep -E "^test cn76_|^test cn157_|^test cn158_|^test cn160_|^test a_re_root_below_|^test sl_cn157|^test node_fetch|^test get_entries_is_answered|^test announcements_that_are_not_followed|^test result" "$KEEP/out"
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
