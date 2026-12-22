# Each mutation of the holder's side of a pass (control section 10, draft 88) and of a
# notice's handling must make the named tests fail; unmutated they pass. The job's git
# directory is read-only: the files are kept aside and put back.
set -o pipefail
. scripts/lib/mutations.sh
N=crates/k5-node/src/node.rs
R=crates/k5-roster/src/reroot.rs
KEEP=$(mktemp -d)
cp "$N" "$KEEP/node.rs" && cp "$R" "$KEEP/reroot.rs" || exit 9
restore() { cp "$KEEP/node.rs" "$N" && cp "$KEEP/reroot.rs" "$R"; }
T="--test holder --test holderrec --test noterec"
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  diff "$KEEP/$(basename "$2")" "$2" | head -4
  cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a pass is presented on every session, not to its targets only" "$N" '                if !targets.contains(&peer)
                    ||' '                if false && !targets.contains(&peer)
                    ||'
mutate "a pass is presented again on a session that has had it" "$N" '                if self.presented.insert((id, peer, session)) && !peers.contains(&peer) {' '                self.presented.insert((id, peer, session));
                if !peers.contains(&peer) {'
mutate "a pass in a file is taken by a machine that is not its holder" "$R" '        if &pass.holder != me {' '        if false && &pass.holder != me {'
mutate "a seventeenth pass is taken" "$R" '        if self.own_passes.len() >= MAX_OWN_PASSES {' '        if false && self.own_passes.len() >= MAX_OWN_PASSES {'
mutate "a pass is held past its seconds" "$R" '                Ok(pass) if own.ran < u64::from(pass.dur) => true,' '                Ok(pass) if own.ran < u64::from(pass.dur) + 100_000 => true,'
mutate "a re-root does not drop the holder passes" "$R" '        for own in std::mem::take(&mut self.own_passes) {' '        for own in Vec::<OwnPass>::new() {'
mutate "the pass is not saved when the file is taken" "$N" '                self.write_state(p, out);
                self.present_passes(out);' '                self.present_passes(out);'
mutate "the holder passes are not restored after a restart" "$R" '            own_passes,
            own_unsaved: !saved.own_passes.is_empty(),' '            own_passes: Vec::new(),
            own_unsaved: !saved.own_passes.is_empty(),'
mutate "a notice a machine acts on is not passed on" "$N" '            return;
        }
        self.say_now(notice.peer_id, out);
        let from = from.unwrap_or(self.me);
' '            return;
        }
        if true {
            return;
        }
        self.say_now(notice.peer_id, out);
        let from = from.unwrap_or(self.me);
'
T="--test notices"
mutate "kept notices counted by a prefix of the peer id" "$N" '        let key = from.map(|from| {
            *self.session_keys.entry(from).or_insert_with(|| {
                self.next_session_key += 1;
                self.next_session_key
            })
        });' '        let key = from.map(|(peer, session)| {
            (u64::from(u32::from_le_bytes([peer[0], peer[1], peer[2], peer[3]])) << 32)
                | u64::from(session)
        });'
T="--test holder --test holderrec --test noterec --test notices"
restore || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-node $T --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* (ok|FAILED)$|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
