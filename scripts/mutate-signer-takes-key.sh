# Control drafts 126 and 127 (§5.2; row CN184): a machine that holds the key a re-root
# makes active becomes the signer on accepting it, and catches up as after a start
# before its first signature with that key; one that does not hold it is no longer the
# signer. And the counter for a valid entry that is not kept (§4.1's limits; CN180).
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
G=crates/k5-signer/src/lib.rs
N=crates/k5-node/src/node.rs
cp "$G" "$KEEP/lib.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/lib.rs" "$G" && cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test keptrec -- cn184_ cn180_ >"$KEEP/out" 2>&1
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
mutate "CN184: it signs before the catch-up (it stays caught up)" $G '        self.taking_up = true;
        self.caught_up = false;' '        self.taking_up = true;'
mutate "CN184: it asks TIME as after a start" $N '            self.signer_asks(hub, out);
        }
    }' '            self.signer_asks(hub, out);
            self.time_ask(hub, out);
        }
    }'
mutate "CN184: a change of key makes it not the signer though it holds the key" $G '            self.key_changed = true;
            self.beat_due = false;' '            self.mark_not_signer();'
mutate "CN184: it takes the key up and asks no hub again" $N '        held.heads.clear();
        held.catch_up_owed = true;' '        held.heads.clear();'
mutate "CN184: an answer to an ask of before the take-up counts" $N '            ask.nonces.clear();
            ask.ends.clear();' '            ask.ends.clear();'
mutate "CN184: its heartbeat is not at once when it has caught up" $G '            if std::mem::take(&mut self.taking_up) {
                self.beat_due = true;
            }' '            self.taking_up = false;'
mutate "CN184: a HEAD sent when the key is lent does not start the 60 seconds" $N '            if let (true, Some(secs)) = (out.len() > before, self.secs) {
                self.head_sent.insert(hub, secs);
            }' '            let _ = before;'
mutate "CN184: a key request that fails leaves it waiting, with no alarm" $N '            Some(KeyUse::TakeUp) => {
                self.key_taken(None);
                true
            }' '            Some(KeyUse::TakeUp) => true,'
mutate "CN184: a second key request though one for a heartbeat is out" $N '                (true, Some(at)) => held.key_asks[at] = KeyUse::TakeUp,' '                (true, Some(_)) if false => {}'
mutate "CN184: it holds any key the daemon lends" $N '        let holds =
            lent.is_some_and(|key| *key.public() == held.signer.machine().log().state().signer);' '        let holds = lent.is_some();'
mutate "CN180: a body not kept for a limit is not counted" $N '                Did::Log(Outcome::NotKept(..)) => self.counts.entries_not_kept += 1,' '                Did::Log(Outcome::NotKept(..)) => {}'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
