# K5P draft 91 in k5-p (§9.1's row "a normal session with the same peer becomes
# Established"; row N93): a handshake still waiting for its RESP is erased when a normal
# session with the peer becomes Established, if its INIT names no pair key or a key the
# machine would no longer name; one that names the key it would still name is kept, and
# one that has sent its CONF is finished.
# Each mutation must make a test fail; unmutated they pass. The files are changed in
# this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
I=crates/k5-p/src/initiator.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$I" "$KEEP/initiator.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/initiator.rs" "$I" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test clocked -- n93_ a_handshake_whose_init_names a_handshake_that_has_sent_its_conf >"$KEEP/out" 2>&1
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
mutate "N93 (a): a handshake a normal session overtook is kept by the smaller peer_id" $E '        if normal {
            self.erase_overtaken(peer);' '        if normal && self.me.peer_id > *peer {
            self.erase_overtaken(peer);'
mutate "N93 (d): it is erased whatever its INIT names" $E '        if names.is_some() && names == would_name {
            return;
        }' '        let _ = would_name;'
mutate "draft 91: only an INIT that names no key is erased" $E '        if names.is_some() && names == would_name {' '        if names.is_some() {'
mutate "draft 91: a handshake that has sent its CONF is erased too" $I '    pub fn overtaken(&mut self) -> bool {
        if matches!(self.phase, Phase::AwaitResp(_)) {' '    pub fn overtaken(&mut self) -> bool {
        if !matches!(self.phase, Phase::Idle) {'
mutate "N93 (a): the index of the erased handshake stays in use" $E '            hook!(hs_end(attempt.index, "overtaken"));
            self.by_index.remove(&attempt.index);' '            hook!(hs_end(attempt.index, "overtaken"));'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
