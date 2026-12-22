# The RESP's source in k5-p (k5p-paths-v1.md §1, cause 3): for a session this machine initiated,
# Event::Established carries the RESP's own source, with its port, and the socket the
# RESP arrived on; a session this machine answered carries none.
# Each mutation must make a test fail; unmutated they pass. The file is changed in this
# job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test endpoint -- a_resp_from_a_rewritten_address a_session_this_machine_answered >"$KEEP/out" 2>&1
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
mutate "the INIT's destination is reported in place of the RESP's source" $E '                let resp_from = source.map(|source| RespFrom {
                    source,
                    local: arrived,
                });' '                let resp_from = source.map(|_| RespFrom {
                    source: state.initiator.target(),
                    local: arrived,
                });'
mutate "the RESP's source is reported without its port" $E '                let resp_from = source.map(|source| RespFrom {
                    source,
                    local: arrived,
                });' '                let resp_from = source.map(|source| RespFrom {
                    source: Source { port: 0, ..source },
                    local: arrived,
                });'
mutate "the socket the RESP arrived on is not kept" $E '                    source,
                    local: arrived,
                });' '                    source,
                    local: arrived.and(None),
                });'
mutate "the socket named with one datagram is left for the next" $E '        let opened = self.datagram_in_place(p, datagram, source, now_ms, entropy, out);
        self.arrived = None;
        opened' '        let opened = self.datagram_in_place(p, datagram, source, now_ms, entropy, out);
        opened'
mutate "a session this machine answered carries the INIT's source" $E '                lanes: opened.biscuit.lanes,
                resp_from: None,' '                lanes: opened.biscuit.lanes,
                resp_from: Some(RespFrom {
                    source,
                    local: None,
                }),'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
