# The daemon's half of the RESP's source (paths §1 cause 3): each
# mutation must make PN52 (a)'s daemon replay fail (`tests/relay.rs`,
# `pn52a_replays_the_reference_record`); unmutated it passes. Run from the repository
# root on a compute node (`bash scripts/mutate-resp-from.sh`). The job's git directory is
# read-only: the file is kept aside and put back. (k5-p's half has its own script,
# scripts/mutate-k5p-resp-from.sh.)
#   - the socket not named (the old entry, so no RESP's source comes back);
#   - the RESP's source not given to the path manager;
#   - given as it came, not as the address map names it (so it matches no INIT target).
set -o pipefail
. scripts/lib/mutations.sh
D=crates/k5-net/src/dataplane.rs
KEEP=$(mktemp -d)
mkdir -p "$KEEP/$(dirname "$D")" && cp "$D" "$KEEP/$D" || exit 9
restore() { cp "$KEEP/$D" "$D" || exit 9; }
run() {
  timeout 20m cargo test --locked -p k5-net --test relay -- pn52a_replays --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|panicked at" "$KEEP/out" | cut -c1-200 | head -8
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "the socket not named" "$D" '            let opened = self.ep.datagram_in_place_on(
                &self.p,
                rx.datagram_mut(i),
                source_of(real),
                k5p::endpoint::Local(local.0),' '            let opened = self.ep.datagram_in_place(
                &self.p,
                rx.datagram_mut(i),
                source_of(real),'
mutate "the RESP's source not given to the path manager" "$D" '                    if let Some((local, from)) = resp {' '                    if let Some((local, from)) = resp.filter(|_| false) {'
mutate "the RESP's source as it came, not the address map's" "$D" '                            .then(|| (LocalId(local.0), self.virt(real)))' '                            .then(|| (LocalId(local.0), real))'
restore
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
