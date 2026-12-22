# Job 85's mutations: one for each harm the test network's tools guard against. Each must
# make its tests fail; unmutated they pass. Run from the repository root on a compute
# node; each file is kept aside and put back.
#   bash crates/k5-net/tests/mutate-network-tools.sh      every mutation, then unmutated
#   bash crates/k5-net/tests/mutate-network-tools.sh 3    only mutation 3 (and unmutated)
set -o pipefail
. scripts/lib/mutations.sh
ONLY="${1:-}"
FILES=(crates/k5-net/src/tools/mod.rs crates/k5-net/src/tools/network.rs
       crates/k5-net/src/tools/approve.rs crates/k5-net/src/tools/invite.rs)
KEEP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
NET="-p k5-net --test network a_test_network_is_made_by_its_tools_and_a_machine_joins_it"
n=0
mutate() { # name file old new tests...
  n=$((n + 1))
  local name="$1" file="$2" old="$3" new="$4"; shift 4
  if [ -n "$ONLY" ] && [ "$ONLY" != "$n" ]; then return; fi
  restore
  mutation_apply "$name" "$file" "$old" "$new" || return 0
  echo "=== MUTATION $n: $name"
  diff "$KEEP/$file" "$file" | head -6
  mutation_begin "$name" every
  for t in "$@"; do
    # shellcheck disable=SC2086
    cargo test --locked $t -- --test-threads 1 >"$KEEP/out" 2>&1
    st=$?
    grep -E "^test .* (FAILED|ok)$|^test result|panicked at|^thread .* panicked|^  left|^ right|assertion" "$KEEP/out" | cut -c1-240
    echo "=== MUTATION $n: $name: [$t] test exit $st"
    mutation_saw "$st" "$KEEP/out"
  done
  mutation_end
}
mutate "entry 0 is accepted with too few approvals (the count is not judged)" \
  crates/k5-net/src/tools/network.rs '    if e.approvals.len() != tokens || !on_tokens' '    if !on_tokens' \
  "$NET"
mutate "an approval over another body is accepted on entry 0 (approvals not verified)" \
  crates/k5-net/src/tools/network.rs ' || !on_tokens || e.verify_approvals(p, &st.admin).is_err() {' ' || !on_tokens {' \
  "$NET"
mutate "the approver signs another body's digest than the one it shows" \
  crates/k5-net/src/tools/approve.rs '        approvals.push(Approval::Indexed(*i as u8, t.sign(digest)?));' '        approvals.push(Approval::Indexed(*i as u8, t.sign(entry_id)?));' \
  "$NET"
mutate "the issuer's tool approves another digest than the invite's" \
  crates/k5-net/src/tools/invite.rs '        Approver::File(t) => t.sign(&shown.digest)?,' '        Approver::File(t) => t.sign(&{
            let mut x = shown.digest;
            x[0] ^= 1;
            x
        })?,' \
  "$NET"
mutate "the key-file tools are usable outside the test network (no mark needed)" \
  crates/k5-net/src/tools/mod.rs '    let network = machine.log().network_id();
    match test_network_mark(&cfg.state_dir) {' '    let network = machine.log().network_id();
    if network != [1; 32] { return Ok(()); }
    match test_network_mark(&cfg.state_dir) {' \
  "$NET"
mutate "the signer starts with no record (lost), and the tool says nothing" \
  crates/k5-net/src/tools/network.rs '        w(
            FileId::SignerRecord,
            files::signer_record(p, &k5signer::Records::default()),
        )?;' '' \
  "$NET"
mutate "a second body at an approved position is signed (the note of control §5.1 is not read)" \
  crates/k5-net/src/tools/approve.rs '        && !again' '        && false' \
  "$NET"
mutate "more or fewer tokens than the change needs are used" \
  crates/k5-net/src/tools/approve.rs '    if indexed.len() != need {' '    if indexed.is_empty() {' \
  "$NET"
restore
echo "=== UNMUTATED"
for t in "$NET" "-p k5-net --lib tools" "-p k5-net-ctl"; do
  # shellcheck disable=SC2086
  cargo test --locked $t -- --test-threads 1 >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (FAILED|ok)$|^test result|panicked at" "$KEEP/out" | cut -c1-240
  echo "=== UNMUTATED: [$t] test exit $st"
  mutation_unmutated "UNMUTATED: [$t]" "$st" "$KEEP/out"
done
mutation_finish
