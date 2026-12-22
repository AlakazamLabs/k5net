# Each mutation of what a join session carries (K5P draft 61, N62) and of an invite's end
# (draft 60, N61) must make k5-p's tests fail; unmutated they pass.
set -o pipefail
. scripts/lib/mutations.sh
C=crates/k5-p/src/ctypes.rs
E=crates/k5-p/src/endpoint.rs
KEEP=$(mktemp -d)
cp "$C" "$KEEP/ctypes.rs" && cp "$E" "$KEEP/endpoint.rs" || exit 9
restore() { cp "$KEEP/ctypes.rs" "$C" && cp "$KEEP/endpoint.rs" "$E"; }
mutate() { # name file old new
  restore || exit 9
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  cargo test --locked -p k5-p --lib --test ctypes --test endpoint --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result" "$KEEP/out" | cut -c1-200
  echo "=== MUTATION: $1: test exit $st"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "a join frame goes either way" "$C" '                JoinWay::Up => from_joiner,' '                JoinWay::Up => true,'
mutate "a hub's frame goes either way" "$C" '                JoinWay::Down => !from_joiner,' '                JoinWay::Down => true,'
mutate "the roster frames do not wait for J_DONE" "$C" '            if after_done && carrier == Carrier::Join {' '            if false && after_done && carrier == Carrier::Join {'
mutate "a hub that sends J_DONE is not after it" "$E" '        if carrier == Carrier::Join && self.me.hub && message.ctype == ctypes::J_DONE {' '        if false && carrier == Carrier::Join && self.me.hub && message.ctype == ctypes::J_DONE {'
mutate "a joiner that is delivered J_DONE is not after it" "$E" '            && ctype == ctypes::J_DONE
            && let Some(meta) = state.metas.get_mut(&session)' '            && ctype == 0xFF
            && let Some(meta) = state.metas.get_mut(&session)'
mutate "HEARTBEAT from the joiner" "$C" '        0x12 | 0x13 | 0x26 => (JoinWay::Down, true),' '        0x12 | 0x26 => (JoinWay::Down, true),
        0x13 => (JoinWay::Either, true),'
mutate "an ended invite still answers" "$E" '                bound,
                over: false,
            }) if' '                bound,
                over: _,
            }) if'
restore || exit 9
echo "=== UNMUTATED"
cargo test --locked -p k5-p --lib --test ctypes --test endpoint --no-fail-fast >"$KEEP/out" 2>&1
st=$?
grep -E "^test .* FAILED$|^test n61|^test n62|^test a_join_session|^test result" "$KEEP/out" | cut -c1-200
echo "=== UNMUTATED: test exit $st"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
