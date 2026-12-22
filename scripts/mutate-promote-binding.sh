# A promotion the key file refuses (H3's open item b) in the daemon. When the node says
# this machine's binding is applied (`OwnBinding`) and the key file's write fails, the
# node's delete of its binding file in the same step is held back, so a stop leaves the
# file and the next start is told again; the promotion is tried again every 10 s, and
# the delete goes once it is done. Each mutation must make a test fail; unmutated they
# pass. The file is changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
R=crates/k5-net/src/node/run.rs
cp "$R" "$KEEP/run.rs" || exit 9
restore() { cp "$KEEP/run.rs" "$R" || exit 9; }
run_lib() {
  cargo test --locked -p k5-net --lib -- a_promotion_the_key_file >"$KEEP/out1" 2>&1
  st1=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out1" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out1") tests ok)"
  echo "=== $1: lib test exit $st1"
}
run_real() {
  cargo test --locked -p k5-net --test real_node --no-fail-fast -- a_promotion_the_key_file >"$KEEP/out2" 2>&1
  st2=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out2" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out2") tests ok)"
  echo "=== $1: real-node test exit $st2"
}
mutate() { # name file old new: the lib's tests
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run_lib "MUTATION: $1"
  mutation_verdict "$1" "$st1" "$KEEP/out1"
}
mutate_real() { # name file old new: the tests through the real node
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run_real "MUTATION: $1"
  mutation_verdict "$1" "$st2" "$KEEP/out2"
}
restore
run_lib UNMUTATED
mutation_unmutated "UNMUTATED, lib" "$st1" "$KEEP/out1"
run_real UNMUTATED
mutation_unmutated "UNMUTATED, real node" "$st2" "$KEEP/out2"
mutate "the node's delete of the binding file goes while a promotion is owed" $R '            } if self.promote_owed.is_some() => {' '            } if false && self.promote_owed.is_some() => {'
mutate_real "the real node's delete of the binding file goes while a promotion is owed" $R '            } if self.promote_owed.is_some() => {' '            } if false && self.promote_owed.is_some() => {'
mutate "an owed promotion is never tried again" $R '                && now >= o.again_ms' '                && now >= o.again_ms
                && false'
mutate_real "an owed promotion is never tried again, through the real node" $R '                && now >= o.again_ms' '                && now >= o.again_ms
                && false'
mutate "the held delete never goes once the promotion is done" $R '        if let Some(what) = self.promote_owed.take().and_then(|o| o.delete) {' '        if let Some(what) = self.promote_owed.take().and_then(|o| o.delete).filter(|_| false) {'
mutate "the promotion tried again is applied as at a start" $R '                self.promote(epoch, &s, at_start, now);' '                self.promote(epoch, &s, true || at_start, now);'
mutate "the alarm still says the next start does it" $R 'its binding file is kept; they are tried again every 10 s, and a start does it too' 'the next start does it'
restore
mutation_finish
