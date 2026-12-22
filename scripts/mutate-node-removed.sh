# Control draft 139 in k5-node (§6.3 rule 6, CN198): a machine that holds a roster and is
# listed in it neither as a member nor as a hub admits no one, a hub included; a removed
# hub's invites are over; it says once that it is removed. Each mutation must make a
# test of crates/k5-node/tests/removed.rs, device.rs or devicerec.rs fail; unmutated
# they pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
V=crates/k5-node/src/node/device.rs
N=crates/k5-node/src/node.rs
cp "$V" "$KEEP/device.rs" && cp "$N" "$KEEP/node.rs" || exit 9
restore() { cp "$KEEP/device.rs" "$V" && cp "$KEEP/node.rs" "$N" || exit 9; }
run() {
  cargo test --locked -p k5-node --no-fail-fast --test removed --test device --test devicerec >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "CN198: a machine that is not in its roster goes on admitting" $N '                    _ if out_of_it => Admit::No,' ''
mutate "CN198: a machine whose own device key was replaced by its next key goes on admitting" $N '            !listed(&self.me)
        })' '            !listed(&self.me) && !self.next_me.is_some_and(|next| listed(&next))
        })'
mutate "CN198: a listed machine admits no one" $N '            !listed(&self.me)
        })' '            true
        })'
mutate "CN198 (c): a removed hub keeps the invites it holds" $N '        if self.out_of_its_roster() {
            for held in std::mem::take(&mut self.invites) {' '        if false {
            for held in std::mem::take(&mut self.invites) {'
mutate "CN198 (c): a removed hub holds a new invite" $N '        if self.role != Role::Hub || self.out_of_its_roster() {' '        if self.role != Role::Hub {'
mutate "CN198: it does not say that it is removed" $V '        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));' ''
mutate "CN198: it says that it is removed at every step" $V '        self.device_said = true;
        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));' '        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));'
mutate "CN198 (b): after the alarm of a key it does not hold it does not say that it is removed" $V '            )));
        }
        // Not in the roster it holds, by a removal or by such a replacement (or found so' '            )));
            self.device_said = true;
            return;
        }
        // Not in the roster it holds, by a removal or by such a replacement (or found so'
restore
mutation_finish
