# K5P drafts 105 and 106 in k5-p: a machine that is behind the peer on the roster takes
# no part in a pair-key exchange (§8.4), and a responder knows it answered while behind by
# the biscuit's flags bit 3 (§4.4). Each mutation must make a test fail; unmutated they
# pass. The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
R=crates/k5-p/src/responder.rs
W=crates/k5-p/src/wire.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$R" "$KEEP/responder.rs" && cp "$W" "$KEEP/wire.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/responder.rs" "$R" && cp "$KEEP/wire.rs" "$W" || exit 9; }
D=n103_d_the_initiator_behind_as_o_drops_pk1_until_it_is_level
EE=n103_e_the_initiator_behind_as_r_starts_at_its_apply
F=n103_f_the_responder_behind_as_o_drops_pk1_until_it_is_level
G=n103_g_the_responder_behind_as_r_starts_at_its_apply
H=n103_h_a_false_epoch_from_outside_shuts_no_session_answered_level
C=n100_c_the_rotated_machine_begins_before_its_own_apply
run() {
  # The rule on the clock: two machines, no record.
  cargo test --locked -p k5-p --no-fail-fast --features test-hooks --test clocked -- --exact "$D" "$EE" "$F" "$G" "$H" "$C" >"$KEEP/out1" 2>&1
  st=$?
  # The bit in the biscuit's bytes.
  cargo test --locked -p k5-p --no-fail-fast --test wire -- --exact biscuit_plain_round_trip_and_checks >"$KEEP/out2" 2>&1
  st2=$?
  cat "$KEEP/out1" "$KEEP/out2" >"$KEEP/out"
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exits $st and $st2"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_begin "$1"
  mutation_saw "$st" "$KEEP/out1"
  mutation_saw "$st2" "$KEEP/out2"
  mutation_end
}
mutate "O is not gated: a machine behind on the roster answers a pair-key frame" $E '            .map(|m| (m.info, m.old_key || m.submitted || state.behind_in(m)))' '            .map(|m| (m.info, m.old_key || m.submitted))'
mutate "bit 3 is not set" $R '        let behind_on_roster = opened.payload1.roster_epoch > roster_epoch;' '        let behind_on_roster = false;'
mutate "the responder reads the epoch kept for the peer without bit 3" $E '                meta.answered_behind
                    && self
                        .last_init_epoch' '                true
                    && self
                        .last_init_epoch'
mutate "R behind on the roster starts an exchange" $E '            !meta.door && !self.behind && !meta.old_key && !meta.submitted && !self.behind_in(meta)' '            !meta.door && !self.behind && !meta.old_key && !meta.submitted'
mutate "the session never opens: the machine does not learn its own epoch" $E '            let before = shut(state);
            state.my_epoch = epoch;' '            let before = shut(state);
            let _ = epoch;'
mutate "R is not started in the step that brings it level" $E '                && let Machine::R(r) = &mut state.machine
            {
                r.start_now();
            }
        }
    }' '                && let Machine::R(r) = &mut state.machine
            {
                let _ = r;
            }
        }
    }'
mutate "the initiator reads no epoch from payload 2" $E '                        shown_epoch: done.payload2.roster_epoch,' '                        shown_epoch: 0,'
mutate "bit 3 is not written into the biscuit" $W '            | (u8::from(self.submitted_static) << 2)
            | (u8::from(self.behind_on_roster) << 3);' '            | (u8::from(self.submitted_static) << 2);'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED, first run" "$st" "$KEEP/out1"
mutation_unmutated "UNMUTATED, second run" "$st2" "$KEEP/out2"
mutation_finish
