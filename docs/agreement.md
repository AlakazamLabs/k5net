# Agreement: the reference's vectors and the Rust code

Printed by `python3 -I scripts/agreement.py` (it reads files and runs nothing).

| Vector folder | Files | Same bytes as the reference's copy | No reference copy | Differs from it | Read by a Rust test | Only as fuzz seeds | Read by none |
|---|---|---|---|---|---|---|---|
| `spec/vectors/` | 69 | 64 | 1 | 4 | 66 | 3 | 0 |
| `spec/vectors/paths/` | 11 | 10 | 0 | 1 | 11 | 0 | 0 |
| `vectors/control/` | 1 | 1 | 0 | 0 | 0 | 0 | 1 |
| `vectors/control/ref/mldsa-edge/` | 2 | 2 | 0 | 0 | 2 | 0 | 0 |
| `vectors/control/ref/node/` | 62 | 62 | 0 | 0 | 58 | 0 | 4 |
| `vectors/control/ref/spec-led/` | 9 | 9 | 0 | 0 | 6 | 0 | 3 |
| `vectors/control/ref/tier1/` | 9 | 9 | 0 | 0 | 9 | 0 | 0 |
| `vectors/control/ref/tier1-neg/` | 16 | 16 | 0 | 0 | 14 | 0 | 2 |
| `vectors/control/ref/tier2-kb/` | 28 | 28 | 0 | 0 | 28 | 0 | 0 |
| `vectors/control/ref/tier2-kc/` | 1 | 1 | 0 | 0 | 1 | 0 | 0 |
| `vectors/control/ref/tier2-ks/` | 2 | 2 | 0 | 0 | 2 | 0 | 0 |
| `vectors/control/spec-led/` | 6 | 6 | 0 | 0 | 3 | 0 | 3 |
| `vectors/control/tier1/` | 25 | 25 | 0 | 0 | 23 | 0 | 2 |
| `vectors/control/tier2/` | 167 | 167 | 0 | 0 | 167 | 0 | 0 |
| `vectors/policy/` | 44 | 44 | 0 | 0 | 44 | 0 | 0 |
| `vectors/policy/ref/` | 1 | 0 | 1 | 0 | 1 | 0 | 0 |
| all | 453 | 446 | 2 | 5 | 435 | 3 | 15 |

## Read by no Rust test or fuzz target

Each is a file no Rust code opens; a row may still have a Rust test that builds its objects itself (the per-file table names none for it).

- `vectors/control/inputs.json`
- `vectors/control/ref/node/node-held-heads.json`
- `vectors/control/ref/node/node-hub-heartbeat.json`
- `vectors/control/ref/node/node-hubs-hold-sessions.json`
- `vectors/control/ref/node/node-return-path.json`
- `vectors/control/ref/spec-led/sl-cn23.json`
- `vectors/control/ref/spec-led/sl-cn33.json`
- `vectors/control/ref/spec-led/sl-cn97.json`
- `vectors/control/ref/tier1-neg/neg-cn31.json`
- `vectors/control/ref/tier1-neg/neg-cn32.json`
- `vectors/control/spec-led/sl-cn23.json`
- `vectors/control/spec-led/sl-cn33.json`
- `vectors/control/spec-led/sl-cn97.json`
- `vectors/control/tier1/neg-cn31.json`
- `vectors/control/tier1/neg-cn32.json`

## Different from the reference's copy

- `spec/vectors/n-negatives.json`
- `spec/vectors/n57-suspended-at-hub.json`
- `spec/vectors/n75-door-member.json`
- `spec/vectors/n77-n79-door-and-members.json`
- `spec/vectors/paths/pn63-the-door.json`

## Which Rust files read each vector file

| Vector file | Read by |
|---|---|
| `spec/vectors/cn201-asks-behind-the-door.json` | `crates/k5-node/tests/held.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/k5p-audit82-group-c.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n-negatives.json` | `crates/k5-p/tests/common/mod.rs`, `crates/k5-p/tests/endpoint.rs`, `crates/k5-p/tests/gate.rs`, `crates/k5-p/tests/lane.rs`, `crates/k5-p/tests/negatives.rs`, `crates/k5-p/tests/small_path.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n-rotation-24h.json` | `crates/k5-p/tests/clocked.rs`, `crates/k5-p/tests/rotation.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n-scenarios.json` | `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n100-rotation-crosses-contact.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n101-restricted-only-session.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n103-behind-on-the-roster.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n34a-n42-n43-n44-clocked.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n34d-n34b-n47-n49-dead-session.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n45-n46-first-contact.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n50-long-cut.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n56-previous-sessions.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n57-suspended-at-hub.json` | `crates/k5-node/tests/node.rs`, `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n58-cookie-after-restart.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n59-dead-current-session.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n60-restricted-after.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n61-ended-invite.json` | `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n62-join-session-frames.json` | `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n63-load-rule.json` | `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n65-n66-join-sessions.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n67-index-in-use.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n68-previous-limit.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n69-n70-promotion.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n75-door-member.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n76-promotion-pair-key.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n77-n79-door-and-members.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n80-n81-control-session.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n82-hub-suspended-invite.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n85-dead-once.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n86-peer-control-only.json` | `fuzz/src/corpus.rs` |
| `spec/vectors/n87-age-from-keys.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n88-give-up-after-run.json` | `fuzz/src/corpus.rs` |
| `spec/vectors/n89-counts-from-established.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n90-which-suite.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n91-responder-suites.json` | `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n92-joiner-suites.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n93-overtaken-handshake.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n94-n97-keep-previous.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n98-rotated-initiator.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/n99-five-seconds.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/paths/pn52-promotion.json` | `crates/k5-net-path/tests/promotion.rs`, `crates/k5-net/tests/relay.rs` |
| `spec/vectors/paths/pn53-hint-suspension.json` | `crates/k5-net/tests/relay.rs` |
| `spec/vectors/paths/pn54-hint-own-suspension.json` | `crates/k5-net/tests/relay.rs` |
| `spec/vectors/paths/pn55-ip-lease-out.json` | `crates/k5-net/tests/relay.rs` |
| `spec/vectors/paths/pn57-busy-member-learns-its-address.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn58-request-with-the-handshake.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn59-relaying-starts-again.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn60-another-ip.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn61-two-hubs-another-ip.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn62-measured-at-once-and-the-ceiling.json` | `crates/k5-net-path/tests/rebind_records.rs` |
| `spec/vectors/paths/pn63-the-door.json` | `crates/k5-net-path/tests/door.rs` |
| `spec/vectors/relay-audit-rows.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-14.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-18.json` | `crates/k5-net-relay/tests/vectors.rs`, `crates/k5-net/tests/relay.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-19.json` | `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-20.json` | `crates/k5-net/tests/relay.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-21.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-22.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-draft-27.json` | `crates/k5-net-path/tests/rebind_records.rs`, `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-en-clocked.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-en-stepped.json` | `crates/k5-net-path/tests/rebind_records.rs`, `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-ev.json` | `crates/k5-net-relay/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-group-c.json` | `crates/k5-net-relay/tests/vectors.rs`, `crates/k5-net/tests/recovery.rs`, `crates/k5-net/tests/relay.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/relay-step4.json` | `crates/k5-p/tests/clocked.rs`, `crates/k5-p/tests/endpoint.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v01-restricted.json` | `crates/k5-p/tests/clocked.rs`, `crates/k5-p/tests/control.rs`, `crates/k5-p/tests/endpoint.rs`, `crates/k5-p/tests/exchange.rs`, `crates/k5-p/tests/handles.rs`, `crates/k5-p/tests/negatives.rs`, `crates/k5-p/tests/pairkey.rs`, `crates/k5-p/tests/rotation.rs`, `crates/k5-p/tests/small_path.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v02-pair-key-named.json` | `crates/k5-p/tests/lane.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v03-v14-join.json` | `crates/k5-p/tests/clocked.rs`, `crates/k5-p/tests/endpoint.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v04-v05-cookie.json` | `crates/k5-p/tests/clocked.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v06-v18-fragments.json` | `crates/k5-p/tests/small_path.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v07-v15-biscuit.json` | `crates/k5-p/tests/pairkey.rs`, `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v08-pair-key.json` | `crates/k5-p/tests/exchange.rs`, `crates/k5-p/tests/pairkey.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v09-pk3-lost.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v10-key-update.json` | `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v11-control-segments.json` | `crates/k5-p/tests/control.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v12-simultaneous.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v13-rotation.json` | `crates/k5-p/tests/vectors.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v16-stale-pk3.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v16b-stale-pk3-machines.json` | `crates/k5-p/tests/exchange.rs`, `fuzz/src/corpus.rs` |
| `spec/vectors/v17-pk-ack.json` | `crates/k5-p/tests/clocked.rs`, `fuzz/src/corpus.rs` |
| `vectors/control/inputs.json` | **none** |
| `vectors/control/ref/mldsa-edge/hint-noncanonical.json` | `crates/k5-control/tests/edge.rs` |
| `vectors/control/ref/mldsa-edge/z-bound.json` | `crates/k5-control/tests/edge.rs` |
| `vectors/control/ref/node/audit78-group-a.json` | `crates/k5-control/tests/group_a.rs`, `crates/k5-node/tests/group_a.rs`, `crates/k5-roster/tests/group_a.rs`, `crates/k5-signer/tests/base_epoch.rs`, `crates/k5-signer/tests/group_a.rs`, `crates/k5-signer/tests/standby.rs` |
| `vectors/control/ref/node/cn136-site-cut.json` | `crates/k5-node/tests/network.rs` |
| `vectors/control/ref/node/cn138-lost-record.json` | `crates/k5-node/tests/timecases.rs` |
| `vectors/control/ref/node/node-binding-answer-without-entry.json` | `crates/k5-node/tests/bindrec.rs` |
| `vectors/control/ref/node/node-binding-given-up-on-a-word.json` | `crates/k5-node/tests/bindrec.rs` |
| `vectors/control/ref/node/node-binding-limits-follow-the-machine.json` | `crates/k5-signer/tests/ks.rs` |
| `vectors/control/ref/node/node-binding-refused.json` | `crates/k5-node/tests/bindrec.rs` |
| `vectors/control/ref/node/node-catch-up.json` | `crates/k5-node/tests/records.rs` |
| `vectors/control/ref/node/node-device-key-replaced.json` | `crates/k5-node/tests/devicerec.rs` |
| `vectors/control/ref/node/node-door-back.json` | `crates/k5-node/tests/doorback.rs` |
| `vectors/control/ref/node/node-door-notices.json` | `crates/k5-node/tests/doorback.rs` |
| `vectors/control/ref/node/node-enrol-fingerprint.json` | `crates/k5-net/tests/enrol_vectors.rs` |
| `vectors/control/ref/node/node-fetch-300k.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-fetch-big.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-fetch.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-fork.json` | `crates/k5-node/tests/records.rs` |
| `vectors/control/ref/node/node-frozen-restart.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-heartbeat-before-entry.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-heartbeat-second-slot.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-held-clocked.json` | `crates/k5-node/tests/held.rs` |
| `vectors/control/ref/node/node-held-heads.json` | **none** |
| `vectors/control/ref/node/node-hub-heartbeat.json` | **none** |
| `vectors/control/ref/node/node-hub-push.json` | `crates/k5-node/tests/pushrec.rs` |
| `vectors/control/ref/node/node-hubs-hold-sessions.json` | **none** |
| `vectors/control/ref/node/node-invite-answer-after-withdrawal.json` | `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/node/node-invite-late-answer.json` | `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/node/node-invite-repeat.json` | `crates/k5-node/tests/invites.rs`, `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/node/node-invite-withdraw.json` | `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/node/node-join-past-done.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-join-silent.json` | `crates/k5-net/tests/join.rs`, `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-join-unanswered.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-join.json` | `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-makers.json` | `crates/k5-node/tests/hub.rs`, `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/node/node-not-in-its-roster.json` | `crates/k5-node/tests/removed.rs` |
| `vectors/control/ref/node/node-notice.json` | `crates/k5-node/tests/noterec.rs` |
| `vectors/control/ref/node/node-objection-reroot.json` | `crates/k5-node/tests/objrec.rs` |
| `vectors/control/ref/node/node-own-suspension.json` | `crates/k5-node/tests/doorback.rs` |
| `vectors/control/ref/node/node-pair-lease.json` | `crates/k5-node/tests/leaserec.rs` |
| `vectors/control/ref/node/node-pass-crash-loop.json` | `crates/k5-node/tests/passrec.rs` |
| `vectors/control/ref/node/node-pass-holder-side.json` | `crates/k5-node/tests/passrec.rs` |
| `vectors/control/ref/node/node-pass-holder.json` | `crates/k5-node/tests/holderrec.rs` |
| `vectors/control/ref/node/node-pass-waits.json` | `crates/k5-node/tests/group_a.rs` |
| `vectors/control/ref/node/node-pass.json` | `crates/k5-node/tests/noterec.rs` |
| `vectors/control/ref/node/node-removed-is-sent-it-first.json` | `crates/k5-node/tests/sentfirst.rs` |
| `vectors/control/ref/node/node-reroot-below-shown.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-resends.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/node/node-return-path.json` | **none** |
| `vectors/control/ref/node/node-rotation-withdrawn.json` | `crates/k5-node/tests/bindrec.rs` |
| `vectors/control/ref/node/node-signer-first-start.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-signer-fork.json` | `crates/k5-node/tests/sigrec.rs` |
| `vectors/control/ref/node/node-signer-head-named-newer.json` | `crates/k5-node/tests/sigend.rs` |
| `vectors/control/ref/node/node-signer-held-reroot-applied-first.json` | `crates/k5-node/tests/sigend.rs` |
| `vectors/control/ref/node/node-signer-restart.json` | `crates/k5-node/tests/sigrec.rs` |
| `vectors/control/ref/node/node-signer-takes-new-key.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-signer-time.json` | `crates/k5-node/tests/sigrec.rs` |
| `vectors/control/ref/node/node-signer-window-after-catch-up.json` | `crates/k5-node/tests/sigend.rs` |
| `vectors/control/ref/node/node-signer-window.json` | `crates/k5-node/tests/sigrec.rs` |
| `vectors/control/ref/node/node-slept-a-day.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-submission.json` | `crates/k5-node/tests/subrec.rs` |
| `vectors/control/ref/node/node-switch-old-signer.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-tool-label.json` | `crates/k5-node/tests/keptrec.rs` |
| `vectors/control/ref/node/node-walk-at-the-entry.json` | `crates/k5-node/tests/walkentry.rs` |
| `vectors/control/ref/spec-led/sl-cn15.json` | `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/ref/spec-led/sl-cn156.json` | `crates/k5-control/tests/objects.rs` |
| `vectors/control/ref/spec-led/sl-cn157.json` | `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/spec-led/sl-cn16.json` | `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs` |
| `vectors/control/ref/spec-led/sl-cn160.json` | `crates/k5-node/tests/big.rs` |
| `vectors/control/ref/spec-led/sl-cn22.json` | `crates/k5-control/tests/objects.rs` |
| `vectors/control/ref/spec-led/sl-cn23.json` | **none** |
| `vectors/control/ref/spec-led/sl-cn33.json` | **none** |
| `vectors/control/ref/spec-led/sl-cn97.json` | **none** |
| `vectors/control/ref/tier1-neg/neg-cn1.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn104.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn105.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn106.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn107.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn108.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn109.json` | `crates/k5-control/tests/apply.rs` |
| `vectors/control/ref/tier1-neg/neg-cn110.json` | `crates/k5-control/tests/apply.rs` |
| `vectors/control/ref/tier1-neg/neg-cn31.json` | **none** |
| `vectors/control/ref/tier1-neg/neg-cn32.json` | **none** |
| `vectors/control/ref/tier1-neg/neg-cn4.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn58.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn64.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn75.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn8.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1-neg/neg-cn98.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/ref/tier1/cv1.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/cross.rs`, `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/group_a.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-control/tests/sig.rs`, `crates/k5-control/tests/state.rs`, `crates/k5-control/tests/veto.rs`, `crates/k5-enclave/tests/enclave.rs`, `crates/k5-net/tests/join.rs`, `crates/k5-net/tests/real_node.rs`, `crates/k5-net/tests/recovery.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-node/tests/keptrec.rs`, `crates/k5-roster/tests/judge/mod.rs`, `crates/k5-roster/tests/ka.rs`, `crates/k5-roster/tests/tier1.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/ref/tier1/cv10.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv11.json` | `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/frames.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-roster/tests/fetch.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv17.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv2.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/group_a.rs`, `crates/k5-control/tests/negative.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-control/tests/state.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-node/tests/keptrec.rs`, `crates/k5-roster/tests/judge/mod.rs`, `crates/k5-roster/tests/ka.rs`, `crates/k5-roster/tests/tier1.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/ref/tier1/cv4.json` | `crates/k5-control/tests/objects.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv6.json` | `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-net/tests/real_node.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv7.json` | `crates/k5-control/tests/objects.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/ref/tier1/cv8-invite.json` | `crates/k5-control/tests/join_drift.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-01.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-02.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-03.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-04.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-05.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-06.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-07.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-08.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-09.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-10.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-11.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-12.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-13.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-14.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-15.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-16.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-17.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-18.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-19.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-20.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-21.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-22.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-23.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-24.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-25.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-26.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-27.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kb/t2-kb-28.json` | `crates/k5-roster/tests/kb.rs`, `crates/k5-net/tests/reroot_vectors.rs` |
| `vectors/control/ref/tier2-kc/t2-kc-21.json` | `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/ref/tier2-ks/t2-ks-08.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/ref/tier2-ks/t2-ks-09.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/spec-led/sl-cn15.json` | `crates/k5-node/tests/join_ref.rs` |
| `vectors/control/spec-led/sl-cn16.json` | `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs` |
| `vectors/control/spec-led/sl-cn22.json` | `crates/k5-control/tests/objects.rs` |
| `vectors/control/spec-led/sl-cn23.json` | **none** |
| `vectors/control/spec-led/sl-cn33.json` | **none** |
| `vectors/control/spec-led/sl-cn97.json` | **none** |
| `vectors/control/tier1/cv1.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/cross.rs`, `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/group_a.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-control/tests/sig.rs`, `crates/k5-control/tests/state.rs`, `crates/k5-control/tests/veto.rs`, `crates/k5-enclave/tests/enclave.rs`, `crates/k5-net/tests/join.rs`, `crates/k5-net/tests/real_node.rs`, `crates/k5-net/tests/recovery.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-node/tests/keptrec.rs`, `crates/k5-roster/tests/judge/mod.rs`, `crates/k5-roster/tests/ka.rs`, `crates/k5-roster/tests/tier1.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/tier1/cv10.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv11.json` | `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/frames.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-roster/tests/fetch.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv17.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv2.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/entry.rs`, `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/group_a.rs`, `crates/k5-control/tests/negative.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-control/tests/state.rs`, `crates/k5-net/tests/reroot_vectors.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-node/tests/keptrec.rs`, `crates/k5-roster/tests/judge/mod.rs`, `crates/k5-roster/tests/ka.rs`, `crates/k5-roster/tests/tier1.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/tier1/cv4.json` | `crates/k5-control/tests/objects.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv6.json` | `crates/k5-control/tests/file.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-net/tests/real_node.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv7.json` | `crates/k5-control/tests/objects.rs`, `crates/k5-roster/tests/tier1.rs` |
| `vectors/control/tier1/cv8-invite.json` | `crates/k5-control/tests/join_drift.rs`, `crates/k5-control/tests/objects.rs`, `crates/k5-node/tests/big.rs`, `crates/k5-node/tests/join_ref.rs`, `crates/k5-node/tests/joiner.rs`, `crates/k5-signer/tests/invite.rs` |
| `vectors/control/tier1/neg-cn1.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn104.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn105.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn106.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn107.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn108.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn109.json` | `crates/k5-control/tests/apply.rs` |
| `vectors/control/tier1/neg-cn110.json` | `crates/k5-control/tests/apply.rs` |
| `vectors/control/tier1/neg-cn31.json` | **none** |
| `vectors/control/tier1/neg-cn32.json` | **none** |
| `vectors/control/tier1/neg-cn4.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn58.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn64.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn75.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn8.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier1/neg-cn98.json` | `crates/k5-control/tests/negative.rs` |
| `vectors/control/tier2/t2-ka-01.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-02.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-03.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-04.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-05.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-06.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-07.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-08.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-09.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-10.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-11.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-12.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-13.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-14.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-15.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-16.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-17.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-18.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-ka-19.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/ka.rs` |
| `vectors/control/tier2/t2-kb-01.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-02.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-03.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-04.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-05.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-06.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-07.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-08.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-09.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-10.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-11.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-12.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-13.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-14.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-15.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-16.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-17.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-18.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-19.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-20.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-21.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-22.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-23.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-24.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-25.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-26.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-27.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kb-28.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kb.rs` |
| `vectors/control/tier2/t2-kc-01.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-02.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-03.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-04.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-05.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-06.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-07.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-08.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-09.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-10.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-11.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-12.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-13.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-14.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-15.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-16.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-17.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-18.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-19.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-20.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-21.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-22.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-23.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-24.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kc-25.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-node/tests/timecases.rs`, `crates/k5-roster/tests/kc.rs` |
| `vectors/control/tier2/t2-kd-01.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-02.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-03.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-04.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-05.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-06.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-07.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-08.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-09.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-10.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-11.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-12.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-13.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-14.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-15.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-16.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-17.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-18.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-19.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-20.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-21.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-22.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-23.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-24.json` | `crates/k5-node/tests/holderrec.rs`, `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-25.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-26.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-27.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-28.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-29.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-30.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-31.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-32.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-33.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-34.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-35.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-36.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-37.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-38.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-39.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-40.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-41.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-42.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-43.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-44.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-45.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-46.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-47.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-48.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-49.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-50.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-51.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-52.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kd-53.json` | `crates/k5-node/tests/kd_node.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-roster/tests/kd.rs` |
| `vectors/control/tier2/t2-kh-01.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-02.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-03.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-04.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-05.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-06.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-07.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-08.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-09.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-10.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-11.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-12.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-13.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-14.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-15.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-16.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-17.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-18.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-19.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-20.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-21.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-22.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-23.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-kh-24.json` | `crates/k5-node/tests/ksnode.rs` |
| `vectors/control/tier2/t2-ks-01.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-02.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-03.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-04.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-05.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-06.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-07.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-08.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-09.json` | `crates/k5-control/tests/veto.rs`, `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-10.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-11.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-12.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-13.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-14.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-15.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-16.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-17.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/control/tier2/t2-ks-18.json` | `crates/k5-node/tests/ksnode.rs`, `crates/k5-signer/tests/ks.rs` |
| `vectors/policy/an1.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an10.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an11.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an12.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an13.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an14.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an15.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an16.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an17.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an18.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an19.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an2.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an20.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an21.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an22.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an23.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an24.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an25.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an26.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an27.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an28.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an3.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an4.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an5.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an6.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an7.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an8.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/an9.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av1.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av10.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av11.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av2.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av3.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av4.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av5.json` | `crates/k5-control/tests/policy.rs`, `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av6.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av7.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av8.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/av9.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/ref/av5.json` | `crates/k5-control/tests/policy.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/s2-lease.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/s4-lifetimes.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/s6-record-fields.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/s6-rules-in-words.json` | `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs` |
| `vectors/policy/world.json` | `crates/k5-control/tests/apply.rs`, `crates/k5-control/tests/policy.rs`, `crates/k5-net/tests/policy_differential/main.rs`, `crates/k5-net/tests/policy_vectors/main.rs`, `crates/k5-node/tests/group_a.rs`, `crates/k5-roster/tests/group_a.rs`, `crates/k5-signer/tests/base_epoch.rs`, `crates/k5-signer/tests/group_a.rs`, `crates/k5-signer/tests/standby.rs` |

## Interop scenarios

18 scenario files in `tools/k5p-ref/interop/scenarios/`, 32 oracle transcripts in `tools/k5p-ref/interop/oracle/`. The gate's interop step runs every suite of every scenario with `k5-p`'s `interop_peer` as peer B and then as peer A, against the reference's peer, and compares each transcript that has an oracle byte for byte; it fails unless the counts of runs and of oracle matches equal these.

| Scenario | Suites |
|---|---|
| `S1.json` | 2 |
| `S10.json` | 1 |
| `S11.json` | 2 |
| `S12.json` | 2 |
| `S13.json` | 1 |
| `S14.json` | 2 |
| `S15.json` | 2 |
| `S16.json` | 2 |
| `S2.json` | 2 |
| `S3.json` | 2 |
| `S4.json` | 2 |
| `S4b.json` | 2 |
| `S5.json` | 2 |
| `S6.json` | 2 |
| `S7.json` | 2 |
| `S8.json` | 1 |
| `S9a.json` | 2 |
| `S9b.json` | 2 |
| all | 33 runs each way |
