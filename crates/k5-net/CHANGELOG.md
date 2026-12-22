# Changelog

Changes to `k5-net`, newest first. Breaking changes are listed first in each version.

## Unreleased

- **`k5net suspend` and `k5net reinstate`** (control §7; docs/lost-machine.md): one
  approval cuts a lost machine off, the signer down too (two for a hub or the signer's
  machine); two approvals and the signer let it back in. `k5net status`, its JSON and the
  app's status document show every suspension in force: the machine, the notice, the
  approval keys that signed it, how long ago it arrived and whom it was sent to. The app's
  document now says `suspended`, not `removed`, of a suspended member at a machine that is
  no hub. New library surface: `node::suspensions`, `tools::suspend`,
  `Prepared::notice`, `ControlNode::roster_machine` and `other_notices` (defaults given).

- **A promotion the key file refuses no longer loses its binding.** When the node says
  this machine's binding is applied (`OwnBinding`) and the key file's write of the new
  keys fails, the node deletes its binding file in the same step: the alarm said "the
  next start does it", but that start found no binding file, was never told again, and
  the keys the roster names stayed pending for good. Now the node's delete of the
  binding file is held back while the promotion is owed (one log line, `binding-kept`):
  the promotion is tried again every 10 s (`PROMOTE_AGAIN_MS`), and once it is done the
  delete goes; a stop before then leaves the binding file, and the next start is told
  again and promotes the keys. The alarm says so. No format, spec or interface change.
  `scripts/mutate-promote-binding.sh`.
- **Review H3: a rotation can no longer be held pending for good by next keys that no
  binding names.** `k5net rotate` writes the new keys to the key file before the node
  saves its binding, so a stop between the two left next keys with no binding: every
  later `rotate` was refused as pending, `rotate --cancel` was refused with no binding
  pending, and `rotate-days` never began one again. The same followed an erase whose
  write failed, which put the keys back. Now, at the node's `Ready` and at
  `rotate --cancel`, next keys are erased (one log line, `rotation-keys-unbound`, and no
  alarm) when the node read its binding file at its start and holds no binding, and the
  roster does not name them; keys the roster names are never erased. A failed erase
  leaves them out of what the daemon holds, so no rotation is pending, and the key file
  drops them at its next write; its alarm now says so, where it said they "are erased at
  the next write". No format, spec or interface change. `scripts/mutate-rotate-deadlock.sh`.
- **Policy §3.3 while the tunnel is up: the host's forwarding switches are read again
  every 30 s** (`Daemon::forwarding_tick`, `FORWARDING_EVERY_MS`, from the control
  socket's loop beside `keep_stopped_down`). What a look finds is `HostForwarding`: a
  switch turned on with no `allow-forwarding-host yes` is an alarm and doctor's
  `forwarding` line `fail`; on a host that allows it, the allowed alarm and `warn`;
  switches that can't be read, an alarm and `fail`. The alarm is in `status` too (text
  and `forwarding_alarm` in JSON), and clears when the switch goes back off. Each change
  is one log line (`host-forwards`, `host-forwards-not-allowed`,
  `host-forwarding-unreadable`, `host-forwarding-off`), never one per look. The tunnel
  stays up in every case: §3.1 drops every packet not addressed to this machine itself.
  `Daemon::forwarding_alarm` now gives the live alarm. Test:
  `tests/host_forwarding_live.rs`.

- **K5P draft 105 and control draft 144 (§9.2 step 8): a joiner's member session is
  restricted while it is behind.** This replaces what Interface v2.14 below says of
  `Effect::TryAsMember` ("its session is a normal one"). The joiner holds no roster, so
  it is behind the line's hub, and K5P runs no pair-key exchange in that session until
  it is level: the session is reported `Restricted`, never `ControlOnly`. The joiner asks
  for the log and takes it on that session; the normal session follows once the join is
  over (the joiner level, the exchange run, then a handshake), and on a hub session it
  too carries control frames only.
- **Control draft 145 (§2.4, §3.4): the exit after this machine's device-key replacement
  first sends what the lanes' outboxes hold,** waiting at most `HOLD_MS` (2 s). The
  sessions are erased and the peers forgotten at once, as before; only the process's end
  waits. A control frame still waiting for a path is not waited for. An ordinary stop
  (`SIGTERM`, an upgrade) does not drain.
- **Paths draft 27 (§9): a resend is told by its cause.** Before each of k5-p's ticks the
  data loop reads which handshakes' §9.1 resends the tick will send
  (`Endpoint::handshake_resends_due`), moves each to the next relayed path of its
  ranking and tells k5-p (`handshake_target_changed`), so the resend is built for that
  path, by its own cookie and `small_path` mark. Every other handshake datagram goes on
  the path of the transmission it belongs to: the INIT that answers a cookie reply stays
  on the cookie request's path however long the reply took. The 900 ms move and the 500
  ms window are gone; an attempt's ranking ends when k5-p gives it up.
- **Relay draft 26 (§6, EN42, EN43): the hub's shaper.** The link's bucket is one
  millisecond of `link-rate` deeper than its queue's bound, so a slow link keeps its rate
  while datagrams wait (it held an 8 Mbit/s link of 1,400-byte datagrams to 5.6 Mbit/s).
  The queue's floor is `max(figure + 10, 1322)` in place of 1,536. Each set's bucket is
  floored by its own figure, `max(relay-depth, figure + 10, 1322)`, not every set by the
  largest; `status` shows `relay-depth` raised with the largest value in use, "up to" it
  while the sets differ.
- **Paths draft 26 (§9, PN56): a handshake's INITs move through the relayed paths.**
  When a handshake starts, its relayed paths are ranked (Validated or Suspect first, then
  those through a hub with a live session, then any other; ties in the table's order),
  and the ranking is kept for its resends: the first INIT goes on the first path and each
  of K5P's resends on the next, wrapping round; the next attempt ranks anew. The CONF
  goes on the relayed path the RESP came through. Before this a pair relayed through two
  hubs sent every INIT on the first relayed path it held, and lost its session at
  `REJECT_AFTER` while one hub was down.
- **Relay drafts 24 and 25 (§5, §6, EN43): a set's bucket is never shallower than one
  datagram of the largest size the hub forwards**, whatever `relay-depth` says; the
  setting now takes 1 byte and up. A setting raised to its floor shows in `status` (text
  and JSON's `raised`) with its set and in-use values, and `doctor`'s "relay hub" warns.
- **Relay draft 23 (§6, EN42): the hub's link queue is never shorter than one datagram of
  the largest size it forwards**: the largest live set's
  figure and the envelope's 10 bytes, at least 1,536. A relayed path on jumbo legs now
  crosses a hub whose `link-rate` is below about 32 Mbit/s.
- **Relay §6 in the daemon's hub** (relay audit gaps 3, 4 and 5). Five settings reach the
  hub's limits: `relay-rate` and `relay-depth` (each set's bucket, 100 Mbit/s and 2 MB
  unless set), `relay-sets-per-peer` and `relay-sets` (1,024 and 65,536), and
  `link-rate` (1 Gbit/s). The hub's fair share runs in its data loop: a datagram that
  finds the link busy is queued, at most 1 ms of `link-rate` and never less than one
  datagram, and served in turn, step 7's ticket checked again
  at the send. `status` (text and JSON), `doctor` ("relay hub") and the metrics show the
  hub's sets with their forwarded and dropped counts by reason, failed source checks
  included, and the link's queued, sent and dropped counts.

- **Paths §1 cause 3 in the daemon**: the data loop names
  the socket each datagram arrived on (k5-p's `datagram_in_place_on`), and for a session
  it initiated gives the path manager the RESP's source (`Input::RespFrom`, from k5-p's
  `Event::Established { resp_from }`). A control-only session's table now holds the path
  to the address the RESP came from; PN52 (a) replayed through the loops.
- **Breaking: a machine record file carries `suites`.** `k5net network record` writes a
  `suites` line (control §3.3, draft 116: 3 with hardware AES, 2 without), and `network
  create` puts it in each hub's and member's record. A record file without the line is
  refused: remake it on that machine with this version of k5net.
- **The suite rule (K5P drafts 88 and 89; interface v2.16).** The setting `suite` and
  `preferred_suite()` are gone: a loop lists its own record's suites (`Settings.suites`,
  then the node's `OwnSuites`), each peer is given its record's list, a static peer
  this machine's, and the joiner its hub's at `J_NONCE` (`JoinHub`). A machine writes
  suite 1 into a record of its own only with hardware AES (`node::suites_written`). Two
  records with no suite in common: no INIT, a count (`no_suite_in_common`), the log
  event `no-suite-in-common`, and a line in `status` (`suite_in_common` in its JSON).
- **Job 93 items 5 and 7.** The pair's example policy (`dist/v0.1/pair-network.conf`: Z
  admits TCP 22 from M alone, M admits nothing) and its test through real data loops
  (`tests/policy.rs`). A new setting, **`signer-key sealed`** (`role signer` only): the
  signer key is read from systemd's credentials directory (`LoadCredentialEncrypted=`,
  the drop-in `k5net-signer-sealed.conf`), never from `keys/`, and `k5net run` refuses
  to start without it there or with its plaintext left. The
  signer host's read-only check, `dist/v0.1/signer-host-check.sh` (RUN-SHEET T0). New
  log event `signer-key`.
- **Job 93, the sealed key's follow-up**. **`k5net key --signer
  --sealed`** makes the signer key straight into its credential (`systemd-creds encrypt`
  on standard input), checked by opening it; new setting **`signer-credential`**.
  `network record` and `network cosign` open the credential. A signer whose key is a
  file starts only if the file and its folders pass the key file's rules (`sealed.rs`),
  and logs `signer-key-not-sealed` once. The host check prints the NOT-sealed WARN line
  and checks the key's folders (exit 3 on a refusal). The run sheet's T2 seals the key,
  T5c tries the credential on a second machine; T5b is gone.
- **Job 72f.** K5P draft 80 (N84) through three daemons: a session's kind follows the
  two leases (control-only only when both are out), never the paths. `Event::Promoted`
  no longer moves the peer's epoch: it moved at the control-only session's
  `Established`, and no lane can take a sending handle for the peer while both leases
  are out. The feature `dev-owed-events` (tests only; a release build refuses it, and
  `scripts/check.sh` runs its test) holds the tick after `set_member` and
  `set_suspended` (`Observer::hold_owed_events`), so a test sees `node_send` act on the
  events its output carries. The path manager's `tables_promoted` and `paths_promoted`
  count what a promotion takes into the pair table. `scripts/mutate-job72f.sh`.
  The promotion tests choose the pair's refresher (`Net::with_refresher`): with B the
  refresher, B holds no restricted session with A at the promotion, so the epoch's move
  at `Established` is the only one; with A the refresher, B holds a restricted session
  then, and the promotion erases it (K5P §8.5).

- **Breaking: job 92d.** `Paths::relay_up` and `Paths::relay_down_lane` are replaced by
  `Paths::relay_change` (one step: the lanes removed, then the new ones, `RelayLane`).
  Relay draft 19 (EN39): each lane is judged by its own two ids against the old path of
  the same lane number; a lane given another lane's ids gets a new path, and no path
  moves between lanes. Relay draft 20 and K5P draft 86 §4.8 (EN40): a relayed path
  removed (by `relay_change` or `relay_down`) forgets K5P's `small_path` mark for the
  name it sent under in that step (`Wire::SmallPath` with `false`, when that name is
  where the peer's handshakes go); the cookie for it is kept; a new path under the name
  handshakes go to has the mark only from its own size. k5-p is unchanged: it holds one
  cookie and one mark for a peer, and forgets both when the handshake target moves.

- **Job 92d.** Relay draft 18 in the data loop. EN37: on `Effect::Suspended` for this
  machine, `relay_recheck` puts the member's relay behind the door
  (`Member::set_behind`): every set at every hub is erased with its relayed paths, its
  wants and marks, and no relay frame is sent; the hub ends each set by its own `admit`.
  EN38: `relay_sync_paths` keeps a lane's relayed path, and its state, only if both its
  names (send and receive) are the set's, lane by lane: the set's other lanes keep
  theirs, and a lane the old set had not (a set of more lanes) gets a path;
  `Paths::relays` gives the receive name too. The test hook
  `Dataplane::drop_relayed_paths_for_test` is now behind the feature `dev-relay-hooks`,
  which a release build refuses (`compile_error!`); scripts/check.sh checks that and runs
  the test that uses it in a step of its own, and scripts/precheck.sh runs it for k5-net.

- **Job 92c.** An envelope whose `recv_id` the member holds but whose name the path table
  holds no relayed path for is dropped before k5-p and counted
  (`RelayCounts::member_no_path`), never judged as a direct packet. Relay draft 16 in
  `MemberSide`: `admitted` reads the working state the control plane gave (the last
  `Policy`'s members, their suspension, this machine's own `Effect::Suspended`), not
  the peers the data loop holds, so a `Forget` the rules caused keeps the marks;
  `relayed_lease` reads the path manager's lease. `Observer::relay_marks`. A test-only
  `Dataplane::drop_relayed_paths_for_test` (hidden).

- **Job 72.** Relay draft 12 at a member: the relayed lease running out erases every
  set naming the peer, with `RELAY_CLOSE` to its hub, in the step the control plane's
  `Admit` says so (`relay_recheck` asks `MemberView::relayed_ok`, lease included). The
  local addresses carry their interface's kind from the event socket (Paths §7.1:
  another tunnel's and a point-to-point link's addresses are no host candidates; a
  tunnel's no path's source): `Dataplane::network_changed_with_kinds`, `Dataplane::locals`.
  The hint is kept in the key file (Paths §9): `paths::Wire::Hint`,
  `Dataplane::take_changed_hints` and `hint_of`, `Observer::node_admit_hinted`; the key
  file is version 3 (`hint` lines; versions 1 and 2 are read and rewritten as 3, and an
  earlier daemon refuses a version 3 file). A panic on the TUN side under the shared lock
  is caught where the lock is held, the lane's batch and queues dropped and counted
  (`Stats::tx_panics`). The control and app sockets deliver their refusal
  before closing. No handshake is started for held data toward a member
  this machine holds no lease for: its session would be control-only (K5P §2) and stand
  in the way of the normal one (a gate run: a restart with a kept hint reached its
  peer before its node was re-armed). Policy §8's `s2-lease`, `s4-lifetimes` and
  `s6-rules-in-words` are read. `tests/soak_stack.rs.orig` removed.

- **Interface v2.14, the daemon's half.** `submit … --confirm ID --hub-guard` carries the
  console's second yes for a hub's binding inside `longest-absence` of another hub's
  (`Command::Submit`'s `hub_guard`; the node refuses it for any other body, and nothing
  is signed). Suspended members come in `Effect::Policy` (`PolicyMember::suspended`): the
  packet check and `may_talk` read them there alone (a suspended member has no role for
  `may_talk`), and a change to them takes effect at the next packet, the entries of a
  suspended member cut (policy §4.2); `Rules::with_suspended` is gone. `Effect::TryAsMember`
  (control §9.2 step 8): the joiner's hub, from the record `J_NONCE` gave, is admitted for
  handshakes with this machine's own keys, with no lease for data (its session is a normal
  one, which on a hub session carries control frames only), and given a standing want, so K5P §9.1's back-off paces the tries; `Forget` ends it, and the
  roster's `Admit` replaces it when the join succeeds (`Plane::try_as_member`; kept in the
  mirror; counted in `Counters::tries_as_member` and `NodeCounts::tries_as_member`).
- **The join line never on the command line**: `k5net join` reads it from a
  prompt that does not echo it, and `k5net join <file>` takes a file only its owner can
  read (the daemon refuses another); a `k5n1:` word as an argument is refused, saying
  how to give the line. `k5net join` ends, with the node's reason, when the join stops by
  itself.
- **`cosign-invite <file> <out-file>`:** the signer console's co-signed invite is written
  to a new file, as `export` and a decision's add entry are (checked before the signer is
  asked).
- **K5P §4.9 at a hub:** `InviteOver` while the invite's join session is
  up calls k5-p's `end_invite` (no new join handshake on it; the session stays;
  `NodeCounts::invites_ended_open`), and `remove_join` still comes at the session's end.
- A forgotten join principal is no longer dialled again by a new endpoint (the mirror's
  join goes with it).
- **Policy drafts 8 and 9's vectors** (k5p-ref `34ab955d`): AN11, AN12, AN17, AN18, AN20,
  AN24, AN25 and `world.json` remade, and `s6-record-fields.json` new, imported into
  `vectors/policy/`. The tests read every rule (a vector's named rules in place of R1 to
  R5) and every packet from the files, and hold every record to draft 9's §6: protocol
  and ports only for a packet that passed §3.1. **The engine:** a packet at a machine
  that is itself suspended is "not a member", unparsed (draft 9, §3); a record's fields
  come from `engine::UNREAD` before §3.1 or in it. `mutate.sh` gains "a vector's rules
  added to R1-R5" and "a record carries the ports of an unparsed packet".
  answered.

- **Breaking (the control socket):** `issue-invite <file>` and `join-decision` are
  replaced by `invite issue <invite-file> <code-file>`, `invite withdraw <invite>` and
  `invite decide <invite> <yes|no> [<file>]`; issue-invite's request now carries the
  invite and, in `arg`, the path of its code file (not the join key). See k5-net-ctl's
  changelog.
- **Joining through the daemon** (control §9.1, §9.2; interface v2.12, v2.13). After every
  start the control thread tells the node 32 fresh bytes of the system's generator
  (`ControlNode::seed`, never saved) and the public parts of the machine's own keys
  (`ControlNode::own_record`: the device key's from `keys/device-key`, `S` and `ekS` from
  the key file, suites 1 and 2, `node::SUITES`). `k5net join <line | file>` gives the node
  the line and shows the join's stage and the CHECK CODE as lines until the machine is a
  member or the join ends. `invite issue` reads the invite and the code file (its owner's
  alone) as root, derives the join key and the check key from the code, refuses a code
  that is not the invite's or an invite of another network, and tells the node the check
  key (`ControlNode::check_key`) before `IssueInvite`. `invite decide … yes` writes the
  add entry to a new file it names (checked before the hub is told; the state directory
  if it can't be written after). `invite withdraw` is `INVITE_END`. Tests: `tests/join.rs`
  (four whole daemons: an issuer and a joiner compare codes, a stand-in tool approves the
  add, the joiner becomes a member; a second invite withdrawn), and its refusals.
- **`longest-absence`** (new setting, seconds; control §3.4, interface v2.11): told to the
  node after every start (`ControlNode::set_longest_absence`); unset, the node keeps its
  own default (k5-signer's, 30 days).
- **One `may_talk`** (slice 7's Q1): `policy::Rules::may_talk` is `k5-control`'s
  `policy::may_talk`, and a member's relay asks §2's row (`k5-control`'s `policy::row`,
  `relay::may_hold`); the daemon's own copy is gone.
- **An echo reply from the end that opened its flow** (policy draft 6) is
  `CannotOpen` too: dropped and counted, with no refusal record and no answer, like a
  reply of no flow.
- **`doctor` shows the forwarding alarm** (policy §3.3): a `forwarding` line, "warn" with
  the alarm when `allow-forwarding-host yes` let the tunnel up on a host that forwards,
  "ok" when the switches were off at `up`.
- **Policy §8's vectors, read from the reference's files** (`vectors/policy/`, k5p-ref
  `2dac0ea1`, policy draft 7): `tests/policy_vectors/` judges every packet of AV1-AV11
  and AN1-AN28 with the daemon's engine, one test per vector, comparing the verdict, how
  it passed or why not, the refusal record, the answer, the counters and the entries;
  `tests/policy_vectors/mutate.sh` plants nine faults and names the vector that catches
  each.: what the files give in words, and AN18's record (ruled by
  policy draft 8: "not a member", never answered, which the AN18 test asserts).
- **"The peer may not talk"** (policy draft 7, §3.2 step 3 and §6): a refusal of step 3
  between two machines that `may_talk` keeps apart is recorded with that reason, not "no
  rule", and answered like it. New: `policy::engine::Why::MayNotTalk` and
  `Why::answered`; the data loop answers both reasons (`dataplane.rs`, the two checks).
- `policy::engine::Engine::check_by` says how a packet passed (`By`: a rule, the flow,
  an ICMP error, the fragment table); `Why::Fragment` carries why a later fragment was
  refused (no entry, below `hdr_end`, its flow gone); `FlowTable::step` says whether it
  made an entry or an opener (`Stepped`); `FlowTable::alive` lists the live entries.
- **The host must forward nothing from the tunnel** (`spec/k5net-policy-v1.md` §3.3, as
  the authors' ruling P5 says). `up` reads the host's IP forwarding switches
  (`k5net_io::forwarding`: `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` from
  procfs on Linux; `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding` by `sysctl` on
  macOS; read, never set) and refuses on a host that forwards, unless the configuration
  says `allow-forwarding-host yes` (new setting, default `no`): then the tunnel comes up
  with an alarm, logged (`host-forwards`) and kept (`Daemon::forwarding_alarm`). Switches
  that can't be read refuse `up`. The interface seam has `Device::forwarding` (a stand-in
  has no host: `None`). Tests: `tests/host_forwarding.rs`, `daemon::tests`,
  `config::tests`, and k5-net-io's `forwarding` tests (read-only on the real host).
- **What a hub enforces** (policy §5), tested through whole daemons
  (`tests/recovery.rs`): a hub refuses a pair its own rules don't connect (code 2) and
  deletes the pair's sets with `RELAY_CLOSE` to both when its rules stop connecting it; a
  member suspended or removed at the hubs loses its relayed paths at once. A hub puts no
  IP packet on its sessions (`tests/policy.rs`).
- **An echo reply that belongs to no flow** is dropped and counted only: no refusal
  record, no ICMP answer. `policy::flow::Refused::CannotOpen`
  and `policy::engine::Why::CannotOpen` are new. An echo request from the end that did
  not open the flow is still "no rule".
- `POLICY-AUDIT.md`: every rule of the policy spec (§1 to §6, §8's cases) against its
  test. New tests for an ICMP error going out, §6's counters by reason, the UDP and echo
  lives, and a suspended or forgotten peer's entries through the data loop.

- **The access rules on every packet** (`spec/k5net-policy-v1.md` §3; the readiness
  list's Y1). The data loop runs the policy engine on each packet it reads from the
  TUN for a peer, before it is sealed (the sender's check), and on each packet it opens
  from a session, before the TUN (the receiver's check, the one that protects), on
  Linux and macOS, for what the lanes' handles open and what the endpoint opens. A
  refused packet is dropped and counted (`Stats::policy_out_dropped`,
  `policy_in_dropped`; per peer and by reason in the engine), recorded in the refusal
  log, and for "no rule" answered with ICMP "administratively prohibited" at most 10
  times a second per peer: to the local sender through the TUN, or to the peer sealed
  on the session (§3.2). The rules are the node's `Policy`, with the peers its `Admit`
  says are suspended and those it forgot marked (§4.2: their entries go). Before the
  first `Policy` every packet is refused; a `dev-static-peers` build checks nothing
  until it is given one. `doctor` shows the rules that apply to this machine in words,
  what was refused and the last refusals (`Observer::policy_view`). Not built: §3.3 (the
  host's forwarding). Tests: `tests/policy.rs` (each kind of rule and each refusal a
  machine's own state can make, the receiver deciding, a rule removed under a running
  flow, a full table), `tests/real_node.rs` (the roster's one rule, TCP 22, through
  real nodes: UDP 443 never crosses), `tests/dataplane_alloc.rs` (the steady state with
  the rules allocates nothing), the whole-stack soak's `policy` invariant. The tests
  that carry UDP between members through real nodes give their roster a rule for it.
- **A member asks a hub for its pairs when its session with it comes up**:
  every peer it wants is asked for at that hub where it holds no set. Before, it asked
  only the hubs it had a normal session with when it first had data for the peer, so a
  hub that came up later held no set of the pair, and its restart caused no open
  (a gate run's EN29 and EN30). Test: `tests/recovery.rs`
  `a_hub_that_comes_up_after_the_pairs_data_is_asked_and_its_restart_noticed`; the
  hub-after-hub tests now wait for both hubs' sets before the restart.
- `dataplane::frame_owner`: which layer acts on a control frame, by `ctype` (P2:
  `PK_PING` is K5P's own, `INVITE_END` the node's), with a test of every range.
  k5-p's own table does not have `0x28`-`0x2C`.

- `tests/soak_stack.rs`: a change of the path a lane's data goes on that keeps its kind
  (another hub's relayed path, another direct path) is a disturbance of the pair, as a
  change of kind was (the 2-hour Linux soak judged unexplained a reorder of a
  relayed-only pair whose one end had moved to the other hub's path). Counted and shown
  in the `DIAG` lines. A failover copy (the path in use Suspect, another Validated)
  disturbs the pair too, and each judged reorder has the pair's path events of the 5 s
  before it printed (`PATHEVENTS`). The sampler and the rule are `tests/sampler`, tested
  by `tests/soak_sampler.rs`.

- **Relay draft 10 in the data loop**: a relayed path that was
  Validated since its grant and goes to Probing sends `RELAY_OPEN` in the step it does
  (the relay's timers run then, not at their next second), and, with this machine's own
  path to the hub not Validated, one open per hub is handed to K5P all the same.
  `Paths::relayed_probing` gives whether such a path worked. Tests: `tests/relay.rs`
  `a_hub_restart_is_noticed_at_once_by_a_relayed_path_that_worked` (EN15), and
  `tests/recovery.rs` EN29 (both heartbeats) and EN30.
- **A member always asks again for a hub it has no session with** (job 37):
  when a session with a hub is erased and none is left in any slot, the hub is given a
  standing want again (`Stats::hub_redials`), and a member's want for a hub is never
  withdrawn for being idle. Before, a member whose only session with a hub was a
  restricted one that ended at its `REJECT_AFTER` made no new one at all (its want had
  been withdrawn after 60 s with nothing held for the hub). Tests: `tests/recovery.rs`
  `a_member_restarts_without_its_pair_key_for_the_hub` and `…_that_refreshes`.

- **Interface v2.6, the daemon's half:** a `Join` session reaches the node with its
  `JoinFrom`: the static key K5P bound the invite to (`Endpoint::invite_bound_to`) and
  the address and port the CONF that made the session came from (IPv4 as
  `::ffff:a.b.c.d`); `None` for every other kind. `node::join_from`; `Inbox::session_up`
  takes the value (breaking for a caller of it); `NodeCounts::join_unbound` counts a
  hub's join session with none. `tests/real_node.rs`: a join through the real daemon.
- **Breaking: a pair's lane count comes from its two machines, never from the path**.
 Each machine offers and agrees to its own `lanes` in every
  handshake, so every normal session of a pair agrees the smaller of the two counts,
  whatever path the handshake was made over; it changes only when a machine's
  configuration does. Before, the count followed the path in use at the handshake (one
  lane while relayed or through a NAT), and the first renewal after a session made over
  the relayed path moved a lane's flows to another K5P lane, socket and receiving thread
  (a late block of one flow in the whole-stack soak). Gone with it: the `nat-lanes`
  setting (a configuration naming it is refused as an unknown setting),
  `Settings::nat_lanes`, `dataplane::lanes_for` and `MAX_NAT_LANES`. A machine behind a
  NAT keeps `lanes 1` (the default): each lane is one more NAT mapping.
  `tests/lane_count.rs`: a restart whose session is made while the pair's data is
  relayed, then its first renewal on the direct paths: 2 lanes throughout, at both ends,
  and no flow reordered. The whole-stack soak judges it (invariant `lanes`).
- The whole-stack soak judges the lane threads' allocations below 500 packets a second
  a flow by blocks a second (the worst 5 s window at most 500, the mean at most 300);
  the bound of 0.1 a packet applies at 500 a flow and above.

- **The whole stack, soaked** (`tests/soak_stack.rs`, run by name): two hubs, three
  members (two pairs direct, one relayed only), a test signer and a machine outside the
  roster, each a whole daemon with its real node, under a seeded schedule of member and
  hub restarts, signer silences, restarts while the signer is silent, and cuts of a
  direct path; the data soak's eight invariants as they apply to whole daemons, and three
  more: every pair carries data within 35 s of each event, no machine admits a peer the
  roster doesn't, and every node's life replays to the same effects. For it:
  `Observer::key_look` and `Observer::path_sizes`, and each lane's `Tables` in its
  `LaneSnap` (read at most once a second). The relay's re-open check allocates nothing.
- `tests/recovery.rs`: the hub-restart and power-cut scenarios assert 35 s, a guard
  against flakes; the target, 30 s, was met in every measured run (27.1 to 29.7 s).
- **A hub's restart, found:** the members' sessions with the hub are normal,
  their control frames are sealed and `DEAD_AFTER` fires; the restarted hub drops their
  INIT fragments, made under the old process's cookie, until that cookie is 120 s old
  (reproduced alone in `tests/q_net_22_repro.rs`, which asserts today's
  behaviour until the fix). The path layer now probes the hub's roster path at once on a
  new session (`k5-net-path`), so data follows the new session by relay §3's re-open
  (143 s after the restart, from 163 s); the immediate re-open after a dead session needs
  . `tests/recovery.rs` asserts 240 s for the hub restart and the power cut
  until that is fixed, then 30 s.
- **Relay §4 peer step 4 is k5-p's.** k5-p is given the peer a path set names and refuses
  any other principal's packet itself, before opening it; the daemon's own filter
  of what k5-p handed up, and its counter `RelayCounts::member_wrong_peer`, are gone
  (breaking for a reader of that field), and a debug build asserts that nothing k5-p hands
  up from a relayed path is another peer's. `status --all` shows k5-p's
  `relay_wrong_principal` (JSON `counters.relay_wrong_principal`; text
  `relay-wrong-principal`).
- **`tests/recovery.rs`: unattended recovery with whole daemons**: two hubs,
  two members and the signer's machine, each a `Daemon` with the real node, keys made on
  its own disk and a network born over them; a member's restart with the signer up, with
  it silent (rule 7), with it silent and a hub down (the stated limit, then the hub's
  return), a site's power cut (CN136), a lost record (CN138), and a hub's restart; each
  prints what brought the machine back and how long it took.
- **Breaking: the key files' form (interface v2.5).** `keys/device-key` and
  `keys/signer-key` are each 33 bytes, mode 0600: the version byte 1, then the 32-byte seed
  that makes both keys of the hybrid pair (control §1). A file of another length (job 27's
  32-byte form among them), another version byte or another mode is refused with a message
  that says what a key file is; for a `SignNow` the node is told `SignFailed`
  (`Unreadable(InvalidData)` or `Mode`) and nothing is lent. The key lent is the seed.
  `k5net key` makes the device key on the machine (from the system's generator, `O_EXCL`,
  never replaced) when the configuration has no static peers, then the key file with that
  key's `peer_id`; `k5net key --signer` makes the signer's key too and prints its public
  half (`node::run::make_signing_key`, `signing_public`).
- **Breaking: the real control plane.** The daemon's copies of the node's types are gone:
  `node` re-exports `k5-node`'s (interface v2.4), and `k5node::Node` is a `ControlNode`.
  `Input::Start` carries `me`, this machine's `peer_id` from its device key file
  (`node::run::device_peer_id`: the file's 32-byte seed makes the hybrid key pair, and
  k5-control's `state::peer_id` names it); `run::Settings::new` and
  `Daemon::with_control` take it, and `with_control` refuses a key file whose `peer_id` is
  another. A key that can't be lent for a `SignNow` is told to the node as
  `Input::SignFailed`. `k5net run` runs `k5-node` whenever `keys/device-key` exists (the key
  file is then made with, or must hold, that `peer_id`: `keyfile::load_or_create_as`);
  without one only a development build with static peers runs, with no control plane, and
  anything else refuses to start. `SessionKind::of` is now `node::session_kind`.
  `tests/real_node.rs`: a hub and two members with real nodes over the reference's entry 0;
  no data between the members until a heartbeat (the one the hub saved) leases them, and
  each node's recorded inputs replay to the same effects.
- **The packet policy's pieces** (`policy`, `spec/k5net-policy-v1.md` draft 4), not yet
  enforced on packets: rule matching and `may_talk` (§1), the form check as a total parser
  (§3.1), the flow table with its openers, lives, limits and re-check (§3.2, §4.1, §4.2),
  the fragment table (§4.3), the refusal log (§6), and an engine that orders them as §3
  does. The relay's `Policy` is now `policy::Rules`, built from `Effect::Policy`. Fuzz
  target 41 (`policy_form`).
- **The relay** (`relay`, `spec/k5p-relay-v1.md`): a hub forwards envelopes under the
  shared lock (§4 steps 1 to 6) and each lane checks a forwarded datagram's set again when
  it takes its outbox (step 7); the relay's frames go to and from k5-p; every `Admit`,
  `Forget` and `Policy` checks every set again in the same step (§7). A member opens path
  sets at its hubs for the peers it wants, makes one relayed path per granted lane in the
  path manager, wraps what goes on one in an envelope for the hub, and gives what comes in
  one to k5-p's relayed entry under its §5 name, so data on it is checked against the
  relayed lease. The hub's path manager now knows it is a hub (it dropped every member's
  candidate list on a restricted session before). `Plane::policy`: the rules reach the
  data loop and the mirror.
- **The service units** start at boot with no start limit (`StartLimitIntervalSec=0`)
  and read nothing of a user's; INSTALL says so, and a test reads both units.

- **The clock is K5P's continuous clock** (`clock`). Every time given to k5-p, the
  metrics and the status is milliseconds of `CLOCK_BOOTTIME` (Linux) or
  `mach_continuous_time` (macOS) since the process started, which count sleep;
  `std::time::Instant` (`CLOCK_MONOTONIC`, `CLOCK_UPTIME_RAW`) did not, so every k5-p
  timer stopped while a machine slept (K5P §5).
- **The control side for `k5-node`** (`node`): the `ControlNode` trait, the control
  thread (its inbox with bounded frames, the node's deadline, effects started in order, the
  mirror of k5-p effects for each new endpoint, a `SessionDown` for every session the
  daemon erases itself, the recording seam) and the disk thread (atomic writes, coalescing
  of superseded writes, `Append`, `Delete`, failures told once and never retried), tested
  with a fake node.
- **The data loop as the control plane's plane** (`Observer` implements
  `node::run::Plane`): `Send` through the endpoint to lane 0's outbox; `Admit` of a peer
  the loop has (k5-p's member with its suspension and lease, the path manager's admit and
  leases; a hub admitted after `Ready` is connected); `Forget` (k5-p, the path manager, the
  routes and the held packets at once; the peer's slot stays, dead, never reused);
  `Roster`, `Suspended`, invites; `Ready` connects every admitted hub. With an inbox
  attached (`Observer::set_node_inbox`) every session up and down and every control frame
  that is not the path manager's goes to the control thread; k5-p's pair-key alarms are
  counted (`Observer::node_counts`). Adding a peer from the roster, the daemon's own
  wiring and the control socket's version 2 are not built yet.
- **Data in on a kind of path whose lease is out is dropped** (control
  §6.3 rule 5): after it authenticates, counted (`data_no_lease`, in the status and the
  metrics), never delivered; control frames on the same path still are. The decision is
  the path manager's (`PathManager::data_in`); the lanes read each peer's lease bits
  without the lock.
- **Configuration:** `role member|hub|signer` (a hub's endpoint says so in its
  handshakes) and `path-ceiling N` (the lanes' slots for peers from the roster).
- The metrics endpoint counts each connection before it closes it, so a client that saw
  the close reads counters that include it (a race in
  `http::tests::the_server_answers_refuses_and_times_out`).
- The soak test: a burst of injected send errors ends after its count or 2 s of the
  clock; `--recovery-log N`; on macOS the resident memory is read again after
  `malloc_zone_pressure_relief` at the end, and reported with the start's.

- **Breaking (the key file): version 2, with the pair keys**.
  The key file keeps, after the static key's four lines,
  `pair <peer_id> current|previous <key>` lines. On every `Event::KeysChanged` the lanes
  take the peer's stored keys (`Dataplane::take_changed_keys`, from
  `Endpoint::stored_keys`) and the daemon writes the WHOLE file again, atomically
  (`keyfile::save`: `key.new` with mode 0600 and `O_EXCL`, a leftover removed first,
  `fsync`, rename, `fsync` of the directory); the static key's lines are copied through
  unchanged. At start-up each peer's store is made from its lines (`StoredKey::loaded`,
  `dataplane::stored_of`), so a restart costs one normal handshake (then K5P §8.4's
  refresh) rather than a restricted session, or a wait for the peer's old session to end.
  A version 1 file is read and rewritten as version 2 at start-up, and the lines of a peer
  no longer listed are removed then (`keyfile::KeyFile::keep_only`). A line that does not
  parse, or a second line for the same key, refuses the whole file.
- **One standing want per peer** (K5P §9.1, draft 41; Event B of the 2-hour soak). A
  packet held for a peer with no session gives the endpoint a want once
  (`Endpoint::connect`) if none stands, rather than asking again with every packet; the
  endpoint then starts each attempt itself when the back-off's wait ends, so a full hold
  needs no asking. A want is withdrawn after `WANT_IDLE_MS` (a minute) with nothing held
  for the peer (`Endpoint::withdraw_want`). `Stats::wants_given`, `wants_withdrawn`.
- **`k5net connect <peer>`**: one handshake started at once, not held by the back-off
  (`Endpoint::connect_by_hand`, K5P draft 40), unless one is under way; status shows the
  count per peer (`hand_given_starts`) and whether a want stands (`wants_session`).
- **What failed to send, by kind, and what the endpoint sent, by type**:
  `Stats::send_failed` is the sum of `send_failed_handshake` (no address for a handshake
  message), `send_failed_control` (a control frame not sealed, or that waited for a path
  in vain) and `send_failed_outbox` (a socket did not take a datagram); `out_init`,
  `out_resp`, `out_conf`, `out_cookie_request`, `out_cookie_reply` and `out_fragments`
  count the handshake messages the endpoint made. In `status --all`, the metrics and the
  soak's watch line.
- **The receiving side's stages** (`Stages::rx_lane_wait_ns`, `rx_aead_ns`,
  `rx_lane_hold_ns`, `rx_core_hold_ns`), for the open-side helpers decision; the loop
  bench prints them (`--timing`; `--rx-helpers N` gives the receiver its own helper
  count). The configuration's `timing on` turns stage timing on in the daemon, and
  `status --all --json` gives every stage as a `stage_*_ns` counter; `perf-host --timing`
  prints them per side.
- The soak test: `--keys-kept` (each machine keeps its pair keys in a key file, and a
  restart reads it again; no widening of the progress bound after a restart); the
  forwarders are pumped during the idle check.

- **The lanes that send share one lane's bound on their queues** (`Settings::bulk_share`,
  configuration `bulk-share`, on by default; `dataplane::SendShare`). With the TUN drained
  a lane kept up to its 512 slots waiting while its socket was full; under one bottleneck
  each of `n` lanes sending drains at about `1/n` of it, so a packet behind its lane's
  backlog waited about `n` times as long as with one lane. Lanes package 3 (2 Gbit/s): the
  echo, which is bulk by the design's rule (`k5-net-traffic`'s
  `an_echo_every_10_ms_is_bulk_and_every_20_ms_latency`), had a median of 3.3 ms with one
  lane sending, 5.5 with two and 7.7 with three, while lane 0's bulk queue held 165 to 193
  packets on average in each. Now, while its socket is full, a lane keeps at most
  `slots / n` (at least 64) waiting, dropping bulk from the head beyond it, and seals at
  most half of that a pass while the TUN has a backlog. One lane sending, or sockets that
  take everything, change nothing. `Stats::bulk_share_max`, `share_dropped`,
  `inner_udp`; `Dataplane::queued_packets`, `unsent`; status `--json` gains
  `lane_detail` (each lane's queues, batch backlog, waits and drops).

- **Held packets keep their place in their flow.** A peer's hold now keeps, with each
  packet, the lane that read it; a lane's packets wait behind its own held ones
  (`Stats::held_behind`), and only that lane sends them, first, as its next packet would
  go: the same K5P lane and route, from its own outbox, before anything it reads after
  (`Core::flush_lane`, at the start of each pass and locked section while its batch has
  nothing unsent). Before, the hold went out only on lane 0's route: when lane 1's own
  path came back first its next packets went at once, and what it held waited for lane
  0's path and then arrived after them (the 2-hour soaks: blocks of 32, up to 2 s late;
  `tests/lanes.rs`, `held_packets_go_first_when_their_lanes_path_comes_back_before_lane_0s`).
  A held packet the path now refuses as too big is dropped. `Stats::held_flushed`; the
  soak's `--watch-from` prints each machine's holds and paths. A packet held behind
  others with no session at all still asks for a handshake, as every packet that couldn't
  go did (K5P's back-off decides): K5P retries by itself only while a current session
  looks dead, and without this a flow that kept its lane's hold from emptying asked for
  none after the first (the 2-hour soak: pairs silent both ways for up to 219 s;
  `tests/dataplane.rs`, `a_flow_held_after_its_session_ended_starts_the_next_handshake`).
  The "too big" rule reads the size of the path the packet's own lane is on
  (`Paths::inner_max_on`), not lane 0's: lanes' paths confirm sizes of their own (§8),
  and a packet too big for its lane's path, held, was refused by its route and dropped
  from the hold with the rest of its flow (the 2-hour macOS soak: a flow silent 90 s on a
  live path). A held packet dropped as too big is counted (`Stats::held_too_big`; status
  `held_too_big`, metric `k5net_held_too_big_total`).

- A ledger and a mark clock of a session whose keys were erased are forgotten at once
  (`lanerec::Ledgers::forget`, `Clocks::forget`, on `Event::Erased`), not 200 s later:
  the soak test saw over 1,400 kept at once in a storm of short sessions (K5P).
- The soak test (`tests/soak.rs`): two or three machines of several lanes over in-memory
  TUNs and fault-injecting forwarders on loopback, a seeded schedule of events (flows,
  restarts, path cuts, MTU changes, network changes, loss, duplication, reordering and
  delay in bursts, send errors), invariants checked as it runs, and a minimizer for the
  schedule of a failure. `scripts/check.sh` runs it for two minutes.
- `Dataplane::table_sizes` (`dataplane::Tables`): the length of each table the loop keeps,
  the machine's and the lane's. `lanerec::Clocks::len`.
- Development only (`dev-static-peers`): `pathtrace`, the path manager's trace in the paths
  checker's format for its monitor (`Dataplane::record_paths`, `take_paths_trace`); and
  `Dataplane::inject_send_errors`, send errors made to order on a lane's sockets (the
  feature turns on k5-net-io's `inject`).

- Linux: the lanes that send share one socket's default send buffer
  (`dataplane::SendShare`, `Settings::send_share`, configuration `send-share`, on by
  default): each lane that read from its TUN in the last 200 ms has `1/n` of it (at least
  32 KB), so under a bottleneck with a queue of its own no more is queued there than with
  one lane. Lanes package 2 measured 15.7 ms at the 99th percentile with 4 lanes and 8
  streams under 2 Gbit/s, where perf round 2 had 3.98 ms with 1 lane. `Stats::send_shares`,
  `send_share_max`; `Dataplane::send_buffer`.

- **Breaking:** lane records by marks (paths draft 14, §7.3). `lanerec::Samplers` is
  `lanerec::Clocks`: every 50 ms each receiving lane of a normal session is marked
  (`Endpoint::mark`) and the mark's time kept; a `REPORT`'s lane record is the newest
  mark that is final or 250 ms old, with that mark's count (`Endpoint::marks`). A lane
  above about 33,000 packets a second now has a record in every report (PN48).
- The helper pool's `Helpers::run` takes `&mut self` (`k5net_io::lend`): `seal_split`
  takes `&mut Helpers`.

- **Breaking:** `Stats::lane_fallbacks` and the metric `k5net_lane_fallbacks_total` are
  gone: a session's lanes are what it agreed, so no lane is tried and refused. Each peer
  is offered `lanes_for` of the path data to it goes on (`Endpoint::set_lanes`).
- The data loop on lane handles (`k5p::handle`): each lane seals and opens through its own
  handles outside the shared lock, which now covers only routing and the path manager;
  the endpoint's timers run at least every 100 ms while handles are in use
  (`dataplane::TICK_MS`, `Stats::ticks`). Elephant splitting is real: `Settings::helpers`
  (configuration `helpers`, 0 to 3) gives each lane helper threads that seal most of an
  elephant's batches from blocks of counters. New counters `handle_sealed`,
  `handle_opened`, `handle_handed_back`, `split_batches`, `helper_sealed`, `blocks`,
  `blocks_max_out`, `burned`; metrics for the main ones. A receiving lane checks what
  its handles open (inner source, RFC 6040) on its own thread, and the path manager
  records each run of one path's packets at once (`Paths::received_ip`), so the shared
  lock is held a moment a batch. `Stages::lock_ns`: the data path's wait for that lock.
  The endpoint's next deadline is asked again only after the endpoint was called, or
  every 100 ms: asked each pass it read every receiving lane under that lane's lock,
  holding the shared lock while a lane finished its batch.

- Paths draft 10's lane records (`lanerec`): every transport packet a socket takes is
  marked by session, lane and counter (`TxBatch::is_sent` for the batch; the clear header
  of every datagram sent on its own); each `REPORT` this machine sends carries its lane
  records (`settled` 250 to 500 ms old, from samples of K5P's replay windows, and the
  `count` at or below it); the far side's are taken against what was put on the wire, and
  the interval's loss goes to the pacer of each lane that seals on that K5P lane, on the
  same path. Stale and impossible records are ignored and counted
  (`Stats::lane_records_*`, `lane_intervals*`, in `status --all --json` and the two-Mac
  helper's cost lines). **Pacing is on by default again**; the
  `status` JSON's pacer log loses `srtt_us` (an interval is by counter).

- Pacing is off by default: the evidence is logged, nothing held back, until the loss
  comparison is replaced; `dev-pacing on` paces on it, and `status` and `doctor`
  show the mode. The paced rate is twice the best delivery of the last 10 s.

- K5P draft 34: the first-contact wait is gone (`FIRST_CONTACT_DEFER_MS`,
  `Stats::first_contact_deferred`); both machines start a handshake at once and keep both
  restricted sessions until the normal one.

- `dev-pacing off|on|on:<ms>` (development builds only, for measurement): every lane's
  pacer set at run time. `status --all --json` shows each peer's pacer in full: its
  setting, counters (time on, credit earned, spent and lost at the bucket's edge, trains
  cut) and its last reports. A lane reads its wake socket after a wait that ended with
  nothing to do (`idle_wakes`): on macOS a wake's byte can reach the socket after the pass
  that took its flag (seen in a test). A send stopped by `ENOBUFS` is tried again in a
  millisecond rather than waited on for `POLLOUT`, which XNU may already report
  (`no_buffers`). The two-Mac helper's pacing plan (`two_mac pacing`).

- The data loop waits for a full socket to take more (`POLLOUT`) rather than spin on it,
  and leaves the TUN out of its wait while a read would find nothing to do; a pass that
  only finds the socket full again is not busy. A wake's byte now goes before its flag,
  so a lane never spins on an unread wake (seen at a whole core on the two-Mac test).
  New counters: `blocked_waits`, `zero_waits`, drops by kind (`latency_dropped`,
  `stale_dropped`, `head_dropped`), and in `status --all --json` the lane threads' CPU,
  the TUN's and the sockets' system calls, and more of the drop counters.

- The daemon (`k5net run`): a strict, line-based configuration file (`config`), the
  key made on first start, privileges narrowed before any thread starts (`privileges`:
  `CAP_NET_ADMIN` only on Linux; root kept on macOS), `SIGTERM`/`SIGINT` handled, the
  tunnel up at start and down at stop with everything checked gone (`daemon`).
- The local control socket (`control`): root only (mode 0600, a 0700 directory, the
  peer's user id from the kernel), one request a connection; `up`, `down`, `status
  [--all]`, `ping`, `doctor`, `trace`, each with `--json`, each error saying what to do;
  the commands that need the control plane refused as phase 3.
- `ping` goes through the tunnel (`tap`): the peer's daemon answers its echo, so the
  round trip is the tunnel's alone. `trace` shows packets from their clear headers only
  (`trace`): type, path, key phase, class, size.
- Structured logs to standard error (`log`), with a test that searches everything a run
  logs and prints for key material. Metrics (`metrics`, `http`): a Prometheus endpoint
  on localhost only, off by default, served by a minimal bounded HTTP/1.1 responder.
- The data loop: per-peer counters (bytes, packets, handshakes, key phases and updates),
  an `Observer` and a `Waker` for other threads, the trace ring. Steady state still
  allocates nothing, with metrics on too.
- Service units (`src/units/`): a sandboxed systemd unit and a LaunchDaemon plist;
  `INSTALL.md` says how to install and remove them by hand.

- The data loop runs the path manager (`paths::Paths`, one per machine): every IP
  packet goes by `route_ip` on a Validated path (held until one is), probes are sealed
  through `Endpoint::seal_probe` and sent where the path manager says, received probes and
  frames `0x30`-`0x37` go to it, control frames go by their session's table (waiting a
  moment for a path), DF and the inner size per packet from the path's confirmed size,
  K5P's `small_path` mark set and kept set. The senders (`k5-net-traffic`): latency ahead
  of bulk, the burst cap toward relayed paths, the pacer fed from reports, RFC 6040 ECN
  on seal and open. Network events (`watch_network`, `network_changed`), the mesh's
  routes (`install_routes`), socket set-up warnings logged. Steady state still allocates
  nothing.
- **Breaking:** `Peer` has `also` (more addresses); its `path_size` is the largest path
  the path manager may confirm. `Settings` has `mesh` and `traffic` and is no longer
  `Copy`. `Dataplane::set_path_size` is gone (the path manager owns sizes);
  `Dataplane::next_deadline` takes `now_ms`. The static peer file takes `also=`.
- First light v2 (`tests/first_light.rs`, `tests/first_light_macos.rs`): paths validated
  before data, the loop's routes, failover across two paths, the counters.
- The data loop runs on macOS too: `dataplane` over `k5_net_io::macos::Utun` and
  `macos::Udp`, behind a platform seam of one `use`. The first-light program for a Mac
  (`tests/first_light_macos.rs`, feature `host-tests`).
- **Breaking:** `dataplane::Settings` has `tun_mtu` (default 1500), and `Dataplane::new`
  refuses a TUN MTU larger than a lane's slot holds.
- `paths`: the path manager for the data loop's one peer, behind a `ProbeSealer`; the loop
  doesn't run it until K5P can seal a probe.
- The data loop of one lane (Linux, `dataplane`): TUN reads split and sealed by K5P into
  GSO trains; GRO receives opened, checked against the peer's inner addresses, coalesced
  and written; packets held while a first handshake runs; per-path "don't fragment".
- Inner packets too big for their path: ICMP "fragmentation needed" or "packet too big"
  at most 10 a second per peer, or IPv4 fragmentation (`inner`).
- The machine's key file, made on first start from the kernel's randomness, mode 0600
  (`keyfile`), and the protocol's entropy from the same source (`random`).
- Peers from a static file, behind the development-only `dev-static-peers` feature,
  which a release build refuses (`static_peers`).
- Crate scaffolding.
