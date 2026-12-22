# Control-plane vectors: the case files

**No byte here was produced by code, and there are no bytes here yet.** These files say
WHAT each vector of `spec/k5p-control-v1.md` section 12 is: its fixed inputs, the objects
to build field by field, and what a machine does with them. The bytes come from the
reference implementation, written from the spec alone by someone who has not seen any
other implementation (K5P section 10). Every other implementation must then reproduce
every byte. **A mismatch is first a question about the spec.**

## Who does what

- **These case files** are written by the author of the control-plane model, who will
  also write the Rust implementation. So they must not decide any byte: where the spec's
  words leave a field open, the case says so under `open` and the question goes to the
  spec's owner before a byte exists.
- **The reference generator** fills in the bytes. It does not decide outcomes: `expect`
  says what happens, from the spec and the model. If the generator's own reading of the
  spec gives another outcome, that is a finding, and it stops there.
- **The model's monitors** judge the generator's log of each behavioural case (tiers 2
  and 3): `python3 model/checker/<part>.py --monitor <trace>`.

## The files

- `inputs.json`: every fixed input, as section 12 names them since draft 28 (that section
  makes these files part of itself). `{"repeat": "XX", "len": n}` is the byte XX
  repeated n times.
- `tier1/`: formats. One file per row of section 12 that is an object's bytes.
  - `build`: the objects, in order. A value starting with `@` is another case's output.
    A key or a machine is named as in `inputs.json`.
  - `bytes_wanted`: what the generator records for the case, each as hex.
  - `expect`: what a machine does, in words that the tier 2 files turn into fields.
  - `open`: what the spec does not fix. Each is a question, not a choice made.
  - `settled_in_draft_28`, `settled_in_draft_29`: what was open here and the spec now says.
- `tier2/`: one machine's verdicts. **So far only the cases about notices, reinstates,
  removals, key replacements, two-token re-roots and passes:** `t2-kd-01` to `t2-kd-53`
  (39 to 41 are control draft 50's: a machine on the carried-removal list is removed for
  every rule; 42 is §10's step 5 by itself: a pass that does not name the machine it is
  presented to; **43 to 52 are a pass at its HOLDER**, §10's "The holder's side" as
  control drafts 108 to 110 have it: the machine under test takes a pass from a file,
  presents it, holds it for its seconds, and counts 60 seconds against it at a start;
  **53 is a holder that saves a pass's time with a write of its state between two
  minutes: for that one case the judge is the monitor and not the trace, below**),
  and `all-kd.trace`, the same cases as one file. They follow draft 32, and 43 to 52
  draft 110.
  - Each case was made by running a scripted sequence through the model's rule model of
    one machine, with the spec's own numbers, and judging every line with the model's
    monitor. So `trace` and `at the end` are what the model says the spec requires. They
    are the model author's reading, checked by a monitor of the same author: a generator
    whose own reading of the spec gives another line has found something, and stops there.
  - Not in these cases: anything about bytes (tier 1); the rows that need 64
    notices by one key (CN87, CN88: 66 members make an entry too large for one frame, so
    they go with tier 3).
- `tier2/t2-kc-01` to `t2-kc-13`: **a machine's time and its lease** (CV5's table, CN9 to
  CN11, CN19, CN29, CN90, CN96, CN100, and the lowering rule of §6.3 as draft 33 has it). Made the same way, from the
  model's part for time. Their log format is the second section below.
- `tier2/t2-kc-14` to `t2-kc-25`: **re-arming after a start** (control draft 53, §6.3
  rule 7; CN127 to CN135: T2-KC-14 is CN127; 15 and 16 CN128; 17 CN129; 18 CN130; 19 and 25
  CN131; 20 and 21 CN132; 22 CN133; 23 CN134; 24 CN135). **The spec's numbers; nothing is
  scaled.** These twelve traces were written by the model's own rule machine and judged
  line by line by its monitor; no implementation has run them yet.
- `tier2/t2-ks-01` to `t2-ks-18`: **the signer's own rules** (C16, C17, §5.1, §5.2; CN24,
  CN44, CN50, CN60, CN91, CN94). Made the same way, from the model's part for the signer.
  Their log format is the third section below.
- `tier2/t2-ka-01` to `t2-ka-19`, and `all-ka.trace`: **entries, forks and the freeze**
  (§2.4, §4.1, §4.2; CV3, CV11, CV13, CN20, and of the acceptance rows exactly these parts:
  CN4's wrong `state_hash`, CN5, CN6's shared key and removed `peer_id`). Made the same way, from
  the model's part for the log. Their log format is the fourth section below.
- `tier2/t2-kb-01` to `t2-kb-28`: **re-roots, holds, vetoes, objections and the hub exchange**
  (§4.3, §5.4; CV10, CV16, CN17, CN27, CN40, CN47, CN51, CN62, CN63, CN67, CN69, CN72, CN73,
  CN76, CN77, CN80 to CN85, CN101). Made the same way, from
  the model's part for the re-root. Their log format is the fifth section below.
- `tier2/t2-kh-01` to `t2-kh-24`, and `all-kh.trace`: **the end of a hold, frame by frame**
  (§4.3 "When a hold ends", §8.1 `GET_HELD` and `HELD_END`, §5.4, control drafts 59 to 65; rows CN139,
  but for its malformed frames, which are the codec's, and CN140: T2-KH-09 and 12 to 17.
  T2-KH-18 is the same rule of draft 61 from the other side: an ask that went out while the
  hold still ran, whose answer counts for nothing. Rows CN147 and CN148, draft 65's objection
  by approving key: T2-KH-10, 11, 20 and 21; T2-KH-19 is a hub of three alone; **T2-KH-22 to 24 are an even hub list** (two hubs; four with the machine one of them; a hub of two): at the line where exactly half of the list's answers are whole nothing is applied, and the next whole answer applies it, so a machine that takes half for enough writes other lines, which no case with one hub or three could show; they are the model's). Made the same way, from the model's
  part for the hold's end (`model/checker/control_held.py`). Each case starts at the second
  a hold has ended. **No harness of the implementation runs them yet:** the nonce and the
  frames are the node's, and its driver for these cases is written with the reference's
  node record of the same frames. Their log format is the sixth section below.
- `tier1/neg-cn1`, `neg-cn4`, `neg-cn8`, `neg-cn31`, `neg-cn32`, `neg-cn58`, `neg-cn64`, `neg-cn75`, `neg-cn98`, and for draft 38's rows `neg-cn104` to `neg-cn110`: **negative rows that are
  about bytes.** Written from the spec's text; no model part judges them. Each variant names the
  object and the one thing wrong with it.
- `spec-led/sl-cn15`, `16`, `22`, `23`, `33` (the join) and `sl-cn97` (`0x05`): **cases written from the
  spec's text alone. No part of the model has these rules, so no judge exists for them.** Each
  gives a sequence, the outcome the text gives, and under `open` what the text does not say
  (most of what was open is settled in control draft 37, and each file says what was).
  The reference leads here: where it cannot build a step, or finds the text decides
  otherwise, that is a question about the spec. The join's secrecy is the theory TC2's.
- Tier 3 (clocks, the catch-up, the 13.4 MB re-root, the join's frames) is not written.

## Not here, and why

- **A file of an entry too large for one frame** is CV14's case (tier 3): since draft 29
  the file holds the `ENTRY_BIG` frame and its parts.
- **CV14**'s 13.4 MB re-root will be recorded as its `entry_id` and the hash of each
  part, not as bytes.

## Addresses and names

Only documentation and benchmarking ranges (198.18.0.0/15, 2001:2::/48) and made-up
names. No real machine, person or network is named anywhere in these files.

## The log format of a tier 2 case (this section defines it; nothing else needs reading)

A case, and the log a generator writes when it runs one, are lines of words separated by
single spaces. A line starting with `#` is a comment. **The generator may RUN the model's
monitor as a judge (`python3 model/checker/control_kd.py --monitor <log> --spec-numbers`,
in `model/checker/`; exit 0 and a last line "the trace keeps the properties of
part KD" is a pass) and never needs to read the model's code:** every line it must write
is defined here.

**Names.** A list is comma-separated with no spaces; `-` is an empty list or "none".
Tokens, machines and keys are named as in `inputs.json`. The machine under test is
`charlie`. Objects have short names that the case chooses (`n1`, `r1`, `kb`); the
generator maps each to the bytes it builds and records the mapping.

**Definitions** (they come first; each object the case uses, once):

| Line | Meaning |
|---|---|
| `ROOT <id> <epoch> <base> <admin,> <peer=role,> <removed,> <lifted,> <remove_need> <routine_need> <approvers,>` | a state as a re-root or as the starting point. `base` is the re-root this one was built on (`-` for the starting point); its epoch is this re-root's `base_epoch`. Roles: `member` (an ordinary member), `admin`, `signer`, `hub`. `lifted` lists notice names |
| `NOTICE <id> <target> <epoch> <approvers,>` | a suspension notice |
| `REMOVE <id> <prev> <target> <approvers,>` | change `0x02`; `prev` is the entry or state it is built on |
| `LIFT <id> <prev> <notices,> <approvers,>` | a reinstate, change `0x08` |
| `ADD <id> <prev> <new peer> <role> <approvers,>` | change `0x01` |
| `REKEY <id> <prev> <old peer> <new peer> <approvers,>` | change `0x04`: a new device key, so a new `peer_id` |
| `PASS <id> <epoch> <holder> <approvers,> <targets,> <seconds>` | a pass |
| `RULE <from> <to>` | an access rule from one member to another, in every state of the case, so that `may_talk` is true for the pair (`k5net-policy-v1.md` §1, §2: a machine has a session with a member only if a rule connects them, and a pass never opens one). The model has no sessions by policy: the line changes no step of a case. It says that the pass's holder is a member the machine may have a session with; **in a holder's case (T2-KD-43, 49, 50, 51) it says that of the target `bravo`,** so that a real node, which is run through these cases too, has a session with bravo and is told of it |
| `MACHINE <name> <state>` | the machine under test, and the state it starts on |

In these cases `e1` is the state after CV2's entry e1 (entry 0 plus the member charlie),
with base epoch 0. Every entry is co-signed by the active signer key; these cases have
no entry with a bad signature (tier 1 and the negative rows cover those).

**What the definition lines leave open, fixed here for everyone** (the reference's first
run chose these for itself and recorded them; from now on they are these):

| What | Its value |
|---|---|
| a notice's `notice_id`, a pass's `pass_id` | the first 8 bytes of `HASH("<case id>/<object name>")`, the string as ASCII (for example `T2-KD-02/n1`), unless the case's `note` gives the id |
| an ordinary entry's `epoch` | its parent's + 1 (§2.1) |
| a re-root's `prev` | the head of the chain its `base` names: the last entry on it (for `base` `e1`: e1's `entry_id`; for a re-root built on another re-root: that re-root's) |
| a re-root's `flags`, `time`, `base_epoch` | 0; 1000; the epoch of its `base` (0 for `e1`) |
| a re-root's state | the state at its `prev` with the admin list, the removed and lifted lists and the two needs the line gives; the signer keys, the members' records, hubs, leases and rules unchanged; `gen` unchanged |
| a pass's `head` | the machine's head when the case begins (`e1`'s `entry_id`). **A pass whose `<epoch>` is the epoch of a re-root the case defines (T2-KD-50's `h5`) is a pass made after that re-root: its `head` is that re-root's `entry_id`,** its heartbeat is of that head as the next row says, and its approvals count places in that re-root's admin list (of two re-roots with that epoch, the one whose name sorts first). So before the machine applies the re-root it refuses such a pass at step 2, and after it the pass passes steps 2 and 7. A pass whose `<epoch>` is no re-root's of the case (T2-KD-44's `h5`) is made on `e1` like any other, and is refused at step 6 |
| a pass's embedded heartbeat | `signer_gen` 1, `issued` 1000, the epoch of that head, that head, signed by the active signer key |
| a new peer of a `REKEY` (`bravo2`, `alpha2`) | the old record with a new device key: device seed `2F…` for `bravo2`, `30…` for `alpha2`; everything else kept (§3.4) |
| a world whose first `ROOT` lists `w01` to `w70` (T2-KD-24 to 26) | CV2's e0 and e1, then 70 ordinary members added one entry each, `w01` first (change `0x01`, role 2, by tokA and tokB; name `w` and the two digits; `v4` 198.18.0.(150 + i), inside the network's /24; `v6` 2001:2:0:(0x200 + i)::1, a /64 each; `suites` 1; **each seed is the two bytes (K, i) repeated to its length,** K = `0xD1` for the device seed (32 bytes), `0xD2` for the X25519 secret (32), `0xD3` for the ML-KEM seed (64); i from 1 to 70). The `ROOT` line's id `e1` then names the state after the last of those entries, and its epoch 0 is that state's base epoch as in every case. **That last entry is at the real epoch 71** (CV2's e1 is 1, then 70 adds), **and every epoch in a line is a real epoch:** an ordinary entry on it has 72, and a re-root there must be above 71 (T2-KD-26's is 100) |
| several `> END`, `> ACT` or `> DROPKEPT` lines after one event | in ascending `notice_id` (a convention of these logs; for kept notices at a re-root it is also §7's order). A case where that happens gives its notice ids in its `note` |
| the member `spare` (T2-KD-29) | a second member with role 5 (the warm spare, §5.5), in the state the case starts from: added after CV2's e1 by one entry (`0x01`, by tokA and tokB); `v4` 198.18.0.30; `v6` 2001:2:0:30::1; device seed the byte `7A` repeated, X25519 secret `9A`, ML-KEM seed `AA`; `suites` 1. The `ROOT` line's `e1` is the state after that entry (real epoch 2) |
| a case with a `RULE <from> <to>` line (T2-KD-17, 18, 23, 37, 42, 43, 49, 50, 51, 52) | one more entry after the world's own: `0x06` (set rules), by tokA and tokB, co-signed by the active key, whose rules are CV2 e1's one rule and then, for each `RULE` line in the order given, a rule with `from_kind` 2 and `from` the first member's `peer_id`, `to_kind` 2 and `to` the second's, `proto` 0, `port_lo` 0, `port_hi` 65535. The `ROOT` line's `e1` is the state after that entry (real epoch 2), and every re-root state the case defines is built from it, so it carries the same rules |
| a world whose first `ROOT` has `remove_need` 2 (T2-KD-31) | a second network in the same way: entry 0 is `inputs.json`'s world with `remove_need` 2 and nothing else changed; its e1 is CV2's e1, by tokA and tokB |
| the new peer of an `ADD` (`delta`, `xray`) | the member of that name in the log cases' table below (role 2, its addresses, seeds and static keys as given there) |
| a world whose first `ROOT` has `routine_need` 1 | a second network: entry 0 is `inputs.json`'s world with `routine_need` 1 and nothing else changed (so another `network_id`); its e1 is CV2's e1 with ONE approval, by tokA (an add takes exactly R) |
| a key the admin list doesn't hold (`tokD` in a case that never lists it) | the key of `inputs.json`; its signature verifies, and it is refused for not being in the list. **Where its approval record needs a `key_index`** (an entry, a pass, an invite): the first index the list lacks, that is `n_admin` (3 for a list of three). A notice and a re-root carry the key record itself, so nothing is needed there |
| two re-roots in one case whose lines are the same but for their names (`ra` and `rb` in KD-21 and KD-22) | they differ in `time`: 1000 for one and 1001 for the other. **`rb` is the one whose `entry_id` is HIGHER** as a byte string, since the case is about the tie rule taking the higher id. So build both, compare, and name them: if the re-root with `time` 1000 has the higher id, it is `rb` and the other is `ra`. The names follow the hash; the rule does not change |
| the session names `s1`, `s2`, ... | any sessions with a member that is neither the notice's target nor its signer; they matter only in being different |

If a generator needs something this table and the lines don't fix, that is a gap in THIS
file: it is asked and added here, not chosen and recorded.

**Events** (what the case does to the machine; the generator writes each before the
machine's answers to it):

| Line | Meaning |
|---|---|
| `GIVE <machine> <object> <session>` | the object arrives on a session. The session's name matters twice: kept notices are limited per session, and a pass counts only on the session with its holder (the session is then named after the holder). `file` is an import from a file; **a pass from a `file` is the holder's side** (§10): the machine takes it only as that pass's holder |
| `TICK <machine>` | one second of the machine's continuous clock |
| `RESTART <machine>` | the process stops and starts |
| `SESSION <machine> <peer>` | a new session of the machine with that peer is established (T2-KD-43 on). The case says so whoever the peer is: the machine has no session with a peer it admits on no path, and then presents nothing |

A case file's `events` writes `TICKS n` for n `TICK` lines; in a log each is its own line.
**In the holder's cases (T2-KD-43 on) `events` writes every second as its own `TICK`, and
`trace` has every line:** the monitor counts a held pass's seconds from the `TICK` lines.

**The machine's running time (T2-KD-43 on).** It is the seconds of the machine's
continuous clock since it last started: 0 where the case begins and 0 again after each
`RESTART`. The machine saves the time of each pass it holds when it takes the file and at
each whole minute of its running time (after the 60th `TICK` since its start, the 120th,
and so on). At a `RESTART` it begins from what it last saved, adds 60, saves the sum, and
deletes a pass whose time has then run, all inside the `RESTART` step (control §10,
drafts 109 and 110). **A machine may save a pass's time more often than that** (§10 says
when it is saved at the least; a machine that writes its whole state when its state
changes saves the passes' time with every such write). The monitor cannot see a save, so
after a `RESTART` it keeps two counts of each pass held: the lower, of a machine that
saved on its minute alone, and the upper, of one that saved at every instant. **A pass
must be deleted when the lower count reaches its seconds, and may be deleted once the
upper one has;** a `> UNHELD` between the two is accepted, one before the upper or none
at the lower is a fault.
- **In T2-KD-43 to 52** every event between a pass's being taken and a later `RESTART` is
  a `TICK`, or falls at an instant at which the pass's time is saved anyway (the take
  itself, a start), so both kinds of machine write the same lines, and a log is compared
  with the case's `trace` line for line.
- **T2-KD-53 is the case where they differ.** A notice comes into force 30 seconds after
  the take and the machine is restarted 20 seconds later. The case's `trace` is that of a
  machine that saved the pass's 30 seconds with the notice's write (`> UNHELD` at the
  110th `TICK` after the `RESTART`). A machine that saves on its minute alone has it at
  the 140th: **its generator gives the machine 30 more `TICK` events after the case's 110
  and before the last `SESSION`, and its log is judged by the monitor, not compared with
  the `trace`.** Either log passes the monitor; one with `> UNHELD` before the 110th or
  none by the 140th does not.

**What the machine did** (each starts with `> `; after an event, in this order of
happening):

| Line | Meaning |
|---|---|
| `> ACT <m> <notice>` | it acts on the notice: the target is out from now |
| `> PASSON <m> <notice>` | it passes the notice on (owed after every ACT; never for a kept one) |
| `> KEEP <m> <notice>` | its epoch is above the last re-root's: kept, not acted on |
| `> DROPKEPT <m> <notice>` | a kept notice dropped (600 seconds, or a re-root that doesn't make it good) |
| `> END <m> <notice>` | a notice in force ends (a reinstate, a removal, a key replacement, a re-root) |
| `> ALARM <m> <key>` | the 65th notice by that key |
| `> ACCEPT <m> <entry>` | an ordinary entry accepted |
| `> KEPT <m> <entry>` | a valid ordinary entry that is not the next after its head (another body for a position on its chain, or any valid entry while it is frozen): kept beside its chain, not accepted (§4.1, §4.2). **Whoever it removes, or whose key it replaces, is out from now and for good**, and a pass that machine holds ends |
| `> FREEZE <m> <parent>` | right after a `KEPT`: the machine now holds two valid bodies on that parent, and is frozen until it applies a re-root |
| `> APPLY <m> <re-root>` | a re-root applied |
| `> REFUSE <m> <object>` | given and not taken, for any reason |
| `> PASSED <m> <pass>` | a pass accepted |
| `> PASSEND <m> <pass>` | a pass no longer honoured |
| `> TAKEN <m> <pass>` | the machine, that pass's holder, took it from a file and holds it from now (the answer to a `GIVE <m> <pass> file`; a file it refuses is `> REFUSE`, whatever the step) |
| `> UNHELD <m> <pass>` | the holder deleted the pass: its seconds have run (in the `TICK` that is the last of them, or in the `RESTART` step whose 60 seconds use it up), or it applied a re-root (in that step, after the re-root's `> END` and `> PASSEND` lines). Several in one step are in the order of the passes' names. After any `> PASSEND` of the step |
| `> PRESENT <m> <pass> <peer>` | the holder sent the pass on the new session with that peer (after a `SESSION` line: one for each pass it holds that names the peer as a target, in the order of the passes' names; none for a peer it admits on no path) |
| `> OUT <m> <peers,>` | **after every event, last, or last but for an `> OPENTO` line:** every peer the machine now admits on no path (removed or suspended), sorted |
| `> OPENTO <m> <peers,>` | **last, on every step before which or after which the machine holds a pass as its holder:** every peer its own side is open to on direct paths because a pass it holds names that peer as a target, sorted; a target that is out is not in it; `-` when it holds none any more (the step of the last `> UNHELD`). On a step with no pass held before or after it the line is not written |

**A case's `at the end`** gains, from T2-KD-43 on, `passes held as holder`: the names of
the passes the machine still holds as their holder, sorted.

The monitor judges each `>` line against the events before it, and at the end of each
event what was owed and did not come. A log may hold several cases with a line `RESET`
between them.

## The log format of a time case (`t2-kc-*`)

The same conventions as above. The machine under test is `M`. One `TICK` is one second
of its continuous clock. The judge is
`python3 model/checker/control_kc_time.py --monitor <log> --spec-numbers` (exit 0 and a
last line "the trace keeps the properties of part KC (time)" is a pass).

**Definitions:**

| Line | Meaning |
|---|---|
| `LEASEFOR <seconds>` | the lease that the `LEASE` lines are about (the direct-path lease of the peer's role). If absent: 86,400 |
| `HUBS <n>` | the machine's hub list has `n` hubs, named `ha`, `hb`, `hc` in the events. If absent: the case hands nothing by a hub |
| `HB <id> <signer key> <issued> <epoch> <on\|below\|off>` | a heartbeat. `below`: its `head` is the entry below the machine's head on its chain: as good as `on`, and so ANOTHER heartbeat of the same `issued` (its bytes 0..86 differ). `s1` is the active signer key at the start; `s2` the key a re-root makes active; `s0` a key that used to be the signer. `on`: its `head` is an entry on the machine's chain; `off`: it is not, and the machine can't fetch it |
| `RR <id> <epoch> <time> <lower 0\|1> <active signer key>` | a two-token re-root, valid, that the machine can apply; `lower` is its flag |
| `MACHINE M <signer key> saved <top> <est>` | the machine starts with those saved values and has accepted no heartbeat since its start; its saved `top` is an accepted heartbeat's (the flag of §6.3 rule 7 is set) |
| `MACHINE M <signer key> joined 0 0` | the machine has just joined: it has no `top` and no `est` yet |

**`RESTART M lost`** (control draft 56; in the reference's record `ref/node/cn138-lost-record`
and in no case file of ours yet): a start at which the machine's record of the newest
heartbeat, `top` and rule 7's flag is lost. They are ONE record (control §6.1), so it holds
no heartbeat, the flag is clear, and its `top` starts again from its saved `est`. On disk,
`est` is the value at the last multiple of 60 seconds, or what a re-root, a settle or a
re-arm set, **or what an accepted heartbeat raised it to (§6.3, draft 56)**, whichever is
later.

**Events:** `GIVE M <id>` (a heartbeat or a re-root arrives, NOT on a hub's session: from
a member that is no hub), `HUBGIVE M <heartbeat> <hub>` (that hub of the machine's list
hands it the heartbeat on its session with the machine), `TICK M`, `RESTART M`,
`SETTLE M` (the operator runs `k5net time settle` and confirms).

**What the machine did:**

| Line | Meaning |
|---|---|
| `> ACCEPT M <heartbeat>` / `> REFUSE M <id>` | §6.2. A refused settle is `> REFUSE M settle` |
| `> REARM M <heartbeat>` | §6.3 rule 7: re-armed by that heartbeat, at this hand-over. A hand-over that only counts is `> REFUSE` (the heartbeat is not accepted) |
| `> APPLY M <re-root>` | applied; time is set as §6.5 says |
| `> SETTLED M` | `est` set down to `top` |
| `> TIME M <top> <est>` | **after every event:** the two values. This is CV5's table |
| `> LEASE M <yes\|no>` | **after every event, last:** whether the lease of `LEASEFOR` holds (§6.3 rule 4) |

**What the lines leave open, fixed here:**

| What | Its value |
|---|---|
| a heartbeat's `head` when `on` | the machine's head when the case begins; `signer_gen` is 1 for `s1` and 2 for `s2` |
| a heartbeat's `head` when `off` | 32 bytes of `EE` |
| a heartbeat's `epoch` | the number its `HB` line gives, as it is. **It is NOT the epoch of the head it names** (a line's 0 beside the head e1, whose epoch is 1): the field is the named head's epoch as the signer states it, and no machine compares the two (§6.2), so these cases lose nothing by it |
| the key `s0` | the signer key of seed `25…` (the standby of `inputs.json`), presented with `signer_gen` 0 |
| a re-root `RR` | built on the machine's head by tokA and tokB; its state is the state there with `s2` (seed `25…`) as the active signer, `gen` 2, and a new standby of seed `2A…`; `base_epoch` 0. **It is co-signed by the base's standby key (seed `25…`), the one it makes active,** as a real switch is |
| when `est` is saved | every 60 seconds of the machine's clock counted from the case's beginning (so at ticks 60, 120, ...), and whenever a re-root or a settle sets it |
| whole seconds | `est` and `top` are whole seconds. The lowering allowance is `(seconds since the mark) // 5000`, capped at 121; the mark is the case's beginning (a start), then each heartbeat that lowered `est` by at least one second, a re-root, a restart, a settle |
| the world | CV2's e0 and e1, as for the other tier 2 cases; the machine under test is charlie, called `M` in these lines |

A case file's `trace` summarises a run of `TICK` lines in one comment and shows the
answers after the last of them. A generator's log has every `TICK` and its answers.

## The log format of a signer case (`t2-ks-*`)

The same conventions. There is one signer, so no line names it. One `TICK` is one second
of its clock and of signer time. The judge is
`python3 model/checker/control_kc_signer.py --monitor <log> --spec-numbers` (exit 0 and a
last line "the trace keeps the properties of part KC (the signer)" is a pass).

**Definitions:**

| Line | Meaning |
|---|---|
| `SIGNER <head> <time> <key>` | the signer's own head, its saved signer time, and its key (`s1`: the active signer key) |
| `ABSENCE <seconds>` | the signer's setting `longest_absence` in this case (§3.4; its default is 2,592,000) |
| `LIFTED <lift,...>` | the state at `p0` has those notice ids in its lifted list: one reinstate (`0x08`, by tokA and tokB) listing them is the last entry before `p0`. **A notice id is its name's bytes, zero-padded to 8** (`n1` is `6E 31 00 00 00 00 00 00`) |
| `BODY <id> <prev> <kind> <key\|-> [<key,...\|-> [<lift,...>]]` | a body someone may submit, built on `prev`. **Kind `bindhub` (draft 49): a binding (`0x03`) of the hub named in place of a key, a hub the case's second or later `HUB` line adds (**`h<j>` here is the hub the j-th `HUB` line adds, whose device key is the seed `0xD0 + j`**): `counter` is the hub's + 1, `suites` its own, the new static keys are `static_keys(0x60 + k, 0x70 + k)` for the case's k-th `bindhub` line **(k counts from 1: T2-KS-15 uses `0x61`/`0x71` to `0x63`/`0x73`)** (the X25519 secret and the ML-KEM seed of that byte repeated, as for a hub's own keys), signed by that hub's device key with no approval.** **A re-root's state is its parent's with exactly the lifted ids its last word lists (none if it has none; §3.6, draft 48).** **For a re-root, the last word (when there) names the keys whose vetoes its change lists (§4.3, draft 46), each by the token that the case's `VETO` lines use: token B, or token A for B itself.** Kinds: `ord` an ordinary entry with two approvals; `remove1` a removal of an ordinary member approved by that ONE token key; `rr2` a two-token re-root; `rrh` a held re-root approved by that one key **Kind `bind` (draft 56): a binding (`0x03`) of the ordinary member named in place of a key, `m01` to `m08`, signed by that member's device key (seed `A0` + its number).** Its new static keys are seeds `60` + k and `70` + k for the case's k-th `bind` line, k from 1, counted apart from the `bindhub` lines. A signer that started without its records refuses EVERY binding for its first 3,600 seconds, a hub's too, and the console's confirmation (`force`) does not lift that (control draft 57, §5.1): for a hub's binding in that time the refusal may be reported with §3.4's reason or §5.1's, which no trace line tells apart. |
| `TRUE <id>` | that body was signed before the case begins and is on the true chain; the signer at its start does not have it |
| `HUB <h> <true\|behind\|fail>` | what the hub does when asked `HEAD`: `true` holds the true chain and delivers it; `behind` has nothing above the signer's head; `fail` names a head and never delivers it (a new one each time it is asked) |
| `NHUBS <n>` | the size of the hub list |
| `HUBHELD <h> <id>` | that hub holds the held re-root and gives it in answer to `GET_HELD` |
| `REPORTDEF <h> <key> <issued> <est>` | the hub's `TIME` report: the heartbeat with the highest `issued` it holds, signed by that key, and its own `est` |

**Events:**

| Line | Meaning |
|---|---|
| `START clean` / `START lost` | the signer starts; `lost`: with none of its saved records (signed positions, re-roots signed, removal counts, held re-roots), as a box restored from an old disk |
| `HEADFROM <h>` | the hub answers `HEAD` (and `GET_HELD`) |
| `MEMBERHEAD` | a member names a head (the signer has no session with members: nothing follows) |
| `TICK` | one second |
| `SUBMIT <body> <net\|console\|force>` | a submission over the network, or typed at the console and confirmed; **`force`: at the console with §3.4's explicit confirmation that one hub's binding may follow another's inside `longest_absence`** |
| `PREPARE <body>` | the signer saves that body's id for its position and stops before it signs |
| `VETO <key>` | the signer is given a veto of that key |
| `REPORT <h>` / `EVAL` | a `TIME` report arrives; the 10 seconds of waiting for reports end |

**What the signer did:**

| Line | Meaning |
|---|---|
| `> APPLY <body>` | an entry a hub delivered, applied |
| `> HOLD <id>` | a held re-root a hub gave it, held |
| `> CAUGHTUP` | its catch-up after a start is done (§5.1); only from here does it sign |
| `> COSIGN <body>` / `> REFUSE <body>` | a submission co-signed, or refused for any reason |
| `> AGAIN <body>` | a body the signer has already co-signed (and has the record of) is submitted again: `SUBMIT_RESULT` code 0 with the SAME stored co-signature, byte for byte. Checked before every other check; so a different body at that position is `REFUSE` (code 4) |
| `> HEARTBEAT` | a heartbeat signed: every 60 seconds once caught up, counted from the last one signed; **and at once, as the line after `> COSIGN`, when it co-signs an `rr2` body** (§5.2, §6.5: the re-root names its key as active, so it has accepted it; `issued` is the re-root's `time` + 1, `epoch` and `head` the re-root's). The judge requires that line. A co-signed `rrh` body is only held: no heartbeat |
| `> IGNORE <h>` | the hub's third failure: ignored for 600 seconds |
| `> TIMESET <t>` | its time moved to t by the catch-up of §5.2 |

**What the lines leave open, fixed here:**

| What | Its value |
|---|---|
| the world | CV2's e0 and e1, then eight ordinary members `m01` to `m08` added one entry each (role 2; `v4` 198.18.0.(100 + i); `v6` 2001:2:0:(0x100 + i)::1; device seed the byte (0xA0 + i); X25519 secret (0xB0 + i); ML-KEM seed (0xC0 + i); `suites` 1; approved by tokA and tokB). **`p0` is the last of those entries.** **The hubs:** a case that names one hub means the hub of `inputs.json`. A case that names more has that one as the first named and adds the others after the members, one entry each, in the order the case's `HUB` lines name them (device seeds 0xD2, 0xD3, 0xD4; static secrets 0xE2…; ML-KEM seeds 0xF2…; `counter` 0; `suites` 1; `addr4` 198.19.0.2, .3, .4 and `addr6` 2001:2:0:ffff::2, ::3, ::4, `port4` and `port6` 5000, as the first hub's are in `inputs.json`; by tokA and tokB); then `p0` is the last of THOSE |
| a `remove1` body | removes the lowest-numbered of `m01` to `m08` that no earlier `BODY` line of the case removes |
| an `ord` body | change `0x07`: the leases of the state at its `prev`, with the role 4 lease set to 600 + n, where n counts the case's `ord` lines from 1; approved by tokA and tokB |
| an `rr2` body | a re-root by tokA and tokB whose state is the state at its `prev`; epoch 2^40 + n (n counts the case's `rr2` and `rrh` lines from 1); `time` 1000; `base_epoch` 0 |
| an `rrh` body | the same, approved by the one key named (the form "one token", `hold_one`) |
| `VETO <key>` | a veto of that key by tokB (by tokA if the key is tokB), for the base |
| a `fail` hub's named heads | `entry_id`s of 32 bytes `F0`, `F1`, ... in the order it names them; `epoch` one above the signer's head |
| `REPORTDEF`'s key `s0` | the standby signer key of `inputs.json`, which is not the signer's own |
| a `REPORTDEF` heartbeat's other fields | `head`: the `entry_id` of `p0`; `epoch`: `p0`'s epoch; `signer_gen` 1; `network_id` the world's. Signed by the key the line names |
| `holds (held re-roots)` in a case's `at the end` | the held re-roots the signer holds that are LIVE: not void by a veto it holds, and not dropped by a re-root it has accepted since (§4.3). Not every one it ever held |
| the refusal codes | not in the log (`REFUSE` is one line for all); each case's `note` gives the `SUBMIT_RESULT` code where §5.1 names one |

A case file's `trace` summarises a run of `TICK` lines in one comment, with the number
of `> HEARTBEAT` lines in it and any other answers. A generator's log has every line.

## The log format of a log case (`t2-ka-*`)

The same conventions. Machines are `m1`, `m2`. There are no numbers to scale. The judge is
`python3 model/checker/control_check.py --monitor <log>` (exit 0 and a last line "the
trace keeps the properties of part KA" is a pass).

These cases are about three ordinary members and what entries do to them. **A member
has ONE key in these lines, a short name (`ka`, `kb`, `ka2`): it stands for the member's
static key `S`.** Two records with one key name are two records with the same `S` (§3.4).

**Definitions:**

| Line | Meaning |
|---|---|
| `DEF <id> <prev\|-> <epoch> <change> <ok\|badsig\|badhash\|oldgen\|standby\|devkey>` | an entry that exists. `change` is one of: `birth:<m>=<key>,...` (the starting state); `add:<m>=<key>` (change `0x01`); `remove:<m>` (`0x02`); `bind:<m>=<key>` (`0x03`: new static keys for that member); `rekey:<m>=<m2>` (`0x04`: the member's device key is replaced, so it has a new `peer_id`, which these lines name `m2`; `m` joins the removed list and `m2` keeps `m`'s key name). `ok`: it carries the approvals and the co-signature §2.3 asks for at its `prev`. `badsig`: the same, with the lowest bit of the first byte of the co-signature's Ed25519 part flipped (that byte XOR `0x01`). `badhash`: properly signed over a body whose `state_hash` has the lowest bit of its first byte flipped. `standby`: as `ok`, but co-signed by the STANDBY signer key of `inputs.json` (a signature that verifies under that key). `oldgen`: as `ok`, but co-signed by ANOTHER signer key: a signer key pair derived (§1) from the seed `5E` repeated, which no state of this world names in any role. (A co-signature carries no generation number: it is verified under the active key of the parent's state, so "another generation" means only "another key".) `devkey`: as `ok`, but co-signed by alpha's DEVICE key (`dev_alpha` of `inputs.json`) |
| `BASE <machine> <id>` | the machine's last re-root (`e0` if it has none) |
| `START <machine> <id>` | the machine begins holding the chain up to that entry |

**Events:** `DELIVER <machine> <id>` (an `ENTRY` frame arrives), `DELIVER <machine> <id>
file` (the same entry imported from a file), `HEAD <machine> <id>` (a `HEAD` frame names
that entry as a peer's head). **A delivery of an entry the machine already holds writes
nothing, not even the event line:** it is a repeat.

**What the machine did:**

| Line | Meaning |
|---|---|
| `> ACCEPT <m> <id>` | the entry became the head (§2.4). Kept entries that now extend the head follow, each with its own `ACCEPT`, in order |
| `> KEEP <m> <id>` | kept and not on its chain: its `prev` is not the head (§2.4's last line), or the machine is frozen |
| `> REJECT <m> <id>` | refused: a bad signature, or built on the head and failing a step of §2.4 there |
| `> WANT <m> <id>` | it asks a peer for that entry by name (the walk back, §4.1) |
| `> WANTLATER <m> <id>` | in place of a `WANT`, when the 64 steps of the walk's round are used: the entry that arrived is still kept, and the ask for its parent waits for the next round (§4.1). These logs have no clock, so a case is one round |
| `> FREEZE <m> <B>` | it holds two valid entries on the parent B: a fork proof that counts (§4.2) |
| `> ALARM <m> old-proof <B>` | a proof whose parent B is below its last re-root: an alarm and nothing else (§4.1) |
| `> STATE <m> <head> <hash> <frozen 0\|1> <admitted,>` | **after every event, last:** its head; the hash of the state at that head (below); whether it is frozen; and the members it admits, sorted, `-` if none |

**The `hash` of a `STATE` line** is defined here so that a generator computes it from its
own state and never reads the model: take the members of the state at the head with
their key names, sorted by member name, and the removed members, sorted; write them as
the ASCII text

`([('alpha', 'ka'), ('bravo', 'kb'), ('charlie', 'kc')], [])`

(each member as `('name', 'key')`, joined by a comma and a space, in square brackets;
then a comma and a space; then the removed names, each in single quotes, joined the same
way, in square brackets; the whole in round brackets); the hash is the BLAKE2b digest of
that text with a 4-byte output, as 8 hex digits. The text above gives `3cddaa27`.

**What a frozen machine admits** (§4.2, C4): the members of the state at its own head,
less every member that any branch it holds above B removes. A member added only on
another branch is not in that state and is not admitted; one added on its own branch is.

**What the lines leave open, fixed here:**

| What | Its value |
|---|---|
| the world | `e0` here is the state after CV2's e1 (alpha, bravo and charlie are members; the signer's machine and the hub are there too and are never named, changed or counted in a `STATE` line). `ka`, `kb`, `kc` are those members' static keys as `inputs.json` gives them |
| epochs | an entry's `epoch` in a `DEF` line counts from `e0` as 0; the real epoch is that plus 1 (CV2's e1 has epoch 1) |
| a new member (`delta`, `xray`, `yoke`, `zulu`, `whisky`) | role 2; addresses 198.18.0.(20 + n) and 2001:2:0:(0x20 + n)::1, n counting those names in that order from 1; device seed the byte (0x70 + n); its key name's static secret below |
| a key name | `kd`, `kx`, `ky`, `kw`: X25519 secrets of the byte 0x91, 0x92, 0x93, 0x94 repeated, ML-KEM seeds 0xA1 to 0xA4; `ka2`: alpha's rotated keys of `inputs.json` (`alpha_rotated`). An `add` or `bind` that names a key another record has (`add:zulu=ka`, `bind:bravo=ka`) uses THAT record's `S` and `ekS` |
| an `add` that names a member the world already has (`add:charlie=kc`) | an add of that member's own record again, unchanged |
| approvals | an `add`: tokA and tokB; a `remove`: tokC alone; a `bind`: the member's device signature and no token; a `rekey`: tokA and tokB (two tokens, whatever R is) |
| the new peer of a `rekey` (`alpha2`, `bravo2`) | the old record with a new device key and the `peer_id` that is its hash, everything else kept (§3.4): device seed the byte `30` repeated for `alpha2`, `2F` for `bravo2` (the same two as the notice cases' `REKEY`). In a `STATE` line it is named `alpha2` or `bravo2`, with the old member's key name, and the old name is in the removed list |
| an entry that a `BASE` line names other than `e0` | a two-token re-root (tokA, tokB) in place of the ordinary entry: its state is the state its `change` gives, `time` 1000, `base_epoch` 0 |

All nineteen cases are also in `all-ka.trace`, with `RESET` between them.

## The log format of a re-root case (`t2-kb-*`)

The same conventions. Machines are `m1`, `m2`; hubs `h1`, `h2`, `h3`. **One `TICK` is one
second of that machine's continuous clock; every hold is 86,400.** The judge is
`python3 model/checker/control_reroot.py --monitor <log> --spec-numbers` (exit 0 and a
last line "the trace keeps the properties of part KB" is a pass). Without
`--spec-numbers` the judge takes a hold as 2 ticks and faults a real log.

**Definitions:**

| Line | Meaning |
|---|---|
| `DEF <id> <epoch> <approvers,\|-> <co-signer> <admin list,> <signer keys,> [<prev>] [<members,>]` | a re-root that exists (`e0`, with no approvers, is the base every machine starts on). Its approving keys; the signer key that co-signed it; the admin list and the two signer keys (active, standby) of ITS state. `prev`: the entry it is built on (`e0` when not given). `members`: (cases about admission only) the ordinary members its state lists, by the short names `a`, `b`, `c`, `d` |
| `CARRIES <id> <key@by,...>` | the vetoes that re-root's change lists (§4.3, draft 46): each the vetoed key and the token that vetoed it. A re-root with no such line lists none |
| `ORD <id> <prev> <epoch> <signer key> [<member>]` | an ordinary entry, properly approved and co-signed by that key. With a member named: it is a removal (`0x02`) of that member, by tokC alone (`remove_need` is 1, and §2.3 takes exactly the number required). **With `c=c2`: it replaces c's device key (`0x04`, by tokA and tokB); the new identity is `c2`** |
| `HUBLIST <h> ...` | the hub list of the base's state (a case with no such line has one hub, never named) |
| `HOSTILE <h> ...` | hubs that leave every veto out of their `GET_HELD` answers |
| `FORMS <alone\|with\|one> ...` | the held forms the base's policy allows: the recovery key alone, one token with the recovery key, one token alone. No such line: `one` only |
| `BASE <machine> e0` | the machine starts with `e0` as its last re-root and its head |

**Events:**

| Line | Meaning |
|---|---|
| `DELIVER <m> <id>` | a re-root or an ordinary entry arrives (a frame or a file). **A delivery of the machine's own head, or of a re-root it is holding, writes nothing, not even this line** |
| `TICK <m>` | one second. **A machine that holds no re-root whose hold is still running writes no `TICK` line** (it has nothing to time) |
| `VETO <m> <key>@<base>@<by>` | a veto of that key, for that base, signed by the token `by`, reaches the machine |
| `PUBLISH <key>@<base>@<by>` | the hubs hold that veto (one-hub cases) |
| `PUBLISH <h>:<veto>` | (cases with a `HUBLIST`) the veto reaches that hub, from its owner or passed on by another hub |
| `HUBS <m>` | the machine asks `GET_HELD` and has the whole answer from more than half of the hubs, with every published veto |
| `ASK <m> <h> <vetoes,\|->` | (cases with a `HUBLIST`) the whole `GET_HELD` answer of that one hub, with the vetoes it gave |
| `RESTART <m>` | the machine restarts |
| `HEAD <m> <id> <fetched\|unfetched>` | a peer's `HEAD` names that re-root as the peer's last (§8.1). `fetched`: if the machine lacks its bytes it fetches them by name, and **what a delivery of them would write follows, without a `DELIVER` line**. `unfetched`: nobody gives it the bytes |
| `VETO <m> obj:<id>@<signer key>` / `PUBLISH obj:<id>@<signer key>` | the same for an OBJECTION (§5.4) to the held re-root `id`, signed by that signer key of the base. Since control draft 65 the object is version 2 and names the two keys that approved `id` (3,539 bytes); the line is written as before |
| `BADOBJ <m> <id>` | an objection to `id` signed by a signer key that is NOT the base's active or standby reaches the machine (the key of seed `0x4F` repeated). Nothing follows |

**What a machine or a hub did:**

| Line | Meaning |
|---|---|
| `> APPLY <m> <id>` | the re-root is now its last re-root and its head |
| `> HOLD <m> <id>` | a held form, or a two-token re-root naming a brand-new signer key: held, its hold begun |
| `> ALARM <m> held <id>` | the alarm that a held re-root shows, right after its `HOLD` |
| `> DROP <m> <id>` | a held re-root dropped for good (a veto of an approving key, or it no longer passes at its hold's end) |
| `> REFUSE <m> <id>` | a re-root or an entry refused |
| `> ALARM <m> conflict <id>` | right after a `REFUSE`: the re-root conflict alarm (§4.3), for a re-root ABOVE the machine's own last re-root that it refuses under §4.3's four steps (its keys, its form, or not above an entry it holds). Once for each re-root. **None** for a re-root at or below its own last re-root, and none for one it dropped for good or that a veto in force covers: that one is known already. **After a `HEAD`** (last, after anything the fetch wrote): if it holds the re-root's bytes and the re-root is not its own last, not one it has had as its last, and not held by it now; still once for each re-root |
| `> UNFETCHED <m> <id>` | after a `HEAD ... unfetched` for a re-root whose bytes it lacks: it counts it (shown by `k5net doctor`); no alarm |
| `> ACCEPT <m> <id>` | an ordinary entry became its head |
| `> ADMIT <m> <members,\|->` | (only in a case whose `DEF` lines give members) **after every event that wrote a line, last:** the ordinary members it admits, sorted: those of the state at its head, less every one that an entry it has held removes (the carried-removal list, §4.3) |
| `> PASS <h> <h2>:<veto>` | an honest hub that is given a veto sends it to every other hub at once, one line each, in the order of the `HUBLIST` |

**What the lines leave open, fixed here:**

| What | Its value |
|---|---|
| the world | **Where `DEF e0` has the admin list `t1,t2,t3` and the case has no `FORMS` line:** `e0` is the state after CV2's e1, epoch counted from it as 0 (a `DEF` or `ORD` epoch n is the real epoch 1 + n). **Otherwise (T2-KB-11, 20 and 23: another admin list, or a `FORMS` line) it is a second network:** entry 0 is `inputs.json`'s world with the admin list and the holds the case's `DEF e0` and `FORMS` lines give and nothing else changed (so another `network_id`), and its e1 is CV2's e1, approved by t1 and t2; `e0` is the state after that e1 |
| the hubs | ONE hub, `inputs.json`'s, unless a `HUBLIST` names three: then `h1` is that hub, and `h2` and `h3` are added after CV2's e1, one entry each (`0x05`, by tokA and tokB), with the values the signer cases' table gives its second and third hubs; `e0` is the state after the second of those entries |
| `t1`, `t2`, `t3`, `t4` | tokA, tokB, tokC, tokD of `inputs.json` |
| other tokens (`t5` to `t9`, `tx`) | Ed25519 seeds of the byte 0x15 to 0x19 repeated (t5 is 0x15), and 0x3F for `tx`. No other key in these vectors or in `inputs.json` uses those bytes |
| `rk` | a recovery key (`alg 3`), seed the byte 0x3A repeated; a state that lists `rk` has it as its recovery key |
| `s1`, `s2` | the active and standby signer keys of `inputs.json` |
| other signer keys (`s3`, `s5`, `s6`, `n1`, `n2`) | seeds of the byte 0x43, 0x45, 0x44, 0x4A, 0x4B repeated (s6 is 0x44). `n1` and `n2` are in no state before the re-root that names them (brand-new, §4.3 step 3) |
| a re-root's state | the state at its `prev` with the admin list and the signer keys of its `DEF` line (`gen` one more than its base's when the active key changes) **and the holds of the next row**, nothing else changed; `time` 1000; `base_epoch` 0 |
| a re-root state's holds | **well formed by §3.2 in every case:** a state that lists `rk` keeps its base's three holds; a state that does not has `hold_one` 86,400 and both recovery holds 0 (whatever its base had). The generator of these cases checks every state against §3.2's rules for the admin list and the holds |
| the policy of `e0` | `hold_one` 86,400 and the other two holds 0, unless a `FORMS` line says otherwise: then each form it names has a hold of 86,400 and each it does not has 0 |
| an `ORD` entry | change `0x07` as in the signer cases' table (the role 4 lease set to 600 + n), approved by tokA and tokB; or the removal its line names |
| the members `a`, `b`, `c`, `d` | `a`, `b`, `c` are alpha, bravo, charlie of `inputs.json`; `d` is the member `delta` of the log cases' table. A re-root whose `DEF` lists a member its `prev`'s state lacks adds that record; one that lists a removed member has the record back in `members` and NOT in `removed` (that is the row's point). **`c2` is charlie's record with the device key `dev_charlie2` of `inputs.json` (seed the byte 0x2E repeated) and the `peer_id` that key gives, nothing else changed; a re-root that lists `c` after a key replacement has charlie's OLD record back, and one that lists `c2` and not `c` has only the new one (a state never lists both: they share static keys)** |
| a veto `<key>@e0@<by>` | a veto of that key's record for the base `e0`, signed by `by`. **Its `base` field is entry 0's `entry_id` (the `network_id`):** `e0` is an ordinary entry and no machine of these cases has a re-root before the case's own, so the base's entry is entry 0 (§4.3). A veto for a base that IS a re-root carries that re-root's `entry_id` |
| `dropped for good` in a case's `at the end` | the re-roots the machine remembers as dropped and will refuse if offered again |

**The `HEAD` lines** carry only the `reroot` a peer names; a `HEAD`'s other fields are not in these cases.

A case file's `trace` summarises a run of `TICK` lines in one comment, with any answers
in it. A generator's log has every line.

## The log format of a hold's-end case (`t2-kh-*`)

The same conventions. The machine is `m1`; hubs `h1`, `h2`, `h3`. There is no clock in
these cases: each starts when a hold has ended (T2-KH-09, 17 and 18 have a hold that ends
in the case, at a `HOLDEND` line), and an ask may go out at any time. **An
objection marks the two keys that approved the re-root it names (control draft 65): a
machine keeps the mark while its base lasts, counts none and forgets none.**
The judge is `python3 model/checker/control_held.py --monitor <log>` (exit 0 and a last
line "the trace keeps the properties of part KH" is a pass). A frame in flight may be
delivered in any order or lost; a case says which.

**Definitions:**

| Line | Meaning |
|---|---|
| `HUBLIST <hub,...>` | the hub list of the state at the machine's head. A machine named in it is a hub: what it holds itself counts as one whole answer (draft 61) |
| `PARTY <name> <base> <key,...\|->` | a machine or a hub: its base (its last re-root, or entry 0), and the keys that base's re-root lists as vetoed |
| `HOSTILE <hub> <silent\|withholds\|names\|guesses>` | that hub does not answer; or answers, sends no object and names nothing; or names what it holds and sends no object; or ends an answer to an ask it has not read |
| `HELD <machine> <re-root> <key,...> <one\|new> <over\|running>` | a re-root the machine holds: its approving keys; `one` is step 2's form (a veto of an approving key drops it), `new` is step 3's (two tokens and a brand-new signer key: an objection drops it); whether its hold has ended |
| `HUBHAS <hub> <veto\|held> <id>` | what a hub holds at the start: a veto of that key; that held re-root |
| `HUBHAS <hub> obj <re-root> <key,key>` | ... and an objection to that re-root, which marks those two keys (the keys that approved it) |
| `> GIVEN <machine> <re-root>` (among the definitions) | the machine was given that re-root before the case began, and refused or dropped it |

**Events, and what follows them (`>`):**

| Line | Meaning |
|---|---|
| `> SEND <from> <to> <frame>` | a frame goes out. A machine's `ASK` is an event of the case; a hub's frames follow its reading of an ask |
| `RECV <to> <from> <frame>` | a frame in flight is delivered |
| `LOSE <from> <to> <frame>` | a frame in flight is lost |
| `OWNHEAD <hub> <machine>` | the hub sends a `HEAD` of its own (a new session, the 60 seconds, becoming Synced) |
| `PUBLISH <hub> <key>` | a veto of that key reaches that hub; it passes it on |
| `FEED <party> <re-root> <key,key>` | a holder of a signer key of the base gives that party an objection to that re-root, marking its two approving keys |
| `HOLDEND <machine> <re-root>` | that re-root's hold ends |
| `RESTART <machine>` | it restarts |
| `SESSIONEND <machine> <hub>` | the session between them ends, with no restart: what was on its way is lost, and the nonces sent on it count for nothing more |
| `CHECK <machine>` | a machine that is a hub looks at what it holds itself when its hold has ended |
| `BOUND <machine> <hub>` | (the model's own line; no case has one) the machine would ask that hub again, and the model's bound on asks is met |
| `FORGE <hub> <machine>` | a hostile hub invents the frame it sends next |
| `> VETOED <machine> <key>` | a veto of that key is in force there from now |
| `> OBJECTED <machine> <key>` | that key is objected there from now: an objection that marks it was delivered (one line for each key newly marked) |
| `> GIVEN <machine> <re-root>` | it has been given that re-root's bytes |
| `> DROP <machine> <re-root>` | it drops that held re-root for good |
| `> IGNORE <machine> <hub> <n>` | a `HELD_END` that counts for nothing: its nonce is not one the machine sent that hub on this session, or its ask went out before the hold of any re-root the machine still holds had ended (§4.3). Dropped and counted |
| `> WHOLE <machine> <hub> <n>` | that hub's answer to the ask with that nonce is whole: it is counted, for the held re-roots whose hold had ended when that ask was sent |
| `> APPLY <machine> <re-root>` | the held re-root is applied |

**Frames:** `ASK <n>` (`GET_HELD` with that nonce); `VETO <key> <base>` and `OBJ <re-root> <key,key> <base>`
(an `OBJECTION` frame: a veto, or a signer's objection to that re-root with the two keys it
marks, for that base); `RR <re-root>` (an
`ENTRY` or `ENTRY_BIG`); `HEAD`; `END <n> <base> <keys\|-> <objected keys\|-> <held\|->` (`HELD_END`: the
nonce, the responder's base, the keys vetoed in force there, the keys its objections
mark, the re-roots it holds); `GET <re-root>` (`GET_ENTRIES` by name).

**The machine asks again by itself:** when the answer to its last ask to a hub arrives and
is not whole, its next `> SEND m1 <hub> ASK <n>` follows in that step, with no event of the
case between (§4.3: "asks that hub again with a new nonce"). **And it asks by name:** when
an answer names a re-root it was never given, `> SEND m1 <hub> GET <re-root>` follows in
that step too.

**A line no case has:** `RULE by-entry` begins a trace of the model's older rule (drafts 60
to 64: an objection stops the one re-root it names, 64 kept), with its `> FORGOT` and
`> HUBFORGOT` lines. The monitor reads it; the cases are all draft 65's.

**What a harness compares:** every `>` line of the machine (`m1`), in order, and the
machine's state in `at the end` (what it applied, what it still holds, the keys vetoed in
force, the keys objected, and the answers it counted, each as hub and nonce). The hubs' lines
are the case's inputs.

## The values a join case leaves open (`spec-led/sl-cn15`, `16`, `22`, `23`, `33`), fixed here

| What | Its value |
|---|---|
| the world | CV8's (tier1/cv8-invite.json), head e8; the code, `n_J` (the byte `2A` repeated, 32) and `n_A` (the byte `2B` repeated, 32) are `inputs.json`'s join values |
| the address the join comes from (`JOIN_WAITING`'s `addr`, `port`) | 198.18.0.200, port 40000 (`addr[16]` is `::ffff:198.18.0.200`; `port[2]` little-endian) |
| the hostile hub's own record (SL-CN22 step 1) | device seed the byte `5B` repeated; its `n_J` the byte `6B` repeated |
| the joiner's keys | device seed the byte `71` repeated, 32 bytes (the log cases' delta, n = 1), giving the hybrid pair by §1 (`peer_id` `6985c3aeb4f99bdedb13163e1a9ac67e`); X25519 secret the byte `91` repeated, 32 bytes (`S` = `0791f592e9fdf04d44d7e0e23500b6ccf035be69667647589967e6b612a13150`); ML-KEM-768 seed `d ‖ z` the byte `A1` repeated, 64 bytes; `suites` 1. Its proposed record: `name`, `role`, `v4`, `v6` zero, `flags` 0, `counter` 0 |
| SL-CN33, chain 2 | the real chain e0..e7 (CV2's), then X, then the add. **P is e7** (epoch 7, `entry_id` `80f21b880c9f18f5f99ac506accebb68d7393a8e6780190178c771f61cf74bdd`). **X:** an ordinary entry at epoch 8, `prev` = e7's `entry_id` (the position e8 holds), change `0x07`: the leases of the state at e7, [86400, 86400, 86400, 600, 86400, 604800], with the role-4 lease (the fourth value) set to 601; approved by tokA and tokB (`key_index` 0 and 1), co-signed by the active signer key. X's `entry_id` `238e2c5bb1086422bc27b6b0eb3092e6fefd51c6de73e11ae58a0082602662c0`. **Then the joiner's add:** epoch 9, `prev` = X's `entry_id`, change `0x01` with the completed record (the proposed record with name delta, role 4, `v4` 198.18.0.5, `v6` 2001:2:0:5::1 from the invite), approved by tokA and tokB, co-signed by the active key; `entry_id` `f577812b768553318f9f3d8f8607f2a655be9519ed58cd605c4513c7e68887b8` |

Every value in this table is the reference's own choice from its first run (relayed by its builder at K5net's request), taken word for word. The three `entry_id`s and the `peer_id` and `S` are its computed bytes: nothing on this side has reproduced them yet.

## The values draft 38's negative cases leave open (`tier1/neg-cn107`, `neg-cn110`), fixed here

| What | Its value |
|---|---|
| NEG-CN107 variants 1 and 2: `state_hash` | the hash of e3's state: neither change gives a state, so the body carries the parent's |
| NEG-CN110: the two bindings `h1` and `h2` | each keeps the hub's `suites`; the X25519 secret is the byte (`D1`, then `D2`) repeated to 32 bytes and the ML-KEM seed the same byte repeated to 64 (`d`, `z`), as CV11's large entry builds its members' keys |

Both are the reference's readings from its first run of these cases, agreed by K5net.

## The reference's bytes (`ref/`)

`ref/tier1/`, `ref/tier1-neg/` and `ref/spec-led/` hold what the reference
implementation produced for the case files beside them: every object's bytes, digests,
signatures and ids, and its verdicts. **They are copied by name, unchanged, from the
branch `k5p-ref`** (`tools/k5p-ref/vectors/control/`): the vector
files only. Nothing else of that branch is read by whoever builds the other
implementation. ML-DSA-65 signatures in them use the fixed `rnd` of 32 zero bytes
(§12); production signing never does. `ref/tier1/cv11.json` and `cv11.txt` are from
an earlier commit of the same branch, which adds `big4` and the file `f4`; `ref/tier1-neg/neg-cn104` to `neg-cn110` (draft 38's
rows) are. `ref/tier2-kb/` (case 05 at that commit; 14, below; 03, 07, 08, 11, 18 and 23, where their vetoes name entry 0 as the base) and
`ref/tier2-ks/` (08, 09) are the reference's outputs for those tier 2 cases at the same
commit: taken for the vetoes and the signer objections they hold. `ref/tier1/cv17` is from
an earlier commit. `ref/tier1/cv10` (both files) and `ref/tier2-kb/t2-kb-14` are: made again for control draft 65, whose objection is version 2 and names its two approving keys (3,539 bytes). `ref/mldsa-edge/` (`z-bound`, `hint-noncanonical`) is from
an earlier commit: ML-DSA-65 signatures made by the reference's own FIPS 204 signer with
one check left out, which a conforming verifier must refuse (and one just inside the
bound, which it must accept). The signer itself conforms; only its fixture generator
skips the check on `z` or re-encodes a hint. Each file's `about` and `how` fields say so. A file's own `about` line names the spec draft
and case-file commit it was generated from.

`ref/node/cn136-site-cut.json` and `ref/node/cn138-lost-record.json` are (control draft 56). The first is the reference's record of control
draft 55's row CN136, three machines on one clock (the next section says how to read it).
No case file of ours exists for that row: the reference wrote this record from the spec
and its own grammar, and our node's simulated network replays it.

`ref/node/node-notice.json`, `node-pass.json`, `node-hub-heartbeat.json`, `node-return-path.json` and `node-join.json` are: five more records in the same grammar (a notice, a pass, a hub that accepts a heartbeat from a member and pushes it to every peer, the way a result goes back, and a join through a hub). `ref/spec-led/sl-cn15.json` is from the same commit: it names step 1's sender, charlie; its bytes and outcomes are as before.

`ref/node/node-invite-withdraw.json` (control drafts 66 and 67): an issuer withdraws an invite with `INVITE_END`, and the withdrawn `INVITE` is sent again in both orders of row CN149 (before a new invite holds its name, and after).

`ref/node/node-submission.json`, `node-signer-restart.json`, `node-signer-fork.json` and `node-signer-time.json` are (control drafts 68 and 69): four records of the signer's machine in the same grammar. A submission crosses a member, a hub and the signer, and its result comes back the way it went; a signer restarts and catches up (its `HEAD`, `GET_HELD` and `TIME` asks at once, its first heartbeat from the saved time, and one at once when the evaluation moves its time); a signer that holds a fork proof (row CN151); and the two cases of row CN152. No test here replays them yet.

`ref/node/node-objection-reroot.json` (control draft 70): row CN153, an objection across a re-root, on three KB machines. A re-root that keeps both tokens and the signer key keeps the objection; one that replaces a token drops it, and the same bytes given again mark nothing; at the standby switch the old active key's objection is dropped and the standby's is kept. At the same commit, `node-signer-restart.json` and `node-signer-time.json` changed only in their `spec` field, which now names draft 69. No test here replays these records yet.

From an earlier commit (control drafts 71 to 73): `node-hub-push.json` (row CN154: a hub pushes a member's heartbeat back to it and a role-5 sender's to every other peer only) and `node-signer-window.json` (row CN155: a network submission 150 seconds after a hub's `HEAD` is co-signed and 151 is refused; `HEAD` every 60 seconds counted per session from each side's own last send) are new. `node-signer-time.json` and `node-signer-restart.json` are remade: the signer is caught up at a hub's whole answer, hubs take the heartbeats they are sent and report the newest they hold, each hub hands the signer its newest heartbeat at a new session (dropped there), and `HEAD`s go every 60 seconds. `node-signer-fork.json` replaces its two hand-added `HEAD`s with the 60-second exchanges. Every other node record gains only a note on the order of sends when one step sends one frame to several peers; that order is the reference's, not a spec rule. At an earlier commit (control draft 75), `node-signer-restart.json` delivers within each second: the `HEAD`s of second 65 and the heartbeat of second 68 now have their `RUN` between them. At an earlier commit (control drafts 76 and 77): `node-signer-fork.json` has the signer pass the proof on to every hub, the sender included, send the stored entry again before the result of a repeated body, and send the re-root's heartbeat after its entry and result; `node-submission.json` and `node-notice.json` no longer send an entry or a notice back to the session it came on.

## The log format of a node-network record (`ref/node/`)

A record of SEVERAL machines on one clock, each of them the time machine of a time case
(the section "The log format of a time case" above), with a machine's name where a time
case has `M`. `ref/node/cn136-site-cut` has two hubs `ha` and `hb` and a member `M` whose
hub list is those two, and two halves, `(a)` and `(b)`, each a whole log from the same
beginning. The grammar is the reference's (its file's `grammar` and `readings` fields
are the authority); it is the time cases' and these lines:

| Line | Meaning |
|---|---|
| `SIGNER <hub> <heartbeat>` | the signer's heartbeat arrives at that hub on the hub's session with the signer. It is not a hand-over to `M`, and at a hub it counts toward nothing |
| `HUBGIVE M <heartbeat> <hub>` | as in a time case: that hub hands `M` the heartbeat on its session with `M` |
| `TICKS <n>` | `n` seconds pass on every machine's clock; each machine's `est` is on disk as it was at the last multiple of 60 seconds from the beginning, or as an accepted heartbeat last raised it (control §6.3, draft 56), whichever is later |
| `CUT` | every machine stops and starts at the same instant (control §6.3 rule 3 for each) |
| `LOSE <machine>` | right after `CUT`: that machine's record of the newest heartbeat, `top` and rule 7's flag was lost in the cut (they are ONE record, control §6.1). It started without it: it holds no heartbeat and hands none, the flag is clear, and its `top` starts again from its saved `est` |
| `SESSION <hub> M` | a new session between the two. `> HAND <from> <to> <heartbeat\|nothing>`: what each side hands the other (control §6.1), each followed by the receiver's answer |
| `> TIME <machine> <top> <est>` | after every event, one for each machine; then `> LEASE M` |

**`LOSE` loses the whole record,** and `k5-node`'s one `Top` file is that record: our
node's simulated network replays this file line for line, `hb`'s lines too. Since control
draft 56 the `est` on disk is never below `top`, so the hub that lost its record starts
with `top` and `est` at the heartbeat's `issued` again (1000 1000), holds nothing, and
refuses the heartbeat `M` hands it as not newer. (Two earlier forms of this record exist
in the reference's history: one that lost the bytes alone, and one in which the saved
`est` was still 900 and the hub accepted `M`'s heartbeat. The second showed the hole draft
56 closed: a saved `est` older than a heartbeat the machine had accepted.)
