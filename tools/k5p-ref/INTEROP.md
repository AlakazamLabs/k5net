# K5P live interop: the reference and k5-p over real UDP (job 83: the design, revised for the authors' rulings)

This file is the whole contract between a K5P implementation and the interop driver. An implementation that serves the
**peer protocol** below can be paired with any other that does, and the driver runs each scenario between them over UDP on
loopback, compares everything both say, and reports the first difference. Nothing here depends on how either side is
built. It is written from `spec/k5p-v1.md` draft 68; section numbers (§) are that file's.

The words MUST and MUST NOT are used as in the spec.

## 1. The shape

```
            stdin/stdout (lines)                         stdin/stdout (lines)
   driver <----------------------> peer A        driver <----------------------> peer B
      |                              | UDP                                       | UDP
      +--------- relay sockets <-----+------------------------------------------+
```

- **Two peers, A and B,** each a process the driver starts. A peer speaks the line protocol of §3 on its stdin and stdout
  and sends and receives K5P datagrams on one UDP socket bound to `127.0.0.1`. It writes nothing else to stdout; stderr is
  free for its own logs (the driver keeps the last 200 lines of each for a report).
- **The driver's relay.** No datagram goes straight from A to B. Each peer sends to addresses the driver gives it, which
  are the driver's own relay sockets; the driver forwards, holds (latency), drops (loss), duplicates or replays, and injects
  datagrams of its own (an attacker, a replay from another address). So every datagram on the wire passes through the
  driver, which checks that its bytes are exactly what the sender reported (§4.1).
- **Logical addresses.** K5P keys cookies, budgets, the duplicate filter, `small_path` and the replies' destinations by
  source address and port (§4.6, §4.8). On loopback every source is `127.0.0.1`, so the driver gives each peer a map: each
  real endpoint it will see stands for a **logical** address and port, and the peer uses the logical one everywhere K5P
  uses an address (it computes the cookie from it, keys its budgets by it, and sends to the real endpoint mapped to it).
  With the map, the bytes on the wire are those of §10: V1's initiator is `192.0.2.1` port 51820, its responder
  `198.18.0.2` port 40000.
- **The clock.** A peer runs in one of two modes (§3.6). **Stepped:** the peer has no clock of its own; the driver tells it
  the instant, in whole milliseconds, and the peer does exactly what §10's "clock is an input" rule says a machine does at
  that instant. Every byte is then reproducible and is compared. **Wall:** the peer runs its own continuous clock and reads
  its socket by itself; only a smoke scenario (S13) uses it.
- **Randomness is an input too.** A peer draws no random value of its own. Every value §10 lists as a fixed input, and
  every later draw, is asked of the driver (§3.4), which answers from the scenario. So a run's bytes are a function of the
  scenario alone, and two implementations agree byte for byte or one of them is wrong.

## 2. Values on the line

- A line is UTF-8 text ending in `\n`, at most 1 MiB. Fields are separated by one space. A field is a bare word or
  `key=value`; a value never contains a space.
- **Bytes** are lowercase hexadecimal, two digits a byte, no separator; the empty byte string is `-`.
- **Times** are whole milliseconds since the scenario's `t = 0`, as a decimal integer (§10: the clock is whole
  milliseconds; 250 ms is `250`, 1 s is `1000`).
- **Integers** are decimal. **Booleans** are `0` or `1`.
- **An address** is `ip:port` for IPv4 (`192.0.2.1:51820`) and `[ip]:port` for IPv6 (`[2001:2::2]:40000`), the IP in its
  shortest standard text form (RFC 5952 for IPv6).
- **A session** is named by its local index: the four wire bytes in hex (`0a0b0c0d`), as §4.1 says an index is.
- **A step code** names the rule that dropped something, in the spec's own numbering: section, then step or rule, as
  `4.1/2` (§4.1 step 2: `mac1`) or `6/replay`. §8 lists the codes an interop peer MUST use.

## 3. The peer protocol

The driver writes one **command** line and then reads lines until the command's terminator. Commands are strictly
sequential: the driver never writes a second command before the first's terminator, except the `GIVE` answer to a `NEED`
(§3.4), which the peer waits for. A peer MUST flush stdout after every line it writes.

Every command is answered with zero or more event lines (§3.7) and exactly one terminator: `OK` for a command that
completes, `END ...` for `TURN`, or `ERR <word> <text...>` for one the peer cannot do. On `ERR` the driver stops the
scenario and reports it (§6); a peer MUST NOT answer `ERR` for a K5P drop, which is an event (`RECV ... verdict=dropped`).

### 3.1 Opening

| Command | Answer | Meaning |
|---|---|---|
| `HELLO 1` | `HELLO k5p-interop 1 impl=<word> version=<word>` then `OK` | the protocol version is 1; `impl` names the implementation (`k5p-ref`, `k5-p`) |
| `QUIT` | `OK`, then the process exits with status 0 | |

### 3.2 The world

Each is answered `OK`. They come before `START`, in this order: `NETWORK`, then the `IDENTITY` lines, then the roster
lines, then the optional `PAIRKEY`, `INVITE` and `MAP` lines.

| Command | Meaning |
|---|---|
| `NETWORK id=<32 bytes> epoch=<n> head=<8 bytes>` | the `network_id` and the roster epoch and head this machine puts in payload 1 and payload 2 |
| `IDENTITY <name> s=<32 bytes> kem_seed=<64 bytes> ed=<32 bytes> mldsa=<1952 bytes>` | a machine's static X25519 secret, its static ML-KEM key generation seed `d ‖ z`, and its device public keys. The peer derives `S`, `(ekS, dkS)` and `peer_id` (§2). It is told every machine's identity, its own and the others' (a peer uses only the public parts of another's: `S`, `ekS`, `peer_id`) |
| `MEMBER <name>` / `HUB <name>` | a member or a hub of the roster (§2), by an identity's name |
| `ADMIT <name> yes\|control-only\|no` | the control plane's answer for that machine (§2's `admit`); `yes` if not given. Also allowed after `START`, as a hand action (§3.5) |
| `PAIRKEY peer=<name> slot=current\|previous key=<32 bytes> role=R\|O` | a stored pair key with that peer, as if an exchange had made it and been acknowledged (§8.3); the pair-key machine is Idle. The `pair_key_id` is derived (§8.2). There is no pending slot and no Done state here: a scenario that needs a pending key, or a machine in Done, runs V8 first (S2) |
| `INVITE code=<20 characters>` | a live, unbound invite at this machine (a hub), with its `invite_id` and `join_psk` derived from the code (§4.9) |
| `MAP logical=<address> real=<address>` | a datagram from the real endpoint is taken as from the logical one, and a datagram the peer sends to the logical one goes to the real endpoint. Every address a peer sends to, or receives from, is mapped; a datagram from an unmapped endpoint is a fault of the driver, and the peer answers it with `ERR unmapped` at its next `TURN` |

### 3.3 Starting

`START name=<A|B> me=<identity> peer=<identity> suites=<list> peer_suites=<list|-> lanes_offered=<1..8>
lanes_max=<1..8> hub=<0|1> load_rate=<n> clock=stepped|wall logical=<address> [join=<invite code>]`

The peer makes its machine: it is `me`, its one peer is `peer` (the peer's logical address is given by a `MAP`), it offers
`lanes_offered` in its INITs and agrees at most `lanes_max` (the two may differ; every scenario here gives 2 and 2, and a
peer MAY answer `ERR unsupported` to other values), it is a hub if `hub=1`, and its load rule uses
`load_rate` (§4.6; §10's vectors use 1000, N63 uses 4). `logical` is its own logical address (what its cookies are for).
With `join=` the machine is a joiner (§4.9): its handshakes are join handshakes under that invite code. It binds a UDP
socket on `127.0.0.1`, any port, and answers `READY port=<n>` then `OK`. Under `clock=stepped` it then does
nothing until a `TURN`.

**Suites (K5P draft 88, §4.1).** `suites` is the list of the machine's own roster record and `peer_suites` the list of
the record it holds for its peer: suite numbers joined by commas, `1,2` or `2` (or `1`, a record written against
`k5p-control-v1.md` §3.3). The suite of its INITs follows from the two by §4.1 and from nothing else (suite 1 if both
list it, else suite 2 if both do, else none: no INIT and a status line), and it answers an INIT in any suite of
`suites`. `peer_suites=-` is allowed only with `join=`: a joiner that holds no record of its hub, whose handshakes are
in suite 2 (§4.9). There is no `suite=` (a peer answers `ERR unsupported` to one): no setting chooses the suite. **A run
"in suite 1" gives both peers `suites=1,2 peer_suites=1,2`, and a run "in suite 2" gives both `suites=2
peer_suites=2`;** a joiner is given its hub's list, so it is a joiner that holds its hub's record (K5P L706).

### 3.4 Randomness

When the peer needs a random value it writes `NEED <label> <length>` and reads one line, `GIVE <bytes>`, of exactly that
length; anything else is a protocol error (`ERR give`). A peer MUST ask for every random value K5P uses, by these labels,
and for no other purpose:

| Label | Length | What | §10's set-1 value (V1) |
|---|---|---|---|
| `e_i` | 32 | an INIT's ephemeral X25519 secret | `03…` |
| `kem_eph` | 64 | an INIT's ephemeral ML-KEM key generation seed `d ‖ z` | `05…` |
| `index_i` | 4 | an INIT's `sender_index`: each draw, a value in use locally drawn again (below) | `0a0b0c0d` |
| `e_r` | 32 | a RESP's ephemeral X25519 secret | `04…` |
| `index_r` | 4 | a RESP's `sender_index`: each draw, as `index_i` | `0e0f1011` |
| `kem_m` | 32 | a RESP's encapsulation randomness `m` | `08…` |
| `bk` | 32 | a biscuit key, at the start and every 120 s (§4.4) | `12…` |
| `rk` | 32 | a cookie key, at the start and every 120 s (§4.6) | `13…` |
| `cookie_nonce` | 24 | a cookie reply's nonce | `14…` |
| `xid` | 8 | a pair-key exchange's `xid` (R) | `19…` |
| `pair_m_R` | 32 | R's encapsulation randomness for `PK1` | `0b…` |
| `pair_m_O` | 32 | O's encapsulation randomness for `PK2` | `0c…` |
| `jitter` | 1 | the jitter byte of §9.1's back-off, drawn each time a back-off wait is set: after a give-up, and after a handshake that completes restricted, which §9.1 counts as one (N48) | `00` |

**An index in use (drafts 65 and 66, §4 "unused locally").** A value is in use when it is the index of any session the machine
holds, with any peer and of any kind and state (one whose initiator still waits for its ACK included), or the
`sender_index` of a handshake of its own in progress. A peer that is given a value in use asks again (`NEED index_i 4` or
`NEED index_r 4` once more), as often as it takes, **before it draws anything else for that message and before it builds
it**: it never sends an INIT or a RESP under an index in use, and a clash never makes it give up or put off the attempt.
**The cap (draft 66): it asks at most 32 times more.** When the first value and the 32 further ones are all in use it
stops: an initiator starts no attempt (no `INIT`, no `hs-start`; a standing want stays), a responder drops the INIT with
no answer (`RECV ... verdict=dropped step=4/index`). Each time it counts it and raises an alarm
(`EVENT ... alarm what=randomness`; `STATUS alarms` counts it). So a peer writes at most 33 `NEED index_i` or
`NEED index_r` lines for one message.
Two RESPs out at once under one index are not a clash at the responder (it keeps nothing for a RESP it has sent, §4.4);
§4.5 step 5 drops the CONF that would make a second session under that index (N67).

**The jitter byte.** §9.1 (draft 67) adds `⌊w × b / 1020⌋` ms to a back-off wait of `w` ms, `b` the byte: nothing for
`00`, a quarter for `ff`. A peer MUST take any byte. §10 fixes it at `0x00` for the vectors, and the driver gives `00` in
every scenario here.

**The table's rows are not the draw order.** Which values each message draws, when, and in what order is K5P §10's list
(draft 71, L702: "What a machine draws, and in what order"): a value is drawn when the message that uses it is built and
not before; a resend draws nothing; at a start or a rotation `bk` then `rk`; an INIT its index (again while in use),
`e_i`, then `kem_eph`; a RESP its index, `e_r`, then `kem_m`; a cookie reply its nonce only; a `PK1` with a new `xid` the
`xid` then `pair_m_R`; O's `PK2` `pair_m_O`; a back-off one `jitter` byte each time a wait is set.

The driver answers from the scenario's table: each label is a list consumed in order, the last value repeating. **The
order and labels of the `NEED` lines are compared like everything else** (§5): an implementation that draws an extra value,
or draws them in another order, is shown at the first such line. `bk` and `rk` are drawn at `START` (and again at each
rotation, every 120 s from the `START`, §4.4, §4.6, §5), so a peer's first `NEED` lines are `bk` then `rk`.

### 3.5 Hand actions

A hand action is something the scenario has the machine do: §10's "by hand". Under `clock=stepped` it is queued and done
in the machine's first turn at the next `TURN` instant (§3.6), after the datagrams delivered in that turn and before the
machine is asked what is due, exactly as §10 says. Each is answered `OK` when queued.

| Command | Meaning |
|---|---|
| `HAND HANDSHAKE` | start a handshake with the peer now (§9.1: by hand, not held by the back-off, counted in the status) |
| `HAND SEND lane=<n> class=0\|2 data=<bytes>` | a packet from the TUN for the peer: §9.1's "something to send". On a session with a hub nothing is sent (K5P §6, draft 75: refused at the sender); the reference writes `EVENT … not-sent … step=6/hub`, not compared |
| `HAND CONTROL ctype=<1 byte> body=<bytes> [session=<index>]` | a control frame for the peer (§8.1), on the named session or, with none, the one the machine would use |
| `HAND PHASE lane=<n>` | the sender of that lane moves to its next phase at its next packet (§7), as if 60 s had passed |
| `HAND REFRESH` | R starts a pair-key exchange (a trigger, §8.4) |
| `HAND LOAD on\|off` | force "under load" on, or leave it to the rule (§4.6) |
| `HAND SMALL addr=<address> on\|off` | set or clear the `small_path` mark for an address (§4.8) |
| `HAND ADMIT <name> yes\|control-only\|no` | the control plane's answer changes (§2, §9.1, §9.3) |
| `HAND LEASE out\|back peer=<name>` | this machine's lease for that peer runs out or returns (K5P §2, §5; drafts 69 and 73): `admit(peer)` is `control-only`, or `yes` again. At `back`, a control-only session made so by the lease is a normal session from that moment (a `promote` event, §3.7); nothing is sent because of it. `ADMIT … control-only\|yes` gives the same answer; `LEASE` says why |
| `HAND SUSPEND peer=<name> on\|off` | at a hub (`hub=1`; elsewhere `ERR unsupported`): a suspension of that member comes into force here (every session with it erased, `erase why=admit`; the pair key kept, so its next handshake gets the door, K5P §2) or ends here (one last `HEAD`, `ctype` 0x10, on each door session with it, then each door erased, `erase why=door`; K5P drafts 69 and 72). **That `HEAD`'s body is 89 bytes, control §8.1's `HEAD` with these fields, the same in every scenario** (the scenarios hold no roster log, and K5P reads none of the body): `epoch[8]` = 1 (`0100000000000000`, little-endian), `head[32]` = 32 bytes of `0x48`, `reroot[32]` = 32 zero bytes, `est[8]` = 0, `top[8]` = 0, `frozen[1]` = 0. In hex: `0100000000000000` `48` ×32 `00` ×49 |
| `HAND SUSPEND me on\|off` | at a member: it learns that a suspension against it is in force (its sessions with a hub are the door at its end from then, K5P §2, draft 72), or its suspension ends here (its door erased, `erase why=door`, and a handshake with the hub at once, `hs-start why=door`; draft 69) |
| `HAND RESTART keep_keys=<0\|1>` | the process restarts: every session, handshake, budget and filter goes; new `bk` and `rk` are drawn; pair keys stay if `keep_keys=1` (§8.3, §8.4) |

### 3.6 The clock

**Stepped.** `TURN t=<ms> recv=<n>` is one turn of this machine at instant `t` (§10: "a turn is one such pass of one
machine"). In it the machine, in this order:

1. reads exactly `n` datagrams from its socket, in the order they arrive, and takes each as delivered at `t` (a `RECV`
   line each). It MUST NOT read its socket at any other time. If fewer than `n` arrive within 2 s of real time, it answers
   `ERR recv`.
2. does the hand actions queued since its last turn, in the order given.
3. runs every timer due at or before `t`, in §10's order (the handshake's own timers; a `DEAD_AFTER` attempt after a
   back-off; each session's in ascending order of local index: `REJECT_AFTER`, `KEEP_PREVIOUS`, a lane's erasure of its
   previous key, `KEEPALIVE_AFTER`, `DEAD_AFTER`; the pair-key exchange's). **§10's step (0) (K5P draft 70), the
   rotation of `bk` and `rk` and the end of a previous static key's 24 hours, comes first in the turn, before step 1's
   datagrams** (§5).
4. writes the event lines of all that, in the order they happened, and ends with
   `END t=<ms> next=<ms|none>`, where `next` is its earliest deadline after this turn (§10: "a deadline is the earliest
   instant at which any of its timers is due"), or `none`.

`t` never goes back. A `TURN` at an instant at which the machine has nothing to do still answers `END`. The driver runs
§10's schedule: at each instant it gives turns to A then B, each with the datagrams delivered to it since its last turn,
until a round in which neither sent anything; then it moves to the next instant, the earliest of the two `next`s, the
next held datagram's arrival, and the scenario's next hand action.

**Wall.** The peer runs its own continuous clock (`t = 0` at `START`), reads its socket by itself, and writes event lines
as things happen, each with its own `t`. Hand actions are done at once. `TURN` is not used; `SYNC` is answered `OK` once
every event so far has been written.

### 3.7 Events

Each line names what happened at the machine; `t` is the instant.

| Line | When |
|---|---|
| `SENT t=<ms> to=<address> bytes=<bytes>` | a datagram is written to the socket (to the logical address; the peer sends it to the mapped real one) |
| `RECV t=<ms> from=<address> bytes=<bytes> verdict=delivered` | a datagram is taken: a handshake message that moved some state or was answered, or a transport packet that authenticated and was handed up (or was an empty keepalive) |
| `RECV t=<ms> from=<address> bytes=<bytes> verdict=dropped step=<code>` | a datagram is dropped (§0: no reply, no state change), by the rule named |
| `RECV t=<ms> from=<address> bytes=<bytes> verdict=refused step=<code>` | a transport packet that authenticated, so its replay window moved, and was then refused by the rule named: a `ctype` a session does not carry (`4.9/ctype`), a class or lane a limited session does not carry (`6/limited`), IP with a hub (`6/hub`), a malformed control frame or an unknown `ctype` (`8.1`, `8.1/ctype`) |
| `EVENT t=<ms> hs-start index=<index> why=<word>` | a handshake starts (`why`: `hand`, `send`, `rekey`, `dead`, `commit` (§8.5), `want`, `phase250`, `door`: a member whose suspension has ended, K5P §2) |
| `EVENT t=<ms> hs-resend index=<index> what=init\|conf\|cookie-request\|fragments` | a §9.1 resend |
| `EVENT t=<ms> hs-end index=<index> why=giveup\|abandon\|admit\|oldkey` | a handshake is erased without a session |
| `EVENT t=<ms> est local=<index> remote=<index> kind=normal\|restricted\|control-only\|join lanes=<n> role=i\|r` | a session is Established at this machine |
| `EVENT t=<ms> erase local=<index> why=<word>` | a session is erased (`why`: `reject`, `keep-previous`, `restricted-after`, `slot`, `normal-established`, `integrity`, `wrong-tag`, `admit`, `oldkey`, `fifth-previous`, `door`: a door session at either end when the suspension ends there, K5P §2; written before the `hs-start why=door` it leads to) |
| `EVENT t=<ms> promote local=<index> to=current\|previous` | a control-only session made so by the lease becomes normal when the lease returns (K5P §5, drafts 69 and 73), and is current or previous by §5's rule. Written before the `current` line of the same instant. A door is never promoted |
| `EVENT t=<ms> current local=<index>` | the current session changes (§5) |
| `EVENT t=<ms> phase local=<index> lane=<n> dir=send\|recv phase=<n>` | a lane's phase moves (§7) |
| `EVENT t=<ms> deliver local=<index> lane=<n> class=<n> what=ip\|control\|empty\|probe data=<bytes>` | a packet's plaintext is handed up: to the TUN (`ip`, without padding: the inner IP header gives its length), or a joined control message (`control`: `data` is `ctype ‖ body`). **Pair-key frames (`ctype` 0x01 to 0x06) get no `deliver` line**: their effect is shown by `pk` events |
| `EVENT t=<ms> cookie stored addr=<address>` / `EVENT t=<ms> small addr=<address> on\|off` | §4.6, §4.8 |
| `EVENT t=<ms> load on\|off` | the responder's "under load" changes (§4.6) |
| `EVENT t=<ms> pk state=<Idle\|AwaitPK2\|Done\|AwaitPK3> [key=<pair_key_id>]` | the pair-key machine's state changes; `key` when a key is committed or made pending |
| `EVENT t=<ms> alarm what=<word>` | an alarm in the status (`wrong-tag`, §8.6; `randomness`, §4: 33 index draws all in use) |

A peer MAY write more `EVENT` kinds; the driver keeps and shows them and compares only those above.

### 3.8 Inspection

| Command | Answer |
|---|---|
| `HELD` | one `HELD <scope> <name> ...` line per scope, then `OK`: the names (never the values) of the secrets the machine holds now. Scopes and names below |
| `STATUS` | `STATUS <key>=<value>` lines, then `OK`: at least `load_rate`, `load_rate_measured`, `hand_handshakes`, `alarms` |

`HELD` scopes and names (draft 63's rule, §4.5 and §7; N64):

- `HELD handshake <index>`: of `e_i`, `dk_i`, `ck`, `k`, `rmk`, `ss` (an initiator's handshake not yet Established).
  **From the CONF to the ACK it is still the handshake's scope:** an initiator that has sent its CONF and waits for the
  ACK lists what it holds for that session here, under the handshake's index, with the session's own words below
  (`c_i2r` … `key<L><dir>:<p>`); the `HELD session` line for that index starts at the ACK;
- `HELD responder`: of `e_r`, `ss`, `ck`, `rmk`, `psk` (MUST be empty after a RESP is sent, §4.2), and `bk` (its biscuit
  key, the stated exception);
- `HELD session <index>`: of `c_i2r`, `c_r2i`, `exporter` (MUST be empty once the session is made), then one word per lane
  and direction: `send<L>:ls<p>` (exactly one), `recv<L>:ls<q>` for each lane secret it holds (`q` above the current phase,
  look-ahead included), and `key<L><dir>:<p>` for each key held (`dir` is `s` or `r`);
- `HELD pairkey`: of `ss_R`, `ss_O`, `pm`, `tag_key`, `pending`, `current`, `previous`.

## 4. The driver (the reference's side)

`tools/k5p-ref/interop/driver.py` runs a scenario between two peers; `tools/k5p-ref/interop/peer_ref.py` is the
reference's peer, serving §3 from the reference's machines (`k5pref.clock`'s clocked machine for the stepped mode). Both
are Python standard library only, like the rest of the reference.

```
python3 -I interop/driver.py --scenario S1 --a "<command for peer A>" --b "<command for peer B>" [--suite 2] [--out DIR]
python3 -I run.py interop                                                        # ref-ref: writes the oracle, interop/oracle
python3 -I interop/driver.py --all --b "<k5-p peer>" --compare interop/oracle    # ref-k5p, every scenario and suite
python3 -I interop/driver.py --all --a "<k5-p peer>" --compare interop/oracle    # k5p-ref
```

For each scenario the driver:

1. starts both peers, sends `HELLO`, the world and `START`, and opens one relay socket per logical address in the
   scenario (each peer's, and each attacker source's), each bound to `127.0.0.1`;
2. runs §3.6's schedule, forwarding each datagram a peer sends to the peer whose logical address it was sent to, after the
   scenario's latency, unless the scenario drops it, and injecting the scenario's own datagrams at their instants (from the
   relay socket of the logical source they claim);
3. records the **transcript**: every line each peer wrote (`NEED`, `SENT`, `RECV`, `EVENT`, `HELD`, `STATUS`, `END`), each
   tagged with the peer's name and the instant, and every datagram the relay saw;
4. checks the transcript (§4.1), and compares it with the oracle's (§5).

### 4.1 What the driver checks within one run

- **The wire.** Each datagram the relay receives MUST equal, byte for byte and in order, the `SENT` line the sending peer
  wrote for it; each datagram the relay forwards MUST appear as that peer's `RECV` line in the turn it was delivered in.
- **The scenario's own assertions** (§7): each is a predicate on the transcript (a verdict, a step, an event, a `HELD`
  list).
- **The committed vectors.** Where a scenario reproduces one (§7 names them), the datagrams on the wire MUST equal the
  vector's bytes.

### 4.2 Oracle runs

Each scenario is run three times: **ref–ref** (the reference as A and as B), **ref–k5p** (A the reference) and
**k5p–ref** (B the reference). The ref–ref transcript is the oracle. (k5p–k5p is a fourth run the driver can make; it is
not needed to find a disagreement.) A scenario passes when both mixed runs are equal to the oracle in every compared line
(§5) and pass §4.1.

## 5. What is compared

Lines are compared in order, per peer, per instant:

- `NEED`: the label and the length.
- `SENT`, `RECV`: every field. A `RECV` with `verdict=dropped` compares its `step`.
- `EVENT`: the kinds of §3.7 and every field they list.
- `HELD`, `STATUS`: every name, as a set within each scope.
- `END`: `t` and `next`.

**Order.** A peer's lines are cut into **inputs**: each `RECV` line begins one (that datagram and what it caused), and
the rest of a turn (its hand actions and its timers) is one more; a command other than `TURN` is one input. Within one
input, the `SENT` lines are compared in their order, and the `EVENT` lines in theirs, **as two separate streams**: an
implementation that writes an event before or after the datagram it goes with is not a difference. `NEED` lines are a
third stream, in order, **per turn** rather than per input: a peer writes a `NEED` while it works on a datagram, before it
can write that datagram's `RECV` line (which carries the verdict). The inputs themselves, the `RECV` lines and the `END` lines are compared in order. The two
peers' lines are compared separately (their interleaving is fixed by §3.6's schedule anyway).

**`next=`.** It is the earliest of **§10's timers** only (K5P draft 70, §10 L675: an instant at which the machine, with
nothing arriving and nothing done by hand, must send a packet, start or give up a handshake, or erase a key). They are:
the handshake's; a `DEAD_AFTER` attempt after a back-off; each session's `REJECT_AFTER`, `KEEP_PREVIOUS`,
`KEEPALIVE_AFTER` and `DEAD_AFTER`; **a lane's erasure of its previous key, 3 s after the first packet under its current
key (§7)**; the pair-key exchange's, and **O's check of an old key at a session's 5 s mark only when it can fire there**
(the key 26 hours old at the mark or the process restarted since it was made, O Idle, no `PK1` on that session, no
`PK_REQ` sent on it; a fresh key makes no deadline, §8.4); **the rotation of `bk` and `rk`**, every 120 s from the
`START` (or the `HAND RESTART`), key `n` at `n` × 120 s (§4.4, §4.6); and **the end of a previous static key's 24
hours**, which erases that key and the sessions made with it (§2). **Excluded, and not to be reported in `next`:** what
is only read the next time it is used: the duplicate filter and the budgets (§4.6), the cookie's age (§4.6), the
reassembly table and the seen-set (§4.8), the `small_path` mark's 10 minutes. A peer keeps or drops those when it next
looks. **The rotation and a static key's end come first at their instant** (§10 step (0)), before that instant's
datagrams: the `NEED bk` and `NEED rk` of a rotation are the first lines of the turn at its instant (every rotation due,
in order, `bk` then `rk`), and an INIT that arrives at exactly 120 s is answered under the new key. S14 crosses one.

## 6. How a disagreement is reported

The driver stops at the **first** compared line that differs from the oracle's and writes `REPORT.md` and `REPORT.json`
in the output directory:

```
scenario:   S5 (rekeys to phase 3 on two lanes), suite 2
run:        ref–k5p (A = k5p-ref, B = k5-p)
where:      peer B, t = 61000 ms, line 47 of B's transcript (the 3rd line of B's turn at t = 61000)
oracle:     RECV t=61000 from=192.0.2.1:51820 bytes=0600010321222324...   verdict=delivered
got:        RECV t=61000 from=192.0.2.1:51820 bytes=0600010321222324...   verdict=dropped step=7/phase
datagram:   the 12th datagram on the wire, A -> B, sent at t = 61000 (both runs carry the same bytes, shown in full below)
before it:  the 5 lines before, equal in both runs
peers:      the last 50 lines of each peer's stderr
```

- **Both sides' bytes in full:** when the differing line is or concerns a datagram, the report gives the datagram's whole
  bytes in both runs, and, when they differ, the first differing offset and the field there by the spec's layout (for
  example "offset 1340: RESP `mac1`").
- **The kind of difference:** `bytes` (the wire differs), `verdict` (one took what the other dropped), `step` (both
  dropped, by different rules), `event`, `held`, `timing` (`END`'s `next`, or a line at another instant), `need` (a
  random value asked for in another order), `missing`/`extra`, or `protocol` (an `ERR`, a malformed line, a timeout).
- **Exit status:** 0 when every scenario run passed; 1 at the first disagreement; 2 for a fault of the driver or the
  environment (a peer that did not start, a port that did not bind).

## 7. The scenarios

Each runs in both suites unless it says otherwise, and in both roles: as written (A the initiator where one is named),
and with the two implementations swapped. The identities are §10's: **I** (`s = 01…`, KEM seed `06…`, device keys `15…`
and `17…`) and **R** (`s = 02…`, KEM seed `07…`, device keys `16…` and `18…`); `network_id = 09…`, epoch 7, head `1a…`.
`peer_id(I) > peer_id(R)`, so I is O and R is R in every pair-key exchange (§8.2). A is I at `192.0.2.1:51820`, B is R at
`198.18.0.2:40000`, both members, `lanes_offered = lanes_max = 2`, `load_rate = 1000`, unless a scenario says otherwise.
Randomness: §10's set 1 for handshake 1 and §10's pattern for every later handshake `k` and exchange `k` (§10, "How they
are numbered").

| # | Scenario | Steps | Both ends must agree on, beyond §5 |
|---|---|---|---|
| S1 | **V1**: a first contact | A: `HAND HANDSHAKE` at 0, on a relay with 1 ms latency; the run ends at 4 ms, when A has the ACK (at no latency V8 and V2 follow within the same instant, and `HELD` could not be read between them) | the INIT, RESP, CONF and ACK bytes of `vectors/v01-restricted.json`; a restricted session with 2 lanes at both ends; `HELD` after the ACK as N64 says of a restricted session |
| S2 | **V1, V8, V2** | S1, then the exchange R starts on the restricted session (§8.5), then A's handshake naming the new key (§8.5) | V8's `PK1`, `PK2`, `PK3`, `PK_ACK` bytes and the `pair_key_id` (`v08-pair-key.json`); V2's bytes (`v02-pair-key-named.json`); a normal session; the restricted one erased at both ends; `HELD` as N64 (`n64-held-secrets.json`) |
| S3 | **a cookie under load** (V4, V5) | B: `HAND LOAD on` at 0; A: `HAND HANDSHAKE` at 1 ms (at one instant A's turn comes first, §3.6, so B's load must be on an instant before A's INIT) | B answers the INIT with a cookie reply; A resends it with `mac2` at once; RESP; bytes as `v04-v05-cookie.json`; B's `load on` event |
| S4 | **INIT fragments** (V6, V18) | A: `HAND SMALL addr=198.18.0.2:40000 on`, then `HAND HANDSHAKE` at 0; a second run (S4b) with every INIT fragment A sends before 2 s lost, so the 1 s resend (same `total`) and the 3 s resend (`total = 4`) run | a cookie request first; INIT fragments with `total = 2`; RESP fragments; their bytes as `v06-v18-fragments.json`; the resends' transmission numbers; B's reassembly takes no budget before the join |
| S5 | **phase rekeys to phase 3 on two lanes** (V10) | after S2: A and B each `HAND SEND` on lanes 0 and 1 once a second; `HAND PHASE` on each lane at 10, 20 and 30 s; on lane 1 the packets of phase 2 are dropped by the driver, so the receiver jumps from phase 1 to 3 by the look-ahead | each packet's phase and counter; every packet delivered; `phase` events at both ends; the look-ahead jump taken with one AEAD attempt; `HELD` after each move (one `ls` per sending lane; none at or below the phase on receive) |
| S6 | **a lost CONF** | S1 with A's first CONF dropped | A's CONF resent at 250 ms and the session made on it; the ACK; no second session; A's `hs-resend what=conf` |
| S7 | **the join to J_DONE** (V3, V14; draft 64: each end sends on its newest join session, and a joiner delivered `J_DONE` starts no join handshake again; run against k5-p once k5-p has draft 64) | B a hub with `INVITE code=0123456789ABCDEFGHJK`; A holds no roster key but its own and B's `S` and the join line; A joins; then control frames by hand: A `J_HELLO` (0x20), B `J_NONCE` (0x21), A `J_REVEAL` (0x22), B `J_DONE` (0x23), A `GET_ENTRIES` (0x11), A `HEARTBEAT` (0x13), B `ENTRY` (0x12), with the scenario's bodies | V3's bytes; a join session; the invite bound to A's `S_i` (V14); each frame delivered as `control`, except A's 0x13, dropped at both ends by §4.9 (`step=4.9/ctype`; at A it is not sent: an `EVENT` names it); nothing delivered to a TUN |
| S8 | **the pair-key exchange with PK3 lost** (V9) | S2 with R's first `PK3` dropped (B's third data packet: the ACK, `PK1`, `PK3`); B `HAND HANDSHAKE` at 300 ms, as V9; suite 2, V9's | O's pending key; A's next INIT naming it; the CONF committing it; `PK_ACK`; bytes as `v09-pk3-lost.json` |
| S9 | **an abandoned simultaneous handshake** (§5) | after S2 on a relay with 10 ms latency: B `HAND HANDSHAKE` at 10,000 ms, A at 10,025 ms; and the same with A first | the first run: A (greater `peer_id`) abandons its handshake when B's CONF makes a normal session (`hs-end why=abandon`) and later drops its own RESP (`step=4.3/2`); the second: nothing abandoned, two normal sessions at each end |
| S10 | **N63's load rule** | B alone (the driver is the other side): `load_rate=4`; the driver injects N63's INITs from N63's five, then six, source addresses within one second (`vectors/n63-load-rule.json`) | B's answer to each (RESP, or a cookie reply once more than 4 have passed step 4 in the second); B's `load` events; B's `RECV` verdicts and steps as N63's record |
| S11 | **a replayed transport packet** (N24, N11) | after S2: A `HAND SEND` once; the driver delivers that packet to B twice; then V2's CONF to B again | the first taken, the copy `dropped step=6/replay` with the window unchanged; the CONF answered with V2's ACK bytes again (§4.5) and nothing else |
| S12 | **V2 in each role, both suites** | S2 with the roles of the handshake swapped (B starts V2) | as S2 for the other order (the vector's "other order" inputs, §10) |
| S13 | **wall clock smoke** | both peers `clock=wall`: A `HAND HANDSHAKE`; each `HAND SEND` 100 packets on two lanes, 20 ms apart | a normal session after S2's steps; every packet delivered once; no `erase` before the end. Bytes are not compared (the clock is real); only events and verdicts |
| S14 | **`bk` and `rk` made anew at 120 s** (§4.4, §4.6; job 86) | 10 ms latency. B `HAND LOAD on` at 0; A `HAND HANDSHAKE` at 60,000 ms (a cookie under B's first `rk` at 60 s, then V1, V8 and the §8.5 handshake); A `HAND HANDSHAKE` at 119,975 and at 120,100 ms. Each peer's table gives a second `bk` and `rk` (A `64…`, `74…`; B `61…`, `71…`) | B's turn at 120,000 ms, a timer of its own (K5P draft 70), begins `NEED bk`, `NEED rk`; the CONF it then takes was answered by B before 120 s (its biscuit under the previous `bk`): delivered, a session made; A's INIT at 120,100 ms carries `mac2` under the cookie of 60 s (under B's previous `rk`) and B answers it with a RESP, not a cookie reply |

| S15 | **a control-only session whose lease returns** (K5P drafts 69 and 73; N69 (a), (b)) | 1 ms latency; both hold the pair key `5c…` (`PAIRKEY`, A as O and B as R) and no session. A: `HAND HANDSHAKE` at 0; B: `HAND LEASE out peer=I` at 0 (its turn comes after A's INIT is sent: during the handshake). A `HAND SEND` at 1,000 ms; B `HAND LEASE back peer=I` at 2,000 ms, then A and B each `HAND SEND` at 2,000 ms. Ends at 3,000 ms | a normal session at A and a control-only one at B; A's packet of 1 s `refused step=6/limited` at B; at B `promote to=current` at 2,000 ms, and B sends nothing at that instant but its IP packet; both packets of 2 s delivered at 2,001 ms on the session of 0; no handshake but A's of 0 |
| S16 | **a door ending at both ends at once** (K5P §2, drafts 69 and 72) | 1 ms latency; B is a hub and A its member (`HUB R`, `MEMBER I`, B `hub=1`), both holding the pair key `5c…`. At 0: B `HAND SUSPEND peer=I on`, A `HAND SUSPEND me on`; A `HAND HANDSHAKE` at 1 ms. At 1,000 ms: A `HAND SUSPEND me off`, B `HAND SUSPEND peer=I off`. Ends at 2,000 ms | the door, control-only at both ends; at 1,000 ms B sends one transport packet (the last `HEAD`) and erases the door (`why=door`); A erases its end (`why=door`) and starts a handshake (`hs-start why=door`); the `HEAD` reaches A at 1,001 ms and is dropped (its session is gone); a normal session at both ends; nothing promoted |

The scenario files are `tools/k5p-ref/interop/scenarios/S<n>.json`: the world (§3.2), the randomness table (§3.4), the
latency, the drops and injections by datagram number, the hand actions by instant, the end instant, and the assertions.

## 8. Step codes

A `RECV ... verdict=dropped` names the rule, in the spec's numbering. An interop peer MUST use these codes for the cases
the scenarios meet; another case MAY use the closest code or `<section>/other`.

| Code | Rule |
|---|---|
| `4/len`, `4/type`, `4/FF` | §4: under 16 bytes; an unknown first byte; a source beginning `FF` outside a relay envelope |
| `4/index` | §4 (draft 66): a responder's 33 `sender_index` draws all in use; the INIT is dropped with no answer |
| `4.1/1` … `4.1/7` | §4.1's steps 1 to 7 (`4.1/4`: the duplicate filter's drop and an empty source budget; `4.1/7`: the verified budget, or the same `E_i` with another `d`) |
| `4.2` | §4.2: an all-zero DH while building RESP |
| `4.3/1` … `4.3/7` | §4.3's steps 1 to 7 (`4.3/2`: no handshake in AwaitResp for that index) |
| `4.5/1` … `4.5/5` | §4.5's CONF steps 1 to 5 |
| `no-session` | a transport packet for an index with no session, live or erased (§4.5, §9.3): one code. An implementation need not remember erased indexes |
| `4.6/initiator` | §4.6: a cookie reply for no handshake in AwaitResp, or that opens under neither `mac1` |
| `4.7` | §4.7: the cookie request's checks |
| `4.8/1`, `4.8/2`, `4.8/3`, `4.8/6`, `4.8/initiator` | §4.8: a fragment's header or length; `fmac`; the seen-set; a joined INIT whose `mac2` fails; the initiator's RESP-fragment checks |
| `4.9/ctype` | §4.9: a frame a join session does not carry (at the receiver `refused`; at the sender it is an `EVENT`) |
| `5/REJECT_AFTER` | §5: a packet at or past its session's `REJECT_AFTER` |
| `6/len`, `6/reserved`, `6/class`, `6/lane`, `6/tag`, `6/replay` | §6's checks (`dropped`) |
| `6/limited`, `6/hub` | §6's rules after authentication (`refused`) |
| `7/phase`, `7/fwd-1`, `7/fwd-2`, `7/fwd-4` | §7: a phase outside `p - 1 … p + 5`, or the previous key erased; a look-ahead packet whose counter is not above `hi`; the forward budget empty; its one AEAD attempt failed |
| `8.1`, `8.1/ctype` | §8.1: a malformed control frame; an unknown `ctype` (counted); both `refused` |

## 9. What the reference changes for this (part 2, once this design is agreed)

The reference's machines already take every random value from a table and run on §10's clock. Part 2 adds the peer
(`peer_ref.py`: the line protocol, a UDP socket, the logical address map, the `NEED` pull in place of the table, the
`HELD` names), the driver, the scenario files and their ref–ref oracle transcripts, run on the CI runners. No K5P rule changes
for it.

## 10. Revisions

- **After job 84's answers, with K5P draft 65:** S1 on 1 ms latency, ending at the ACK; S3's
  handshake at 1 ms; the jitter byte also drawn on a restricted completion; `NEED` a stream per turn; S4b and S8 made
  exact; the `jitter` label (§3.4); an index in use drawn
  again before the message is built, never a give-up (§3.4, draft 65); one `no-session` code for a packet to a session
  absent or erased (§8); three verdicts, `delivered`, `dropped` and `refused` (§3.7); `SENT`, `EVENT` and `NEED` lines
  compared as separate ordered streams per input (§5); `next=` only §10's timers, the `bk`/`rk` rotation and the
  forgetting of gates and tables excluded (§5); `PAIRKEY` holds current and previous keys only (§3.2); `HELD` keeps the
  handshake's scope from the CONF to the ACK (§3.8); pair-key frames have no `deliver` line (§3.7); `START join=`
  (§3.3); S7 waits for draft 64 in k5-p (§7).
- **K5P draft 66:** at most 32 further index draws; then an initiator starts no attempt and a responder drops the INIT
  (`4/index`), each with an alarm `what=randomness` (§3.4, §3.7, §8).
- **K5P draft 67:** the jitter byte's map (§3.4); a peer takes any byte.
- **Job 86:** a responder's `bk` and `rk` made anew every 120 s at the start of the first turn at or after the time
  (§5); S14 (§7).
- **K5P drafts 70 and 71:** §10's timers defined (an instant at which the machine must act with nothing arriving); in
  `next=` (§5) the `bk`/`rk` rotation (no longer excluded), a lane's 3 s erasure of its previous key and a previous
  static key's 24 hours added, and O's 5 s check only when it can fire; the rotation and a static key's end first at
  their instant, before its datagrams (§3.6, §5); the table of §3.4 is not the draw order: K5P §10 L702 (draft 71) is.
  S14's rotation is at 120,000 ms.
- **K5P drafts 69, 72 and 73:** hand actions `LEASE out|back peer=` and `SUSPEND peer=|me on|off` (§3.5); the event
  `promote` and the words `door` for an erasure and a handshake (§3.7); S15 and S16 (§7).
