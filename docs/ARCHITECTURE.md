> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# Architecture

k5net in seven layers, from the handshake up. Each statement points to where it is
defined: a section of a specification in `spec/` ("K5P §4.1" is `spec/k5p-v1.md`,
"Control", "Paths", "Relay" and "Policy" the other four) or a file of code. Where the
two differ, the specification is the definition and the difference is a bug.

None of this has had an outside review. What checks each part, and what doesn't, is in
[assurance.md](assurance.md).

## 1. The handshake (`k5-p`, `k5-p-crypto`)

K5P's handshake is built on the Noise framework's symmetric state (K5P §3). The protocol
name mixed in first is `K5P_IKhfs_psk2_25519+MLKEM768_AESGCM_SHA256/2` or the same with
`ChaChaPoly`, one per suite.

**Primitives** (K5P §1):
- X25519 for the ephemeral and static Diffie-Hellman steps, and ML-KEM-768 for an
  ephemeral key encapsulation; an `ek` must pass the FIPS 203 input checks.
- SHA-256 for the transcript hash, HKDF and HMAC with SHA-256.
- AES-256-GCM (suite 1) or ChaCha20-Poly1305 (suite 2) for the AEAD.
- Keyed BLAKE2s with a 16-byte output for the handshake's MACs, the cookie and the
  fragments' MACs; XChaCha20-Poly1305 for the cookie seal, in both suites.

**The suite** follows from the two machines' roster records and from nothing else: suite 1
if both list it, else suite 2 (K5P §4.1, "Which suite"). Nothing that arrives or fails to
arrive changes it, and a failed handshake is tried again in the same suite.

**Four messages, one round trip and a half** (K5P §4.1 to §4.5):
- **INIT**, 1,400 bytes, fixed. It carries the initiator's fresh X25519 and ML-KEM keys
  and its static key, sealed. `mac1` is keyed by a hash of the responder's public static
  key `S_r`, so a datagram from a sender who doesn't know `S_r` is dropped after one
  MAC. `S_r` is not a secret: every roster holder, and anyone given a join line for a
  hub, knows it (K5P §8.7).
- **RESP**, 1,372 bytes, smaller than the INIT it answers. Its `mac1` is keyed by `rmk`,
  a secret derived from the handshake state, so a forged RESP costs the initiator one MAC
  (K5P §4.2, §8.7).
- **CONF**, 184 bytes, carries the biscuit back (below).
- **ACK**, an empty transport packet on lane 0 (32 bytes: the 16-byte header and the
  tag).

The initiator's static key is sealed in the INIT, so a passive observer does not learn
who initiated; that seal is classical, X25519-based (K5P §8.7). A roster holder learns
which machine is the responder, as in WireGuard.

**A stateless responder** (K5P §4.4): the responder keeps no state between RESP and
CONF. It seals what it needs into a 152-byte biscuit, under a key `bk` held only in
memory; a new `bk` is made every 120 seconds of the machine's continuous clock and the one
before stays valid for 120 seconds more. The continuous clock is monotonic and counts
the time the machine is asleep (K5P §5): `CLOCK_BOOTTIME` on Linux and
`mach_continuous_time` on macOS (`crates/k5-net-io/src/lib.rs`).

**Load and replays** (K5P §4.6, §4.7):
- **Cookies.** Under load (more than 64 INITs waiting, or more than `LOAD_RATE` a
  second), the responder answers an INIT without a valid `mac2` with a 64-byte cookie
  reply instead of doing public-key work. A cookie reply is sent only to a message whose
  `mac1` is right and is never larger than that message. An initiator can also ask for
  one with a 64-byte cookie request, which the responder always answers: the
  specification states that this makes it a reflector at a factor of exactly one, for
  anyone who knows `S_r` (K5P §4.7).
- **Budgets.** Token buckets by source address at nested levels (IPv4 /32 and /24; IPv6
  /64, /48 and /32; and one over everything), and two per principal: one for INITs with a
  valid `mac2` and one, answered with a cookie reply and never a drop, for those without.
- **The duplicate filter** remembers, for 240 seconds, each ephemeral key that reached
  public-key work, with a digest of its INIT. A byte-for-byte repeat charges no budget
  and is answered at most 8 times for its first source and 8 times for all others.
- The specification states what these can't do: an attacker who shares a peer's address
  or prefix can spend that level's tokens (K5P §4.6, "What the levels can't do").

**Paths under 1,400 bytes** (K5P §4.8): an INIT or RESP may be sent in 2, 3 or 4
fragments, each with a MAC; 2 fit IPv6's minimum MTU (1,232 bytes of UDP payload), 4 fit
IPv4's (548). On such paths a handshake costs one extra round trip, the cookie request.

**Erasure.** The initiator erases its ephemeral X25519 and ML-KEM secrets once the RESP
is processed (K5P §4.3); a session's keys are erased at `REJECT_AFTER`, 180 seconds
(K5P §5); keys and counters exist only in memory, so a restarted process has no session
(K5P §7).

## 2. Post-quantum authentication: the pair key (`k5-p`)

The handshake authenticates each machine's static X25519 key. Each machine also has a
static ML-KEM-768 key `ekS` in the signed roster, and a **pair key** authenticates that
(K5P §2, §8).

- **The exchange** (K5P §8.2): the machine with the smaller `peer_id` is the
  refresher. It encapsulates to the other's `ekS` (`PK1`); the other encapsulates to the
  refresher's (`PK2`) and both confirm with tags (`PK2`, `PK3`). The two must travel in
  one session.
- **The key** is derived from both shared secrets with the session's transcript hash as
  salt, and binds both `peer_id`s, both `ekS` and both ciphertexts by hash (K5P §8.2).
  It becomes the handshake's `psk` (`MixKeyAndHash(psk)` when the RESP is processed,
  K5P §4.2).
- **First contact** runs in a restricted session, which carries control frames on lane
  0 and nothing to or from the tunnel (K5P §6, §8.5).
- **Refresh** (K5P §8.4): the refresher starts a new exchange once the current key is 24
  hours old on its continuous clock, and the other side asks at 26 hours. A pair key does
  not expire on its own.
- **What is claimed** (K5P §8.7): once a pair key exists, impersonating either machine to
  the other takes the pair key and the X25519 static key. Not claimed against a quantum
  attacker: hiding the initiator's identity, and anything about a pair's very first
  contact beyond "it can be blocked, not joined".

## 3. The data plane (`k5-p`, `k5-net`)

**The transport packet** (K5P §6): a 16-byte header (type, flags, lane, key phase, index,
counter) that is the AEAD's associated data, then the sealed inner packet padded to a
multiple of 16 and a 16-byte tag. The symmetric AEAD comes from ring or aws-lc-rs,
chosen at start-up (`crates/k5-p-crypto`).

**Replay** is a sliding window of 8,192 counters per lane and direction, moved only by
packets whose tag is correct (K5P §6).

**Lanes.** A session has 1 to 8 lanes (K5P §4.1, `lanes_offered`), each with its own keys,
counters and window. On Linux each lane has its own TUN queue (`IFF_MULTI_QUEUE`) and UDP
socket; on macOS the utun has one queue, so a machine there runs one lane
(`crates/k5-net-io/README.md`, `crates/k5-net/src/daemon.rs`).

**One large flow on several cores** (K5P §7, "Helper cores"; `crates/k5-net/src/elephant.rs`):
a lane's home core may hand up to 3 helper cores blocks of at most 1,024 counters with
the current key, each to be used within 1 second. A helper never holds a secret from
which the next key can be derived.

**Key update** (K5P §7): each lane's sender moves to the next key phase after 2^22 packets
or 60 seconds, whichever is first, by one HKDF step. There is no message exchange; the
receiver follows the phase byte and keeps the previous key for 3 seconds (or 8,192
accepted packets). A packet marked two to five phases ahead (a whole phase lost) gets one
AEAD attempt, under a budget of 16 a second per lane. A new
handshake runs every 120 seconds (`REKEY_AFTER`) and keys are erased at 180
(`REJECT_AFTER`) (K5P §5).

**ECN** (`crates/k5-net-traffic/src/ecn.rs`): RFC 6040 normal mode. The inner ECN field is
copied out, and on receipt the inner field is set by RFC 6040's Figure 4 (the four-by-four
table), with the IPv4 header checksum updated incrementally (RFC 1624, equation 3).

K5P runs over UDP; nothing is carried over TCP.

## 4. Packet I/O and the send side (`k5-net-io`, `k5-net-traffic`)

**I/O** (`crates/k5-net-io/README.md`):
- Linux: TUN with `IFF_VNET_HDR` and its offloads (checksum, TSO and USO) negotiated
  once; large packets split and received packets coalesced in user space; UDP with
  `UDP_SEGMENT` and `UDP_GRO`, or `sendmmsg` and `recvmmsg`; routes by rtnetlink.
- macOS: utun, one packet per system call; UDP with `sendmsg_x` and `recvmsg_x` when the
  system has them; routes by a `PF_ROUTE` socket.
- Buffers are fixed per lane. **The data loop allocates nothing in steady state:**
  `crates/k5-net/tests/dataplane_alloc.rs` counts every allocation of a global
  allocator over 100 rounds of traffic both ways and requires zero. For AWS-LC, whose
  allocations a Rust allocator doesn't see, `crates/k5-p-crypto/tests/alloc.rs` counts
  them through `CRYPTO_set_mem_functions`: with keys set up once, the AEAD calls allocate
  nothing per packet.

**Path MTU** (Paths §8): RFC 8899's method. A path starts at 1,232 bytes and probes upward
through 1,408, 1,440, 1,472, 4,000 and 8,944; a size that fails is not tried again on that
path for 10 minutes.

**The send side** (`crates/k5-net-traffic`):
- **Flows** in a fixed table (1,024 entries by default) under a keyed 64-bit hash, each
  classed as latency or bulk (`flow.rs`).
- **Two queues** (`sched.rs`): latency packets first within a bucket that earns 10% of
  recent throughput (at least 1 Mbit/s), served round robin by flow; bulk packets
  dropped from the head after 20 ms in the queue; latency packets beyond the bucket after
  bulk. No flow is reordered.
- **Bursts** toward a relayed path: at most 16 packets per send.
- **Pacing only on evidence** (`pacer.rs`): off by default. It turns on when the far
  side's reports show loss above 0.5% in intervals of at least 200 packets each, covering
  a full second, and then paces at twice the largest receive rate reported in the last 10
  seconds. The loss is counted by packet counter, not by time.

## 5. Paths, failover and relays (`k5-net-path`, `k5-net-relay`)

**Paths** (Paths, "The whole design in three lines"): a machine sends to a direct address
only if the authenticated peer named it in its candidate list (`CAND`, Paths §7.1), and
only after a token round trip to it. Nothing received from an address creates or
validates a path except the response to the machine's own probe.

- **Probes** are 80 bytes on the wire (Paths §2). Probes to an address are held to a
  budget per destination IP for the whole machine: 64 requests in any 60 seconds
  (`crates/k5-net-path/src/timing.rs`).
- **A machine's public address** is the one at least two of its hubs reported alike, or
  the one its only hub reported (Paths §7.1).
- **NATs** (Paths §10): there is no separate punching protocol. Each side probes the
  other's reflexive candidates on the same schedule, which opens both NATs where each
  keeps one address per socket. Where a NAT gives an address per destination and the other
  side admits only the exact port, the pair stays on a relayed path.
- **Choosing** (Paths §5, §6): the lowest rank, then the lowest smoothed round-trip time
  (RFC 6298), with hysteresis: a path of the same rank must be at least 20% and 2 ms
  better for 3 seconds.

**Failover in two steps** (Paths §4, §5), with no handshake at either step:
1. **Suspect.** When the path in use misses a response, every packet sent on it is also
   sent, byte for byte the same, on the next-best validated path. Nothing is sealed
   again and no counter carries two different packets; the receiver's replay window drops
   the second copy.
2. **Commit.** After `max(3 × rto, 1 second)` in that state, sending moves to the
   next-best validated path.

**Relays** (Relay §0 to §6):
- **A hub forwards and opens nothing.** It holds no key that opens a relayed packet and
  changes nothing in one.
- **The envelope** is 10 bytes in front of the inner K5P packet: type `0x08`, a sub-type
  and an 8-byte `path_id`. A path id is 8 random bytes naming one direction of one lane of
  one pair at one hub (Relay §1, §2).
- **Limits** (Relay §6): a token bucket per path set and direction (by default 100 Mbit/s,
  2 MB deep), deficit round-robin between sending peers when the hub's queue is not
  empty, and caps on path sets per peer and in all.
- **Cut-off** (Relay §11): once a hub stops admitting a machine, every path set with that
  machine at either end is deleted before the hub handles another datagram, so the machine
  sends and receives nothing more through that hub. Across the network the cut is as late
  as the last hub to apply the removal.

## 6. The control plane (`k5-control`, `k5-roster`, `k5-signer`, `k5-node`, `k5-enclave`)

**The roster** (Control §2 to §4) is a log of signed entries in fixed binary layouts, each
naming its parent by hash (`prev`), from which every machine computes the same state.
- **Signatures** (Control §1): the signer and each device sign with Ed25519 and ML-DSA-65
  together, 64 + 3,309 = 3,373 bytes, and both must verify. Ed25519 is verified strictly;
  ML-DSA-65 signing takes fresh randomness each time (`crates/k5-control/src/sig.rs`).
- **Approvals** come from the owner's approval keys: hardware tokens or the secure element
  of a phone or computer (Control §1). How many a change needs is set by the roster
  (Control §2.3).
- **Forks** (Control §4): a fork exists only if a signer key co-signs two bodies for one
  position. A machine that finds one keeps the proof and freezes; a re-root, approved by
  the admin tokens, ends it. The signer writes down each position before it signs it
  (`crates/k5-signer/README.md`).
- **Heartbeats and leases** (Control §6): a lease is freshness the receiving machine
  measures on its own continuous clock, kept separately for direct and relayed paths.
  A machine whose lease has run out on a kind of path gets a control-only session there.

**Suspension** (Control §7): a removal for when the signer is down.
- One token suspends a member; two are needed to suspend a hub or the signer's machine.
  Every machine that accepts the notice treats the machine as removed at once: sessions
  and pair keys erased, and on a hub every path id deleted.
- **The door.** A hub answers a suspended (not removed) member with a control-only
  session limited to a few frames (K5P §2, Control §7). Through it the member can object,
  pass on notices, ask what is on hold (`GET_HELD`), and fetch parts; the hub sends it the
  notice in force against it and its `HEAD`.
- **The door's address list** (K5P §2, Paths §7.1, Control §7): the hub's end of the
  door also takes the member's candidate list (`CAND`) and answers it with `CAND_ACK`, so
  the hub has an address to send the notice and its `HEAD` to; a hub takes no address
  from a handshake. The list is trimmed rather than dropped, because the member may not
  know it is suspended: at most 4 paths, probed under the usual budget. Nothing is relayed
  for the member, and it gets no relayed path.
- **Asks from behind the door** (Control §7): a machine with a notice in force
  against itself asks each hub `GET_HELD` when the notice comes into force and once on
  each later session, so a suspended approver learns of a held re-root. When a hub's
  `HEAD` names a head the machine does not hold, the machine starts a new handshake with
  that hub and asks for the entries. A hub that still holds it suspended drops such a
  request; a hub at which the suspension has ended sends its `HEAD` and erases the
  session, and the next session is normal.
- While a notice against itself is in force, a machine treats every member that is not a
  hub as gone: it talks only to hubs, through the door (Control §7).
- A notice carries token signatures only, which are classical (Control §7).

**Keys at rest:**
- **The signer's key** on a Linux host with a TPM is sealed with `systemd-creds
  encrypt` and given to the service by `LoadCredentialEncrypted=`; without a TPM it is a
  file (`crates/k5-net/src/sealed.rs`).
- **A Mac approver's key** is a P-256 key made in the Secure Enclave, signing a 32-byte
  digest after Touch ID; `k5-enclave` has no dependencies (`crates/k5-enclave/README.md`).
  Its signature is sent as `r ‖ s` with `s` in the lower half, and no other encoding is
  accepted (Control §1). Each signature uses a fresh `LAContext`. At enrolment the owner
  chooses Touch ID or the login password, or Touch ID with the fingers enrolled then
  (`biometryCurrentSet`). The standby signer key's seed is sealed to an Enclave key's
  public half with ECIES (`crates/k5-enclave/src/enclave.rs`).

## 7. How it is built and checked

**Sans-I/O.** `k5-p`, `k5-net-path`, `k5-net-relay`, `k5-net-traffic`, `k5-control`,
`k5-roster`, `k5-signer` and `k5-node` are state machines with no socket, clock or
randomness of their own; the daemon (`k5-net`) owns those and feeds them events.

**`unsafe`.** 13 of the 15 crates' libraries say `#![forbid(unsafe_code)]`. The other two
are `k5-net-io` (system calls) and `k5-enclave` (FFI to Apple's frameworks, on macOS only;
it forbids `unsafe` on every other system). Every use is listed in [unsafe.md](unsafe.md).

**Checks** (counts from the tree; [assurance.md](assurance.md) has the commands):
- **A reference implementation** in Python 3's standard library, written from the
  specifications alone (`tools/k5p-ref/`), makes the bytes of the test vectors. Of the
  454 vector files (the reference's outputs and the case files that say what each vector
  is), 436 are read by a Rust test; [agreement.md](agreement.md) lists which and
  names the rest.
- **Interop:** 18 scenarios, 33 runs, each run both ways between the reference's peer and
  `k5-p`'s, with 32 committed oracle transcripts the runs must equal.
- **Fuzzing:** 44 fuzz targets, among them two that check this workspace's ML-DSA-65 and
  token-signature (Ed25519, P-256) verification against AWS-LC. The gate runs each for 30
  seconds; that is a build-and-run check, not a fuzzing campaign.
- **Models:** 8 explicit-state checkers in `model/checker/`; 6 of them can judge a log the
  Rust code writes (`--monitor`), and the gate runs them.
- **Mutations:** 120 mutation scripts with 1,182 mutations, each showing that a test fails
  when one place in the code changes. The gate checks that each still finds its text; it
  does not run them.

**Versions.** Four crates are on crates.io, at 0.0.1:
[`k5-p-crypto`](https://crates.io/crates/k5-p-crypto),
[`k5-p`](https://crates.io/crates/k5-p),
[`k5-net-path`](https://crates.io/crates/k5-net-path) and
[`k5-net-relay`](https://crates.io/crates/k5-net-relay).
The other crates are 0.0.0 and not published.
