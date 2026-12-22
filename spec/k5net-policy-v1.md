---
title: k5net access policy v1: how the rules are evaluated and enforced, and the flow table
status: normative, draft 10. No byte in this file was produced by code (§8).
companion: k5p-control-v1.md ("Control §n": the rules' encoding is its §3.6), k5p-v1.md ("K5P §n"), k5p-relay-v1.md ("Relay §n"), k5p-paths-v1.md ("Paths §n")
---

# k5net access policy v1 (draft 10)

> **Experimental draft.** K5P is a new protocol that has not had an outside security review. Test vectors are in spec/vectors/; the authors' implementations are early; there is no finished formal model, and every part may change. Don't rely on it to protect anything.

## 0. Scope and conventions

- **This file fixes:** what a rule matches; what a machine checks on every packet it takes out of a session before the packet reaches the tunnel interface, and on every packet it puts into one; the flow table that lets replies through; `may_talk`, the one question the relay and the path rules ask; which sessions exist at all; what happens when the rules change.
- **It does not cover:** how rules are written into the roster and signed, and which rule bytes are well formed (Control §3.6: a list of at most 1,024 rules of 39 bytes, in the signed state). Nothing here adds a field to that encoding.
- Conventions are K5P's (`k5p-v1.md` §0; references in its §14). The **tunnel interface** is what K5P calls the TUN. "The peer" is the party a session is with: a member, or a hub.
- **Default deny.** There are only rules that allow. A packet that no rule and no flow allows is dropped.
- **The tunnel carries three protocols: TCP, UDP and ICMP.** Everything else is dropped before any rule is looked at (§3.1). So no rule, however it is written, lets one tunnel be carried inside this one.

## 1. What a rule matches

A rule (Control §3.6) is `from`, `to`, `proto`, `port_lo`, `port_hi`. Control §3.6 says which rule bytes are well formed; a state holding any other is malformed and is never applied, so every rule a machine evaluates is one of the forms below. For a **new flow from machine F to machine T**, a rule matches if all of these hold:

| Part | Matches when |
|---|---|
| `from_kind`, `from` | 0: F is any member **whose role is not signer (5)**. 1: F's role (Control §3.3) equals the first byte of `from` (1 to 4). 2: F's `peer_id` equals `from` |
| `to_kind`, `to` | the same, for T |
| `proto` | 6: TCP. 17: UDP. 1: ICMP echo (an echo request opens the flow; §3.2). **0: TCP and UDP in the port range; and ICMP echo too if the range is 0-65535** |
| `port_lo`, `port_hi` | for TCP and UDP: `port_lo ≤ destination port ≤ port_hi`. (Stored little-endian like every integer of the roster; a packet's port is big-endian on the wire. They are compared as numbers.) |

- Rules have no order and none takes away what another gives: a flow is allowed if **any** rule matches.
- **No rule ever matches a member whose role is signer, or a hub, as F or as T,** whatever its kind: kind 0 leaves them out, kind 1 can't name role 5, and a kind-2 rule naming one matches nothing. The signer's machine reaches nothing and nothing reaches it.
- Roles and `peer_id`s are read from the machine's working state (Control §4.2). A rule naming a `peer_id` that is not a member matches nothing.

**`may_talk(a, b)`** is true if `a` and `b` are different members and at least one rule's `from` and `to` parts match F = a, T = b, or F = b, T = a. Protocol and ports are not looked at. It is what a hub asks before it grants a relayed path (Relay §3), and what a machine asks below. It is false whenever either is the signer's machine, and it is never asked about a hub.

## 2. Which sessions exist

**At a hub, `admit` for a member is the control plane's answer alone** (K5P §2, with its exception for a suspended member); the table below is for members. For the peer of a session, a member's `admit` (K5P §2) is the control plane's answer (member or not, removed, suspended, lease) and then this:

| The peer is | `admit` at most |
|---|---|
| a hub | **yes.** The session is normal: it carries the control plane's frames and the relay's (Relay §3 needs a normal session), and it is never leased (Control §6.3). **It carries no IP packet** (§3) |
| a member, and `may_talk(self, peer)` | yes |
| a member whose role is signer, or any member when this machine's role is signer | **no.** The signer's machine has sessions with hubs only. Its heartbeats and entries reach members through the hubs, and members' submissions reach it the same way (Control §5.1) |
| any other member (no rule connects the two) | **no.** No handshake is answered and no session exists |

- So two members that no rule connects exchange nothing at all: no control frames, no candidates, no probes. Each gets the roster through the hubs and through the members it may talk to.
- A session that the lease has made control-only (Control §6.3) stays as the control spec says; this table only lowers.
- This is checked again whenever the working state changes.

## 3. The checks on a packet

A packet here is the plaintext of a class 0 or class 2 transport packet (K5P §6) that is not empty, not a control frame and not a probe, on a normal session **with a member.** "In" is toward the tunnel interface; "out" is from it.

**On a session with a hub there are no such packets:** a class 0 packet that is not empty, a control frame or a probe, and every class 2 packet, is dropped after authentication and counted, in both directions. **It is a refusal for §6's log too, with the reason "not a member"** (the session's peer is a hub, which is no member), and it is never answered: a hub has no tunnel address to answer to. A hub has no tunnel address, and no reading of any rule makes it a source or a destination.

**The same holds wherever the session's peer, or this machine itself, is no member of the working state that may send packets:** a hub (above); a machine the working state does not hold; a suspended member (§4.2). Such a packet is dropped and counted before §3.1, in both directions, **and is not parsed at all** (a session that carries no packets is the last place to run a parser on what arrives). It is recorded in the refusal log with the reason "not a member", and not answered.

### 3.1 Form

For every packet, in and out. **Every failure is a drop, counted by reason. Parsing is total: no input, whatever its bytes, may end the process or read outside the packet.**

1. **IPv4:** version 4; **header length exactly 20 (no options)**; `20 ≤ total length ≤ the bytes present`. **IPv6:** version 6; `1 ≤ payload length`, and `40 + payload length ≤ the bytes present`. The bytes beyond the stated length are K5P's padding and are removed.
2. **In: its source address is the peer's.** IPv4: exactly the peer's `v4`. IPv6: inside the /64 of the peer's `v6` (Control §3.3 gives each member a /64 of its own). **And its destination is this machine's own:** its `v4`, or inside its own /64. **Out: the mirror image** (source this machine's, destination the peer's; the destination is how the peer was chosen).
3. **The upper protocol is found.** For IPv6 the extension headers are walked, at most 8: hop-by-hop options (only as the first header), destination options, and at most one fragment header. **A routing header is a drop.** Every header must lie wholly inside the payload; a walk that runs out of bytes is a drop.
4. **The upper protocol is TCP (6), UDP (17), or ICMP (1 on IPv4, 58 on IPv6). Anything else is a drop.**
5. **Fragments** (§4.3). A first fragment must hold the whole header chain and, for TCP, the first 20 bytes of its header; for UDP and ICMP, the first 8. It is then handled as a whole packet. **A packet that is not a first fragment skips steps 4, 6 and 7:** its walk stops at the fragment header, and it is matched by the fragment table and dropped if it isn't there.
6. TCP packets shorter than 20 bytes past the IP headers, and UDP and ICMP packets shorter than 8, are dropped.
7. **ICMP:** echo request and echo reply (IPv4 8 and 0; IPv6 128 and 129), and the errors (IPv4 types 3, 11, 12; IPv6 types 1 to 4), go on to §3.2. **Every other type is a drop** (redirects, router and neighbour messages, timestamps, queries).

So a member can't send as another member's address: a session's keys admit only its own peer's addresses (step 2), and nothing addressed elsewhere than to this machine goes in.

### 3.2 Flow

The **flow key** is (peer, protocol, the address and port at the peer's end, the address and port at this machine's end). For ICMP echo the identifier takes the place of both ports.

For every packet that passed §3.1, in this order:
1. **An ICMP error** passes only if the packet it quotes is one that the receiving end of this error sent to the other end on a flow in the table **for this session's peer:** for an error coming in, the quoted source is this machine's end and the quoted destination the peer's end of such a flow; for one going out, the mirror. It makes no entry. **An ICMP error never opens a flow: if this step doesn't pass it, it is dropped and counted (§6's counter for §3.2), with no refusal record and no answer:** no rule could let it pass, and an ICMP error is never answered with another.
2. **It belongs to a flow in the table** (§4), and is one that end may send on it (§4.1): pass.
3. **Otherwise it would open a new flow.** In: F is the peer, T is this machine. Out: F is this machine, T is the peer.
   - **What can open:** any TCP segment; any UDP packet; an ICMP echo request. An echo reply can't. **One that step 2 did not pass, because it belongs to no flow or because it is sent by the end that opened its flow (§4.1), is dropped and counted (§6's counter for §3.2), with no refusal record and no answer: no rule would let it pass.**
   - If a rule matches F to T (§1): make the entry, with F as the end that opened it; pass. (If an entry with that key exists and this packet is one F may not send on it, such as a SYN from the other end, and a rule matches F to T: F is added to the entry's openers.)
   - If none does: **drop.** Count it; record it in the refusal log (§6), **with the reason "the peer may not talk" if `may_talk(F, T)` is false (§1) and "no rule" if it is true;** and, at most 10 times a second per peer, answer with ICMP "administratively prohibited" (IPv4 type 3 code 13; IPv6 type 1 code 1): for an **in** packet, sent to the peer on the session, from this machine's address; for an **out** packet, handed to the local sender, from the peer's address. These answers are made by the daemon and don't pass through §3 on their way out.

**Both ends check.** The sender's check stops a forbidden packet before it is sealed and tells the local application at once. The receiver's check is the one that protects: it doesn't depend on the sender being honest. If the two ends hold different roster states for a moment, the receiver's decides.

**Replies.** Once F has opened a flow to T under a rule, packets of the same flow key from T to F pass at both ends because of the entry, with no rule for the T-to-F direction. That, and step 1, are the only ways a packet passes without a matching rule.

### 3.3 The host

**Nothing arriving on the tunnel interface is to be forwarded to another interface, and the daemon does not bring the tunnel up on a host that forwards.** Before it brings the tunnel up it reads the host's own switches for forwarding IP packets between interfaces, for IPv4 and for IPv6 (on Linux `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`; on macOS `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`). **If either is on, or one cannot be read, it MUST refuse to bring the tunnel up, and say which.** It changes no setting of the host and installs no rule of its own: a host that forwards was set to do so by its operator, for other interfaces, and a rule put under that would be the daemon's guess at what the operator meant. **The operator may allow it:** a setting, off unless it is written (`allow-forwarding-host yes`), brings the tunnel up on a forwarding host **with an alarm in the machine's status for as long as it is up so,** naming the switch. On such a host this lock is open, by the operator's choice, and §3.1 is the only one. **While the tunnel is up** the daemon reads the switches again at least every 30 seconds. One turned on, on a host that does not allow it, or switches that can no longer be read, raise an alarm in the machine's status, and a failure in its health report, until a read finds them off again; on a host that allows it, the allowed alarm. The tunnel is not taken down for it: §3.1 drops every packet not addressed to this machine itself, so only the second lock is missing, for at most one period and the time it takes to act on the alarm. **Stated limit:** a switch turned on and off again between two reads is not seen. §3.1 already drops every packet that asks to be sent on (IPv4 options, routing headers) or unwrapped (other protocols); this is the second lock, for what a kernel does that this file didn't foresee.

## 4. The flow table

### 4.1 Entries

An entry holds: the flow key; **the opener, F,** the end whose packet a rule allowed (if rules allow both directions when it is made, both ends are openers); the state below; the time its life was last extended.

| Protocol | State | Lives for |
|---|---|---|
| TCP | opening: made by a SYN without ACK; no SYN+ACK from the other end yet | 30 s |
| TCP | unconfirmed: made by any other segment (this is how a connection survives a restart of the daemon); no packet from the other end yet | 300 s |
| TCP | open: a packet has been seen from each end | 7,440 s |
| TCP | closing: a FIN from each end, or an RST, seen | 10 s |
| UDP | one direction seen | 30 s |
| UDP | both directions seen | 180 s |
| ICMP echo | — | 30 s |

- **Who may send what on an entry.** Either end may send on it, except: **a TCP SYN without ACK passes only from an opener;** an ICMP echo request passes only from an opener and an echo reply only from the other end.
- **An entry is alive while LESS than its life has passed since its life was last extended, and gone from that moment on:** a packet exactly 180 seconds after the last extension of a UDP entry finds no entry. (K5P §2 counts a rotated key's 24 hours the same way: the window is half-open.) A fragment entry's 10 seconds (§4.3) are counted the same way.
- **What extends an entry's life:** a packet from an opener, and the first packet from the other end (which also changes the state). Packets from the other end alone don't keep an entry alive.
- TCP state is followed only as far as this table needs: SYN, SYN+ACK, FIN, RST flags. Sequence numbers are not checked.
- **Limits:** 8,192 entries per peer, 65,536 in all. When a peer's share is full, a new flow from or to that peer is dropped (and counted); nothing of another peer's is evicted. When the whole table is full, the entry that has been idle longest is evicted, from the peer holding the most.
- The table is in memory. **A restart of the daemon empties it.** Flows in a direction a rule allows carry on (the next segment from F re-makes the entry, unconfirmed). Flows whose next packet comes from the other end stop until F sends. This is a stated limit, and it is why nothing a peer sends may be able to restart the daemon (§3.1).

### 4.2 When the rules change

Whenever the working state changes (a new entry, a notice, a re-root, a freeze):
- every entry is checked again, opener by opener: **an opener that no rule allows any more stops being one, and the entry stays only if an opener is left.** Otherwise it is deleted at once, with its fragment entries, and so is every entry of a peer that is no longer a member or is suspended;
- §2 is applied again to every session;
- a hub does what Relay §7 says for `may_talk`.

So tightening the rules cuts running connections, not only new ones.

### 4.3 The fragment table

Nothing is reassembled. A first fragment that passes §3.2, at any step, makes an entry:
- **key:** (peer, source address, destination address, IP identification; and for IPv4 the protocol field);
- **it remembers** its flow's key and `hdr_end`, the offset in the fragmented part just past the bytes §3.1 step 5 required;
- **it lives 10 seconds.** At most 256 per peer; when a peer's are full, its oldest goes.

A later fragment passes only if its key is there, **its offset is at or beyond `hdr_end`** (so no later fragment can overwrite the ports or flags the first one was judged by), and the flow's entry still exists. In IPv6, the protocol of a later fragment is whatever the first fragment's walk found; the fragment header's own next-header field is not compared.

## 5. What a hub enforces

A hub can't see inside a packet, so it enforces the pair, not the port:
- it grants a relayed path only if `may_talk` (Relay §3 step 3), and deletes it when that stops being true (Relay §7);
- it carries no IP packet on its own sessions (§3) and has no tunnel address, so no rule can make it a destination.

Two members that no rule connects therefore get nothing through a hub; two that some rule connects get a relayed path, and the receiving machine's own check (§3) decides each flow.

## 6. What an operator sees

**Part of a machine's status (K5P §0).** Not on the wire, but required so that a refusal is never a mystery:
- per peer, counters of packets dropped by §3.1 (by reason) and by §3.2, and of flows refused for a full table;
- **the refusal log:** the last 256 refusals, **at most 32 of them from any one peer** (a peer's oldest goes first), each with the time, peer, protocol, ports and direction, and **the reason: no rule; the peer may not talk; not a member; bad source; bad destination; not a carried protocol; table full**. **"The peer may not talk" is given when `may_talk` is false for the two machines (§1), whatever the packet; "no rule" when they may talk and no rule matches this packet; "not a member" when the session's peer, or this machine, is no member of the working state that may send packets: a hub, a machine the state does not hold, a suspended member (§3);** **a record carries the protocol and the ports only of a packet that passed §3.1:** one refused in §3.1 (bad source, bad destination, not a carried protocol) or before it (not a member) carries neither;
- the rules that apply to this machine, in words, from the working state.

## 7. What the formal model must cover

Against an attacker who is a member (a compromised machine with its own keys and a valid session), one who is a hub, and one who is neither.

- **AC1, nothing in without a rule or a reply.** A packet is handed to the tunnel interface only if (a) it belongs to a flow whose opening packet matched a rule in the working state then current and that a rule still allows in the state now current, or (b) it is a reply on a flow this machine opened under such a rule, or (c) it is an ICMP error quoting a packet this machine sent to that same peer on such a flow.
- **AC2, the source is the peer, and the packet stays here.** Every packet handed to the tunnel interface has a source address that the roster gives to the member whose session it arrived in and to no other member, a destination that is this machine's, no option or header that asks for it to be sent on, and a protocol that is TCP, UDP or ICMP.
- **AC3, tightening cuts.** After the working state changes, no packet passes on a flow the new state doesn't allow, fragments included.
- **AC4, a pair that may not talk has no session.** If `may_talk` is false, no handshake is answered between the two members and no relayed path exists for the pair at an honest hub. That includes every pair with the signer's machine.
- **AC5, removal.** No packet from a member that the working state doesn't admit reaches the tunnel interface. (K5P and the control plane give this; the table adds that its entries go too.)
- **AC6, the decision is the receiver's.** AC1 to AC5 and AC7 hold at a machine whatever the peer's daemon does.
- **AC7, a hub puts nothing on the tunnel.** No packet that arrived on a session with a hub (as distinct from a relayed packet under a member's session) is handed to the tunnel interface.
- **AC8, the signer's machine.** No flow is ever opened from or to a member whose role is signer.

AC1 to AC8 are checked as state-machine properties of the table (a model checker over the flow rules is enough; no cryptography is involved), with AC2 and AC5 resting on K5P's authentication properties. §3.1 is also a fuzz target, with both implementations given the same inputs and required to agree on pass or drop and on the reason.

## 8. Test vectors

Made when the vectors for this file are generated, the way K5P §10 says. Fixed state: members A (role 1, `10.0.0.90`), B (role 2, `10.0.0.10`), C (role 4, `10.0.0.91`), D (role 5, `10.0.0.92`), E (role 3, `10.0.0.93`, no rule names it or its role); hub H; **the network's prefixes `10.0.0.0/24` and `2001:2:0::/48`; each member's IPv6 address is `::1` in a /64 of its own, `2001:2:0:a::1` for A, then `b`, `c`, `d`, `e` in that place for B to E; each `peer_id` is one byte sixteen times, `A1` for A, `B2`, `C3`, `D4`, `E5`, and `48` for H;** rules R1 {role 1 → any, TCP 22}, R2 {role 4 → role 2, TCP 443}, R3 {role 1 → any, ICMP}, R4 {member A → member B, UDP 5000-5010}, R5 {role 4 → role 2, `proto` 0, 8443-8443}. All packets are given whole, and each rule's 39 bytes are shown (R4's ports as `88 13 92 13`). **A vector that names rules has exactly those rules in its state, in place of R1 to R5; a vector that names none has R1 to R5.** The rules the vectors name, each shown in its 39 bytes like the five: in AN17, R6 {member `58` sixteen times, which is no member → member B, TCP 22}, R7 {member D → member B, TCP 22}, R8 {member H → member B, TCP 22}; in AN20, R9 {any → any, `proto` 0, 0-65535}; in AN24, R10 {member A → member B, TCP 22} and R11 {member B → member A, TCP 40000-50000}. **A vector of many packets gives every one of them whole, made as its row says** (AN12, AN25). **The bytes of a packet that nothing above decides are fixed by the vector's file, and those bytes are the vector:** an implementation judges the packets of the files and makes none of its own, so every implementation is tested on the same bytes. The files keep to these values wherever a vector does not need another: TTL and hop limit 64; source ports from 40000; IPv4 identification `0x1000`; TCP sequence number 1000 and window 64240; echo identifier `0x1234`, sequence 1; every checksum correct. **Time** in a vector is in seconds from its start.

**Positive.** AV1 A to B, TCP SYN to port 22: allowed by R1; the entry; the SYN+ACK back passes as a reply; AV2 C to B, TCP 443: R2; AV3 A pings B: R3; the echo reply passes; AV4 A to B, UDP 5005: R4; AV5 `may_talk` for every pair: true for A-B, A-C, A-E, B-C; **false for every pair with D**, and for B-E, C-E; AV6 an ICMP "port unreachable" from B quoting AV4's packet: passes with no entry; AV7 an IPv6 TCP SYN from A's /64 to B's, port 22, behind a destination-options header: allowed; AV8 a daemon restart at B during AV1: A's next segment re-makes the entry as unconfirmed, and B's answer makes it open; AV9 the entry lifetimes for a scripted TCP connection: opening, open, closing; AV10 a 3,000-byte UDP answer from B on AV4's flow, in three fragments: all three pass (the first as a reply on the flow, the others by the fragment table), both when they arrive in order and when the last arrives before the middle one; AV11 C to B, TCP 8443 and UDP 8443 under R5.

**Negative.** Each MUST be dropped and counted, unless a result is named.

| Id | Input | Required result |
|---|---|---|
| AN1 | C to B, TCP 22 (no rule) | dropped; ICMP "administratively prohibited" to C, from B's address; a refusal record "no rule" |
| AN2 | B to A, TCP SYN to port 22 (rules run one way) | dropped at B's sender check and, if forced past it, at A |
| AN3 | **in A's session, a packet whose source is C's address** | dropped: bad source |
| AN4 | in A's session, a packet addressed to C, to a broadcast address, to a multicast address | dropped: bad destination |
| AN5 | A to B, a TCP segment with ACK only and no entry, to port 443 (no rule for A on 443) | dropped |
| AN6 | A to B, UDP 5011; UDP 4999 | dropped |
| AN7 | a non-first fragment with no entry in the fragment table; a fragment whose offset is below its entry's `hdr_end` (IPv6, a destination-options header inside the fragmented part, offset 1); a first fragment whose header chain or TCP header is cut short; a fragment 11 seconds after its first | dropped |
| AN8 | a truncated IPv4 header; a total length beyond the bytes present; version 5; **IPv4 with header length 24 (an option); with header length 60 and total length 40; total length 19; IPv6 with payload length 0; an extension header that runs past the payload; two fragment headers; hop-by-hop after another header;** a TCP packet 2 bytes long past its IP header | dropped; the daemon keeps running |
| AN9 | an IPv6 packet with 9 extension headers; **with a routing header (segments left 0, and 1); an IPv4 packet with a source-route option** | dropped |
| AN10 | **AV1's connection is open; a new state removes R1** | the entry is deleted when the state is applied; the next segment either way is dropped; a fragment of that flow whose first fragment passed before the change is dropped |
| AN11 | AV1's connection is open; A is suspended | the same, and the session goes (Control §7); **a segment from A after that is dropped unparsed and recorded with the reason "not a member", with no protocol and no ports** |
| AN12 | 8,193 flows from A: **A to B, UDP to port 5005 (R4), one packet from each source port 1 to 8193 in that order, within one second; then C to B, TCP 443** | the first 8,192 pass at B; the last is dropped, **counted for a full table and recorded with the reason "table full"**; C's flow passes: C's flows are unaffected |
| AN13 | **E (no rule to B) sends B an INIT; D (the signer's machine) sends B an INIT; B sends D one** | no answer to any of them; D's heartbeat reaches B through a hub |
| AN14 | `RELAY_OPEN` from C naming E; naming D | refused, code 2 (Relay §3) |
| AN15 | an ICMP error quoting a packet of no known flow, from A (who has R3); **an ICMP error from C quoting a packet of B's flow with A ("fragmentation needed", size 68)** | dropped, both, **each counted, with no refusal record and no answer (§3.2 step 1)**; no flow is opened; B's flow with A is untouched |
| AN16 | B replies on AV4's flow 181 seconds after the last packet | dropped: the entry is gone and no rule allows B to A |
| AN17 | **rules R6, R7, R8 (and no others):** a rule naming a `peer_id` that isn't a member; a kind-2 rule naming D; naming a hub | each matches nothing; **D to B, TCP 22, under R7: dropped, and the refusal record's reason is "the peer may not talk"** |
| AN18 | **on H's own session with B: an IPv6 TCP packet with source `::5`; an IPv4 packet with source `0.0.0.0`; any class 2 packet** | dropped after authentication, counted, **and each recorded in B's refusal log with the reason "not a member", with no protocol and no ports (none of the three is parsed), and no answer**; nothing reaches the tunnel interface. A `RELAY_OPEN` on B's session with H is processed (the session is normal) |
| AN19 | **under R5 (`proto` 0, port 8443): C to B, SCTP to port 8443; IP-in-IP (protocol 4); GRE (47); IPv6-in-IPv4 (41); ESP (50)** | dropped at §3.1: not a carried protocol. An ICMP echo under R5: dropped (the range is not 0-65535) |
| AN20 | **rule R9 (and no other), {any → any, `proto` 0, 0-65535}: A to D, TCP 22; D to B, TCP 443** | dropped: no rule matches the signer's machine, **so `may_talk` is false for each pair and the refusal record's reason is "the peer may not talk", not "no rule"** |
| AN21 | ICMP: a redirect; a timestamp request; an echo request from B on the flow A's ping opened; an echo reply with no flow; **an echo reply from A, the end that opened the flow, on that flow** | dropped; **each of the two echo replies is counted, with no refusal record and no answer (§3.2)** |
| AN22 | AV1's connection: a TCP SYN without ACK from B on the same four ports | dropped: only the opener may |
| AN23 | A opens a UDP flow to B; B alone sends on it every 60 seconds | **B's packets 60 and 120 seconds after A's last packet pass; the one at exactly 180 seconds is dropped (§4.1: the entry is gone at its life), with the reason "no rule"** |
| AN24 | **rules R10 and R11 (and no others), {A → B, TCP 22} and {B → A, TCP 40000-50000}; A opened A:45000 → B:22; B's daemon restarts and B's side sends first; then the A → B rule is removed** | the entry B's packet made has B as opener under the second rule and stays, for that direction only; **A's segments still pass on it as replies. Stated in §9** |
| AN25 | 10,000 refused ports from C, then one refusal from A: **C to B, TCP SYN from source port 40000 to each destination port 10000 to 19999 in that order (no rule: R2 has 443 and R5 8443), within one second; then A to B, TCP SYN to port 23** | the refusal log (§6) at B still holds A's record and 32 of C's, **C's being its last 32 (ports 19968 to 19999)** |
| AN26 | **an IPv6 later fragment whose fragment header's next-header is 60; a last TCP fragment carrying 8 bytes** (both with an entry in the fragment table) | passed: steps 4, 6 and 7 don't apply to later fragments |
| AN27 | AN24's connection after the A → B rule is removed: A sends a fresh SYN on the same four ports | dropped: A is no longer an opener |
| AN28 | **at hub H: a handshake from member B; from the signer's machine D; from a suspended member** | sessions with B and D as the control plane says (normal); the suspended member gets K5P §2's limited session |

**Behaviour tests** (network topology tests): AB1 every pair and port of the starting rule set, allowed and refused, direct and relayed; AB2 a rule is removed while a transfer runs: it stops when the new state arrives at the receiver; AB3 the refusal log (§6) gives the right reason for each refusal of AB1; AB4 a member whose daemon is modified to skip its sender check reaches nothing more than before; AB5 a host with forwarding switched on and a second interface: the tunnel is not brought up; and brought up by the operator's setting (§3.3), with its alarm, nothing that arrives on the tunnel leaves by the other interface for each input of AN9 and AN19 (§3.1 drops them); AB6 the fuzz target of §3.1 run against both implementations: no crash, and the same verdict and reason for every input.

## 9. The claim this file closes: a compromised machine can't reach what policy forbids

**The claim.** A member that an attacker controls, keys and all, can open only the flows the rules allow that member to open, to the machines they allow. A hub that an attacker controls can open none.

**Why it holds.**
- Everything that reaches a machine's tunnel interface went through §3 at that machine (AC1, AC6). The compromised member's own daemon is not trusted for any of it.
- It can't borrow another member's allowance: its packets are accepted only with its own addresses (AC2), and its role and identity come from the signed roster, not from anything it says.
- It can't use a path to get around a rule: the check is on the decrypted packet, after the path, direct or relayed. A hub adds a second, coarser refusal for pairs with no rule at all (§5).
- It can't get past the machine it reaches: only TCP, UDP and ICMP are carried, nothing with options or a routing header, and the host forwards nothing from the tunnel (§3.1, §3.3: the tunnel does not come up on a host that forwards, unless its operator allowed that, which the machine's status shows as an alarm).
- It can't keep what a rule change takes away (AC3), or what its removal takes away (AC5).
- With no rule to a machine, it has no session with it at all (§2).

**What is left, stated.**
- **Whatever the rules do allow it.** A compromised admin machine reaches what admins reach. The starting rules decide how much that is.
- **Replies.** A machine that opened a flow to the compromised member will take that flow's packets back from it. The member can't open one the other way.
- **A connection re-made after a daemon restart belongs to whoever spoke first** under a rule that allowed it. If rules allow both directions on those ports, removing one of them may leave such a connection alive under the other (AN24). It never passes what no rule allows.
- **A member it may talk to** can send that machine's daemon control frames and probes, and so reach their parsers; those are fuzzed. A member it may not talk to can't. **One thing such a member can still learn:** K5P answers a cookie request from anyone who knows a machine's static key, before any `admit` test (K5P §4.7), so a member that already knows another's address can tell that it is there.
- **Only TCP, UDP, ICMP echo and the ICMP errors of §3.1** cross the tunnel. SCTP, IPsec, GRE and the rest don't, by any rule. An application that tunnels over an allowed TCP or UDP port is the receiving machine's business, like anything else that listens there.
- **Ports only.** A rule allows a protocol and port, not an application or a user.
- **TCP is not policed beyond its flags** (§4.1): a peer inside an allowed flow can send out-of-window segments; the receiving stack deals with them.
- **A one-way stream from the answering end stops** when the opener has sent nothing for the entry's life (180 seconds for UDP): only the opener keeps a flow alive.
- **A rule change reaches a receiver when its new state does.** A receiver that can be kept from every hub and member that has it applies the old rules for at most the lease of the peer's role (Control §6.3).
- **A compromised receiver** enforces nothing on itself.

## 10. Changes between drafts

**Draft 2.**

**Removed.** "Any protocol": the tunnel carries TCP, UDP and ICMP, and `proto` 0 means TCP and UDP in the port range (with echo when the range is everything). The class of "other ICMP" and "other protocol" flows. Sessions between members that no rule connects. IPv4 options and IPv6 routing headers. The clause that TCP opens "only with a SYN" (any segment in a rule's direction opens, as the text already allowed).

**Added.** What a session with a hub is and that it carries no IP (§2, §3). The signer's machine matched by no rule (§1). The ICMP error rule bound to this peer and this machine's own packets, and never opening a flow (§3.2). The full form check, and that parsing can't end the process (§3.1). The host must not forward from the tunnel (§3.3). Who may send what on an entry, and that only the opener keeps it alive (§4.1). The fragment table's key, life, `hdr_end` and tie to its flow (§4.3). Well-formed rule bytes and address constraints, in Control §3.3 and §3.6.

**Restated.** `may_talk` and the vectors with the signer's machine left out. The staleness of a rule change at a cut-off receiver.

**Draft 3.** Wording only: one banner for all five files; the vectors say `proto` 0 where they said "any protocol", AN19's first case uses port 8443, and the example addresses changed; "the refusal log" names what §6 defines. No format or rule changed.

**Draft 4.** §2 says what `admit` is at a hub, and gives the signer's machine sessions with hubs only (it had control-only sessions with members that nothing could start). Later fragments skip the protocol and length steps (§3.1). Openers are checked one by one when the rules change, and a second opener can be added (§3.2, §4.2). §9 states what a cookie request tells a member with no rule.

**Draft 5.** No format changed. From the first build of the packet check. **Said, §3.2:** an echo reply that belongs to no flow is dropped and counted, with no refusal record and no answer. Step 3 said that an echo reply can't open a flow, and its sentence that counts, records and answers begins "If none does", none being a rule, which a reply never comes to; so the text left it open, and an engine recorded it as "no rule" and answered it. That record would be false (no rule that could be added lets a reply open a flow, and §6 has no reason that fits), and "administratively prohibited" says something untrue of a reply that is only late or stray. An echo request from the end that did not open the flow, with no rule for its direction, is still a refusal like any other: counted, recorded as "no rule" and answered. **Vectors:** AN21 says so.

**Draft 6.** No format changed. From the build of the packet check at the daemon. **Said, §3.2:** an echo reply that step 2 did not pass is dropped and counted, with no refusal record and no answer, whether it belongs to no flow or is sent by the end that opened its flow. Draft 5 said it of a reply with no flow only; a reply from a flow's opener belongs to a flow and may not be sent on it (§4.1), so the text was silent on it and an engine recorded it as "no rule" and answered it. The reason is draft 5's: no rule lets an echo reply open a flow, so the record would be false and the answer untrue. An echo request from the end that did not open the flow, with no rule for its direction, is still a refusal like any other. **Vectors:** AN21 gains the case.

**Draft 7.** No format changed. From the reference's judging of every vector of §8 at the packet level (its four questions). **§8's world is fixed where it was open:** D's and E's addresses (in the same /24 as A, B and C, as Control §3.3 requires of one state), the network's prefixes, each member's IPv6 address, and the `peer_id`s. **The packets' free bytes are the vector files'**, and an implementation judges those files. **Said, §3.2 step 3 and §6: which reason a refusal has.** "The peer may not talk" when `may_talk` is false for the two; "no rule" when they may talk and no rule matches the packet. AN17 and AN20 name it; AN20's "no rule matches the signer's machine" explained the drop and was read as the log's reason. **Said, §3.2 step 1:** an ICMP error that the step does not pass is counted, with no refusal record and no answer, as draft 5 said of an echo reply with no flow (AN15). **Said, §4.1: an entry is gone at exactly its life,** alive only while less than its life has passed; the same for a fragment entry. AN23 now says what happens at 60, 120 and 180 seconds: "passes for 180 seconds" did not decide the packet at 180.

**Draft 8.** No format changed. From the import of the reference's vectors into the daemon. **Said, §3 and §6: an IP packet on a session with a hub is a refusal for the log, with the reason "not a member",** and is not answered; §6 listed that reason and no line said when it is given. **§8: a vector that names rules has exactly those rules,** in place of R1 to R5 (AN24 does not hold otherwise: R1 would keep A to B on TCP 22); the rules of AN17, AN20 and AN24 are named R6 to R11 and written out, so their 39 bytes can be shown. **AN12 and AN25 say which packets they are made of,** so that their bytes can be given; AN12's last flow has the reason "table full". AN18 names its records.

**Draft 9.** No format changed. From the reference's question on draft 8, and what the daemon already does. **Said, §3 and §6: the whole meaning of "not a member".** Draft 8 gave that reason to a packet on a session with a hub; it is given wherever the session's peer, or this machine, is no member of the working state that may send packets: a hub, a machine the state does not hold, a suspended member. Such a packet is not parsed. **Said, §6: what a record carries.** The protocol and the ports only of a packet that passed §3.1; a packet refused in §3.1 or before it has neither. AN11 and AN18 name it.

**Draft 10.** No format changed. From an audit of the daemon against this file, which found §3.3's text and the daemon apart. **Rule changed, §3.3, to what the daemon was built to do:** the daemon reads the host's forwarding switches before it brings the tunnel up and refuses on a host that forwards, or whose switches it cannot read; it installs no rule and changes no setting. The text had it install a forward-drop rule (on Linux; "the packet filter's equivalent" on macOS), which was never built: a rule of the daemon's under an operator's own forwarding is a guess at what the operator meant, and it needs a second mechanism on each system. **Added, §3.3: the operator's setting** that brings the tunnel up on a forwarding host, with an alarm for as long as it is so; and the limit that the switches are read at that moment only. §9's claim and AB5 say the same. No vector of §8 changes: none has a forwarding host.
