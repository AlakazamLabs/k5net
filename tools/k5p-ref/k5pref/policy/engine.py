"""The access policy's packet check (spec/k5net-policy-v1.md draft 6), from the spec alone: §0 (default deny, three carried
protocols), §1 (a rule's proto and ports), §3 (a hub session carries no IP), §3.1 (form, total parsing, steps 1 to 7),
§3.2 (flows, openers, ICMP error quotes, replies, refusals), §4.1 (entries: who may send, lives, limits, restart), §4.2
(the re-check and cut on a state change), §4.3 (the fragment table), §5 (a hub carries no IP), and §6's counters and
refusal log.

One Machine checks every packet it takes out of a session ("in") and every packet it puts into one ("out"). Each rule is
a method of its own, so a test can put a mutation in place of each. Parsing never raises anything but Drop."""

import ipaddress
from collections import OrderedDict

from . import maytalk as MT

TCP, UDP, ICMP4, ICMP6 = 6, 17, 1, 58
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
HOP, ROUTING, FRAGMENT, DSTOPT = 0, 43, 44, 60
LIVES = {"opening": 30, "unconfirmed": 300, "open": 7440, "closing": 10, "udp one": 30, "udp both": 180, "echo": 30}
PER_PEER, ALL = 8192, 65536
FRAG_LIFE, FRAG_PER_PEER = 10, 256
LOG_ALL, LOG_PER_PEER = 256, 32
ANSWERS_PER_SECOND = 10
ICMP4_OK = {8: "echo request", 0: "echo reply", 3: "error", 11: "error", 12: "error"}
ICMP6_OK = {128: "echo request", 129: "echo reply", 1: "error", 2: "error", 3: "error", 4: "error"}


class Drop(Exception):
    def __init__(self, reason, record=False, answer=False):
        super().__init__(reason)
        self.reason, self.record, self.answer = reason, record, answer


def u16(b, i):
    return int.from_bytes(b[i:i + 2], "big")


class Parsed:
    icmp = None
    later = first = frag = False
    flags = 0
    hdr_end = None


class Machine:
    """`world`: a maytalk.World of the roster state (members' roles, hubs, rules), with `v4` {peer_id: IPv4Address},
    `v6` {peer_id: IPv6Network /64}, and `suspended` (a set of peer_ids)."""

    def __init__(self, me, world, names):
        self.me, self.W, self.names = me, world, names
        self.flows = OrderedDict()                 # key -> entry
        self.frags = OrderedDict()                 # key -> fragment entry
        self.counters = {}
        self._cur = None
        self._raw = b""
        self.log = []                              # the refusal log, oldest first
        self.answers = {}                          # peer -> times of administratively-prohibited answers
        self.sessions = set()                      # peers it has a session with (policy §2, set by its owner)
        self.per_peer = {}                         # peer -> its number of entries
        self.swept = None

    # ------------------------------------------------------------------ helpers
    def name(self, pid):
        return self.names.get(pid, pid.hex()[:8])

    def count(self, reason):
        self.counters[reason] = self.counters.get(reason, 0) + 1

    def is_hub(self, pid):
        return pid in self.W.hubs

    # ------------------------------------------------------------------ the entry point
    def check(self, direction, peer, pkt, now, cls=0):
        """One packet. Returns OrderedDict(verdict, reason, answer); never raises."""
        self._cur = None
        self._raw = bytes(pkt)
        try:
            how = self._check(direction, peer, bytes(pkt), now, cls)
            return OrderedDict([("verdict", "pass"), ("by", how)])
        except Drop as d:
            self.count(d.reason)
            out = OrderedDict([("verdict", "drop"), ("reason", d.reason)])
            if d.record:
                self.record(now, peer, direction, d.reason)
                out["refusal record"] = d.reason
            if d.answer:
                a = self.answer(direction, peer, now)
                out["answer"] = a
            return out

    def _check(self, direction, peer, pkt, now, cls):
        if self.hub_session_drops(peer, cls):
            # §3, §6 (draft 8): a refusal for the log too, with the reason "not a member" (a hub is no member); never
            # answered: a hub has no tunnel address to answer to
            raise Drop("not a member", record=self.hub_session_recorded())
        if not self.admitted(peer) or not self.admitted(self.me):
            # §3 (draft 9): the session's peer, or this machine, is no member of the working state that may send
            # packets: dropped before §3.1 and not parsed at all; recorded, not answered
            raise Drop("not a member", record=True)
        self.sweep(now)
        p = self.form(direction, peer, pkt)
        self._cur = p                                  # §6 (draft 9): it passed §3.1, so its record names protocol and ports
        return self.flow(direction, peer, p, now)

    def hub_session_recorded(self):
        """§3, §6 (draft 8): a packet on a hub session is recorded in the refusal log."""
        return True

    def hub_session_drops(self, peer, cls):
        """§3, §5: on a session with a hub, every class 2 packet and every class 0 IP packet is dropped and counted."""
        return self.is_hub(peer)

    def admitted(self, peer):
        return MT.is_member(self.W, peer) and peer not in getattr(self.W, "suspended", set())

    # ------------------------------------------------------------------ §3.1
    def form(self, direction, peer, pkt):
        p = Parsed()
        if len(pkt) < 1:
            raise Drop("form: empty")
        ver = pkt[0] >> 4
        if ver == 4:
            self.form_v4(p, pkt)
        elif ver == 6:
            self.form_v6_lengths(p, pkt)
        else:
            raise Drop("form: version")
        self.addresses(direction, peer, p)                                 # step 2
        if ver == 6:
            self.walk_v6(p)                                                # step 3
        if p.later:
            return p                                                       # step 5: steps 4, 6, 7 skipped
        self.carried(p)                                                    # step 4
        need = 20 if p.proto == TCP else 8
        if p.first and len(p.l4) < need:                                   # step 5
            raise Drop("form: a first fragment that does not hold the headers")
        if len(p.l4) < need:                                               # step 6
            raise Drop("form: upper header too short")
        self.ports(p)
        if p.proto in (ICMP4, ICMP6):                                      # step 7
            ok = ICMP4_OK if p.proto == ICMP4 else ICMP6_OK
            if p.l4[0] not in ok:
                raise Drop("form: ICMP type")
            p.icmp = ok[p.l4[0]]
        return p

    def form_v4(self, p, pkt):
        """Step 1, IPv4: header length exactly 20, 20 <= total length <= the bytes present; padding removed."""
        if len(pkt) < 20:
            raise Drop("form: truncated header")
        if (pkt[0] & 15) * 4 != 20:
            raise Drop("form: IPv4 header length not 20 (options)")
        tl = u16(pkt, 2)
        if tl < 20 or tl > len(pkt):
            raise Drop("form: total length")
        pkt = pkt[:tl]
        p.ver, p.raw = 4, pkt
        p.src, p.dst = ipaddress.IPv4Address(pkt[12:16]), ipaddress.IPv4Address(pkt[16:20])
        p.proto, p.ident = pkt[9], u16(pkt, 4)
        fo = u16(pkt, 6)
        more, off = bool(fo & 0x2000), (fo & 0x1FFF) * 8
        p.frag = more or off > 0
        p.first, p.later = p.frag and off == 0, off > 0
        p.offset, p.frag_start, p.l4_at = off, 20, 20
        p.l4 = pkt[20:]
        p.hdr_end = None

    def form_v6_lengths(self, p, pkt):
        """Step 1, IPv6: 1 <= payload length, 40 + payload length <= the bytes present; padding removed."""
        if len(pkt) < 40:
            raise Drop("form: truncated header")
        pl = u16(pkt, 4)
        if pl < 1 or 40 + pl > len(pkt):
            raise Drop("form: payload length")
        pkt = pkt[:40 + pl]
        p.ver, p.raw = 6, pkt
        p.src, p.dst = ipaddress.IPv6Address(pkt[8:24]), ipaddress.IPv6Address(pkt[24:40])
        p.nh0, p.frag, p.first, p.later, p.offset, p.ident = pkt[6], False, False, False, 0, None
        p.frag_start = None

    def routing_is_drop(self, nh):
        """§3.1 step 3: a routing header is a drop."""
        return nh == ROUTING

    def walk_v6(self, p):
        """Step 3: at most 8 extension headers: hop-by-hop only first, destination options, at most one fragment header;
        a routing header is a drop; every header wholly inside the payload."""
        pkt, nh, pos, n, frag_seen = p.raw, p.nh0, 40, 0, False
        while nh in (HOP, DSTOPT, FRAGMENT, ROUTING):
            if self.routing_is_drop(nh):
                raise Drop("form: a routing header")
            n += 1
            if n > 8:
                raise Drop("form: more than 8 extension headers")
            if nh == HOP and pos != 40:
                raise Drop("form: hop-by-hop not first")
            if nh == FRAGMENT:
                if frag_seen:
                    raise Drop("form: two fragment headers")
                frag_seen = True
                if pos + 8 > len(pkt):
                    raise Drop("form: an extension header runs past the payload")
                fo = u16(pkt, pos + 2)
                off, more = (fo >> 3) * 8, bool(fo & 1)
                p.ident = int.from_bytes(pkt[pos + 4:pos + 8], "big")
                nh, pos = pkt[pos], pos + 8
                p.frag_start = pos
                p.frag, p.offset = more or off > 0, off
                p.first, p.later = p.frag and off == 0, off > 0
                if p.later:                                   # step 5: the walk stops at the fragment header
                    p.proto, p.l4, p.l4_at = None, pkt[pos:], pos
                    return
                continue
            if pos + 2 > len(pkt):
                raise Drop("form: an extension header runs past the payload")
            ln = (pkt[pos + 1] + 1) * 8
            if pos + ln > len(pkt):
                raise Drop("form: an extension header runs past the payload")
            nh, pos = pkt[pos], pos + ln
        p.proto, p.l4, p.l4_at = nh, pkt[pos:], pos

    def addresses(self, direction, peer, p):
        """Step 2: in, the source is the peer's (its v4, or inside its /64) and the destination this machine's; out, the
        mirror."""
        peer_end, my_end = (p.src, p.dst) if direction == "in" else (p.dst, p.src)
        if not self.owns(peer, peer_end):
            raise Drop("bad source" if direction == "in" else "bad destination", record=True)
        if not self.owns(self.me, my_end):
            raise Drop("bad destination" if direction == "in" else "bad source", record=True)

    def owns(self, pid, addr):
        if addr.version == 4:
            return self.W.v4.get(pid) == addr
        net = self.W.v6.get(pid)
        return net is not None and addr in net

    def carried(self, p):
        """Step 4 (and §0): TCP, UDP, or ICMP of the packet's own family."""
        if p.proto not in (TCP, UDP, ICMP4 if p.ver == 4 else ICMP6):
            raise Drop("not a carried protocol", record=True)

    def ports(self, p):
        if p.proto in (TCP, UDP):
            p.sport, p.dport = u16(p.l4, 0), u16(p.l4, 2)
            p.flags = p.l4[13] if p.proto == TCP else 0
        else:
            p.sport = p.dport = u16(p.l4, 4)                # an echo's identifier, for both ports
            p.flags = 0
        if p.first:
            need = 20 if p.proto == TCP else 8
            p.hdr_end = (p.l4_at - p.frag_start) + need

    # ------------------------------------------------------------------ §1: a rule against a packet
    def port_ok(self, rule, p):
        return rule.port_lo <= p.dport <= rule.port_hi

    def rule_matches(self, rule, f, t, p):
        if not (MT.part_matches(rule.from_kind, rule.from_, self.W, f) and MT.part_matches(rule.to_kind, rule.to, self.W, t)):
            return False
        if p.proto in (TCP, UDP):
            return rule.proto in (0, p.proto) and self.port_ok(rule, p)
        if p.icmp == "echo request":
            return rule.proto == 1 or (rule.proto == 0 and (rule.port_lo, rule.port_hi) == (0, 65535))
        return False

    def allowed(self, f, t, p):
        return any(self.rule_matches(r, f, t, p) for r in self.W.rules)

    # ------------------------------------------------------------------ §3.2 and §4
    def key(self, direction, peer, p, proto=None, sport=None, dport=None, src=None, dst=None):
        proto = p.proto if proto is None else proto
        src, dst = (p.src, p.dst) if src is None else (src, dst)
        sport, dport = (p.sport, p.dport) if sport is None else (sport, dport)
        if direction == "in":
            return (peer, proto, src, sport, dst, dport)
        return (peer, proto, dst, dport, src, sport)

    def flow(self, direction, peer, p, now):
        if p.later:
            return self.later_fragment(peer, p, now)
        F, T = (peer, self.me) if direction == "in" else (self.me, peer)
        f_end = "peer" if direction == "in" else "me"
        if p.icmp == "error":
            return self.icmp_error(direction, peer, p, now)
        k = self.key(direction, peer, p)
        e = self.flows.get(k)
        if e is not None and self.may_send(e, f_end, p):              # step 2
            self.update(e, f_end, p, now)
            self.first_fragment(peer, p, k, now)
            return "the flow"
        if not self.can_open(p):                                      # step 3: an echo reply opens nothing
            raise Drop("an echo reply that belongs to no flow it may be sent on")
        if not self.allowed(F, T, p):
            if not MT.may_talk(self.W, F, T)[0]:
                raise Drop("the peer may not talk", record=True, answer=True)
            raise Drop("no rule", record=True, answer=True)
        if e is not None:                                             # F may not send on it: F becomes an opener
            e["openers"].add(f_end)
            self.update(e, f_end, p, now)
            self.first_fragment(peer, p, k, now)
            return "a rule (%s added as an opener)" % f_end
        self.make(k, peer, f_end, F, T, p, now)
        self.first_fragment(peer, p, k, now)
        return "a rule (a new entry, opened by %s)" % ("the peer" if f_end == "peer" else "this machine")

    def can_open(self, p):
        """§3.2 step 3: any TCP segment, any UDP packet, an ICMP echo request; an echo reply can't."""
        return p.icmp != "echo reply"

    def may_send(self, e, f_end, p):
        """§4.1: either end, except a SYN without ACK only from an opener, an echo request only from an opener and an echo
        reply only from the other end."""
        if p.proto == TCP and p.flags & SYN and not p.flags & ACK:
            return f_end in e["openers"]
        if getattr(p, "icmp", None) == "echo request":
            return f_end in e["openers"]
        if getattr(p, "icmp", None) == "echo reply":
            return f_end not in e["openers"]
        return True

    def make(self, k, peer, f_end, F, T, p, now):
        if self.per_peer.get(peer, 0) >= PER_PEER:
            raise Drop("table full", record=True)
        if len(self.flows) >= ALL:
            most = max(self.per_peer, key=lambda q: self.per_peer[q])
            idle = min((x for x in self.flows.values() if x["peer"] == most), key=lambda x: x["ext"])
            self.forget(idle["key"])
        if p.proto == TCP:
            state = "opening" if p.flags & SYN and not p.flags & ACK else "unconfirmed"
        elif p.proto == UDP:
            state = "udp one"
        else:
            state = "echo"
        openers = {f_end}
        q = Parsed()
        q.__dict__.update(p.__dict__)
        q.dport = p.sport
        if self.allowed(T, F, q):                                    # rules allow both directions when it is made
            openers.add("me" if f_end == "peer" else "peer")
        self.flows[k] = {"key": k, "peer": peer, "proto": p.proto, "openers": openers, "state": state, "ext": now,
                         "seen": {f_end}, "fin": set()}
        self.per_peer[peer] = self.per_peer.get(peer, 0) + 1

    def forget(self, k):
        e = self.flows.pop(k)
        self.per_peer[e["peer"]] -= 1
        self.drop_fragments_of(k)

    def update(self, e, f_end, p, now):
        first_from_other = f_end not in e["seen"]
        e["seen"].add(f_end)
        if f_end in e["openers"] or first_from_other:
            e["ext"] = now
        if e["proto"] == TCP:
            if p.flags & RST:
                e["state"] = "closing"
            else:
                if p.flags & FIN:
                    e["fin"].add(f_end)
                if len(e["fin"]) == 2:
                    e["state"] = "closing"
                elif e["state"] in ("opening", "unconfirmed") and len(e["seen"]) == 2:
                    e["state"] = "open"
        elif e["proto"] == UDP and len(e["seen"]) == 2:
            e["state"] = "udp both"

    def alive(self, e, now):
        """§4.1 (draft 7): alive while LESS than its life has passed since it was last extended; gone at its life."""
        return now - e["ext"] < LIVES[e["state"]]

    def frag_alive(self, f, now):
        """§4.1, §4.3 (draft 7): a fragment entry's 10 s are counted the same way."""
        return now - f["at"] < FRAG_LIFE

    def sweep(self, now):
        if self.swept == now:
            return
        self.swept = now
        for k in [k for k, e in self.flows.items() if not self.alive(e, now)]:
            self.forget(k)
        for k in [k for k, f in self.frags.items() if not self.frag_alive(f, now)]:
            del self.frags[k]

    def icmp_error(self, direction, peer, p, now):
        """§3.2 step 1: passes only if it quotes a packet that the receiving end of the error sent to the other end on a
        flow in the table for this session's peer; it makes no entry, and never opens a flow."""
        if self.quote_ok(direction, peer, p):
            return "an ICMP error quoting a flow"
        raise Drop("an ICMP error that quotes no flow of this peer")

    def quote_ok(self, direction, peer, p):
        q = p.l4[8:]
        try:
            if p.ver == 4:
                if len(q) < 28 or q[0] >> 4 != 4:
                    return False
                ihl = (q[0] & 15) * 4
                qsrc, qdst, qproto = ipaddress.IPv4Address(q[12:16]), ipaddress.IPv4Address(q[16:20]), q[9]
                up = q[ihl:]
            else:
                if len(q) < 48 or q[0] >> 4 != 6:
                    return False
                qsrc, qdst, qproto = ipaddress.IPv6Address(q[8:24]), ipaddress.IPv6Address(q[24:40]), q[6]
                up = q[40:]
            if len(up) < 8:
                return False
            if qproto in (TCP, UDP):
                qs, qd = u16(up, 0), u16(up, 2)
            elif qproto in (ICMP4, ICMP6):
                qs = qd = u16(up, 4)
            else:
                return False
        except (IndexError, ValueError):
            return False
        # the quoted packet went from the error's receiver to its sender: in, from this machine to the peer
        if direction == "in":
            k = (peer, qproto, qdst, qd, qsrc, qs)
        else:
            k = (peer, qproto, qsrc, qs, qdst, qd)
        return k in self.flows

    # ------------------------------------------------------------------ §4.3
    def frag_key(self, peer, p):
        return (peer, p.src, p.dst, p.ident) + ((p.proto,) if p.ver == 4 else ())

    def first_fragment(self, peer, p, flow_key, now):
        if not p.first:
            return
        mine = [k for k, f in self.frags.items() if k[0] == peer]
        if len(mine) >= FRAG_PER_PEER:
            del self.frags[mine[0]]
        self.frags[self.frag_key(peer, p)] = {"flow": flow_key, "hdr_end": p.hdr_end, "at": now,
                                              "proto": p.proto}

    def frag_lookup(self, peer, p):
        k = (peer, p.src, p.dst, p.ident) + ((p.proto,) if p.ver == 4 else ())
        return self.frags.get(k)

    def later_fragment(self, peer, p, now):
        """§4.3: a later fragment passes only if its key is there, its offset is at or beyond hdr_end, and the flow's
        entry still exists. (In IPv6 its protocol is the first fragment's; its next-header field is not compared.)"""
        f = self.frag_lookup(peer, p)
        if f is None:
            raise Drop("a later fragment with no entry in the fragment table")
        if p.offset < f["hdr_end"]:
            raise Drop("a later fragment below its entry's hdr_end")
        if f["flow"] not in self.flows:
            raise Drop("a later fragment whose flow is gone")
        return "the fragment table"

    def drop_fragments_of(self, flow_key):
        for k in [k for k, f in self.frags.items() if f["flow"] == flow_key]:
            del self.frags[k]

    # ------------------------------------------------------------------ §4.1 restart, §4.2 a state change
    def restart(self):
        self.flows, self.frags, self.per_peer, self.swept = OrderedDict(), OrderedDict(), {}, None

    def apply_state(self, world, now):
        """§4.2: openers checked again one by one; an entry stays only if an opener is left; entries of a peer that is no
        longer a member or is suspended are deleted; §2 is applied again to every session."""
        self.W = world
        for k, e in list(self.flows.items()):
            peer = e["peer"]
            if not self.admitted(peer):
                self.forget(k)
                continue
            keep = set()
            for end in e["openers"]:
                f, t = (peer, self.me) if end == "peer" else (self.me, peer)
                q = Parsed()
                q.proto, q.icmp = e["proto"], ("echo request" if e["proto"] in (ICMP4, ICMP6) else None)
                q.dport = k[3] if end == "me" else k[5]
                if self.allowed(f, t, q):
                    keep.add(end)
            if keep:
                e["openers"] = keep
            else:
                self.forget(k)
        self.sessions = {s for s in self.sessions if self.is_hub(s) or
                         (self.admitted(s) and MT.admit_at_most(world, self.me, s)[1] == "yes")}

    # ------------------------------------------------------------------ §6
    def record_fields(self):
        """§6 (draft 9): a record carries the protocol and the ports only of a packet that passed §3.1; a packet refused
        in §3.1 or before it (unparsed) has neither."""
        c = self._cur
        return (None, None, None) if c is None else (c.proto, c.sport, c.dport)

    def record(self, now, peer, direction, reason):
        self.log.append((now, self.name(peer), direction, reason) + tuple(self.record_fields()))
        theirs = [i for i, r in enumerate(self.log) if r[1] == self.name(peer)]
        if len(theirs) > LOG_PER_PEER:
            del self.log[theirs[0]]
        if len(self.log) > LOG_ALL:
            del self.log[0]

    def answer(self, direction, peer, now):
        """§3.2: administratively prohibited, at most 10 a second per peer: in, to the peer on the session from this
        machine's address; out, to the local sender from the peer's address."""
        times = [t for t in self.answers.get(peer, []) if now - t < 1]
        if len(times) >= ANSWERS_PER_SECOND:
            self.answers[peer] = times
            return "none (10 this second already)"
        self.answers[peer] = times + [now]
        return ("ICMP administratively prohibited to the peer, from this machine's address" if direction == "in" else
                "ICMP administratively prohibited to the local sender, from the peer's address")
