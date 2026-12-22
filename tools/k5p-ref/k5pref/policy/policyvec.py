"""Policy §8's vectors AV1 to AV11 and AN1 to AN28 (spec/k5net-policy-v1.md draft 8), each judged at the packet level by
the reference's engine (engine.py) at both ends: the sender's check ("out") and the receiver's ("in"). AV5 is
`may_talk` and is av5.json (job 56). Each vector asserts its required result; a vector that disagrees raises."""

from ..wire import rep
import hashlib
import ipaddress
import json
import os
from collections import OrderedDict

from .. import handgiven as HG
from .. import stated as ST
from ..cplane.state import Rule
from . import engine as EN
from . import maytalk as MT
from . import packets as P

PID = MT.PID
V4 = OrderedDict([("A", "10.0.0.90"), ("B", "10.0.0.10"), ("C", "10.0.0.91"), ("D", "10.0.0.92"), ("E", "10.0.0.93")])
V6 = OrderedDict((n, "2001:2:0:%s::/64" % n.lower()) for n in "ABCDE")                 # §8 (draft 7)
ADDR6 = {n: "2001:2:0:%s::1" % n.lower() for n in "ABCDE"}
FIXED = OrderedDict([
    ("the network's prefixes", "10.0.0.0/24 and 2001:2:0::/48 (§8, draft 7)"),
    ("addresses", "A 10.0.0.90, B 10.0.0.10, C 10.0.0.91, D 10.0.0.92, E 10.0.0.93; each member's IPv6 address ::1 in "
                  "2001:2:0:a::/64 to 2001:2:0:e::/64 (§8, draft 7)"),
    ("peer_ids", "one byte sixteen times: A1, B2, C3, D4, E5, and 48 for H (§8, draft 7)"),
    ("free bytes of each packet", "§8's values wherever a vector needs no other: TTL and hop limit 64, source ports from "
                                  "40000, IPv4 identification 0x1000, TCP sequence 1000 and window 64240, echo identifier "
                                  "0x1234 sequence 1, every checksum correct; where a vector needs others (more source "
                                  "ports, another identification, payloads), the file's bytes are the vector"),
    ("time", "seconds from the vector's start"),
])
ANSWER_IN = "ICMP administratively prohibited to the peer, from this machine's address"
ANSWER_OUT = "ICMP administratively prohibited to the local sender, from the peer's address"


def rules_av():
    return OrderedDict((k, r) for k, (r, _d) in MT.av5_rules().items())


def vector_rules(named):
    """§8 (draft 8): a vector that names rules has exactly those rules in its state, in place of R1 to R5."""
    return OrderedDict(named)


def rules_shown(named, words):
    """Each named rule in its 39 bytes, as §8 shows R1 to R5."""
    return OrderedDict((k, OrderedDict([("rule", words[k]), ("bytes", r.encode().hex())])) for k, r in named.items())


class Net:
    """The §8 world: members A to E, hub H, the rules given; a Machine for each member, with its §2 sessions."""

    def __init__(self, rules=None, suspended=(), extra_members=()):
        self.named = rules is not None
        self.rules = rules_av() if rules is None else vector_rules(rules)
        self.suspended = set(PID[n] for n in suspended)
        self.names = {v: k for k, v in PID.items()}
        self.M = {n: EN.Machine(PID[n], self.world(), self.names) for n in "ABCDE"}
        for n, m in self.M.items():
            m.sessions = {PID[x] for x in "ABCDEH" if x != n and MT.admit_at_most(m.W, PID[n], PID[x])[1] == "yes"}

    def world(self):
        members = [(PID[n], r) for n, r in MT.ROLES.items()]
        W = MT.World(members, [PID["H"]], list(self.rules.values()), (), self.names)
        W.rules_named = list(self.rules.items())
        W.v4 = {PID[n]: ipaddress.IPv4Address(V4[n]) for n in V4}
        W.v6 = {PID[n]: ipaddress.IPv6Network(V6[n]) for n in V6}
        W.suspended = set(self.suspended)
        return W

    def apply(self, now, rules=None, suspended=None):
        if rules is not None:
            self.rules = vector_rules(rules) if self.named else rules
        if suspended is not None:
            self.suspended = set(PID[n] for n in suspended)
        for m in self.M.values():
            m.apply_state(self.world(), now)

    def send(self, f, t, pkt, now, label, force=False, cls=0):
        out = self.M[f].check("out", PID[t], pkt, now, cls) if f in self.M else None
        inn = None
        if t in self.M and (force or out is None or out["verdict"] == "pass"):
            inn = self.M[t].check("in", PID[f], pkt, now, cls)
        step = OrderedDict([("t", now), ("what", label), ("from", f), ("to", t), ("packet", pkt.hex())])
        if out is not None:
            step["at %s (out)" % f] = out
        if inn is not None:
            step["at %s (in)" % t] = inn
        return step

    def at(self, n, peer, direction, pkt, now, label, cls=0):
        r = self.M[n].check(direction, PID[peer], pkt, now, cls)
        return OrderedDict([("t", now), ("what", label), ("at", "%s (%s, the session with %s)" % (n, direction, peer)),
                            ("packet", pkt.hex()), ("verdict", r)])

    def entry(self, n, peer):
        es = [e for e in self.M[n].flows.values() if e["peer"] == PID[peer]]
        return [OrderedDict([("state", e["state"]), ("openers", sorted(e["openers"])), ("life", EN.LIVES[e["state"]])])
                for e in es]


def v(r, verdict, reason=None, answer=None, record=None):
    assert r["verdict"] == verdict, r
    if reason is not None:
        assert r["reason"] == reason, (r, reason)
    if answer is not None:
        assert r.get("answer") == answer, r
    if record is not None:
        assert r.get("refusal record") == record, r


def ends(step, f, t):
    return step.get("at %s (out)" % f), step.get("at %s (in)" % t)


def syn(f, t, sport, dport, flags=P.SYN):
    return P.ipv4(V4[f], V4[t], P.TCP, P.tcp(V4[f], V4[t], sport, dport, flags))


def ack(f, t, sport, dport, flags=P.ACK, data=b""):
    return P.ipv4(V4[f], V4[t], P.TCP, P.tcp(V4[f], V4[t], sport, dport, flags, data))


def udp(f, t, sport, dport, data=b"x"):
    return P.ipv4(V4[f], V4[t], P.UDP, P.udp(V4[f], V4[t], sport, dport, data))


def ping(f, t, typ, ident=0x1234, seq=1):
    return P.ipv4(V4[f], V4[t], P.ICMP4, P.echo4(typ, ident, seq))


def quote(pkt):
    return pkt[:28]


def rec(vid, inp, required, steps, more=None):
    r = OrderedDict([("id", vid), ("input", inp), ("required (§8)", required), ("steps", steps)])
    if more:
        r.update(more)
    return r


# ---------------------------------------------------------------------------- positive
def av1():
    n = Net()
    s1 = n.send("A", "B", syn("A", "B", 40000, 22), 0, "A to B, TCP SYN to port 22")
    o, i = ends(s1, "A", "B")
    v(o, "pass"), v(i, "pass")
    s2 = n.send("B", "A", syn("B", "A", 22, 40000, P.SYN | P.ACK), 0, "B's SYN+ACK back")
    o, i = ends(s2, "B", "A")
    v(o, "pass"), v(i, "pass")
    assert o["by"] == "the flow" and i["by"] == "the flow"
    e = n.entry("B", "A")
    assert e == [OrderedDict([("state", "open"), ("openers", ["peer"]), ("life", 7440)])]
    return rec("AV1", "A to B, TCP SYN to port 22", "allowed by R1; the entry; the SYN+ACK back passes as a reply",
               [s1, s2], {"B's entry": e})


def av2():
    n = Net()
    s = n.send("C", "B", syn("C", "B", 40000, 443), 0, "C to B, TCP SYN to port 443")
    v(s["at C (out)"], "pass"), v(s["at B (in)"], "pass")
    return rec("AV2", "C to B, TCP 443", "R2", [s])


def av3():
    n = Net()
    s1 = n.send("A", "B", ping("A", "B", 8), 0, "A pings B (echo request)")
    v(s1["at A (out)"], "pass"), v(s1["at B (in)"], "pass")
    s2 = n.send("B", "A", ping("B", "A", 0), 0, "B's echo reply")
    v(s2["at B (out)"], "pass"), v(s2["at A (in)"], "pass")
    assert s2["at A (in)"]["by"] == "the flow"
    return rec("AV3", "A pings B", "R3; the echo reply passes", [s1, s2])


def av4():
    n = Net()
    s = n.send("A", "B", udp("A", "B", 40001, 5005), 0, "A to B, UDP 5005")
    v(s["at A (out)"], "pass"), v(s["at B (in)"], "pass")
    return rec("AV4", "A to B, UDP 5005", "R4", [s])


def av6():
    n = Net()
    pk = udp("A", "B", 40001, 5005)
    s1 = n.send("A", "B", pk, 0, "AV4's packet")
    flows = (len(n.M["A"].flows), len(n.M["B"].flows))
    err = P.ipv4(V4["B"], V4["A"], P.ICMP4, P.icmp4(3, 3, b"\0\0\0\0", quote(pk)))
    s2 = n.send("B", "A", err, 1, "B's ICMP port unreachable quoting AV4's packet")
    v(s2["at B (out)"], "pass"), v(s2["at A (in)"], "pass")
    assert (len(n.M["A"].flows), len(n.M["B"].flows)) == flows
    return rec("AV6", "an ICMP port unreachable from B quoting AV4's packet", "passes with no entry", [s1, s2],
               {"entries made by the error": 0})


def av7():
    n = Net()
    seg = P.tcp(ADDR6["A"], ADDR6["B"], 40000, 22, P.SYN)
    pk = P.ipv6(ADDR6["A"], ADDR6["B"], 60, P.ext(P.TCP) + seg)
    s = n.send("A", "B", pk, 0, "an IPv6 TCP SYN from A's /64 to B's, port 22, behind a destination-options header")
    v(s["at A (out)"], "pass"), v(s["at B (in)"], "pass")
    return rec("AV7", "an IPv6 TCP SYN from A's /64 to B's, port 22, behind a destination-options header", "allowed", [s])


def av8():
    n = Net()
    steps = [n.send("A", "B", syn("A", "B", 40000, 22), 0, "AV1: SYN"),
             n.send("B", "A", syn("B", "A", 22, 40000, P.SYN | P.ACK), 0, "AV1: SYN+ACK")]
    n.M["B"].restart()
    steps.append(OrderedDict([("t", 1), ("what", "B's daemon restarts: its table is empty")]))
    s = n.send("A", "B", ack("A", "B", 40000, 22), 2, "A's next segment (ACK)")
    v(s["at A (out)"], "pass"), v(s["at B (in)"], "pass")
    e1 = n.entry("B", "A")
    assert e1 == [OrderedDict([("state", "unconfirmed"), ("openers", ["peer"]), ("life", 300)])]
    steps.append(s)
    s = n.send("B", "A", ack("B", "A", 22, 40000), 2, "B's answer")
    v(s["at B (out)"], "pass")
    e2 = n.entry("B", "A")
    assert e2[0]["state"] == "open"
    steps.append(s)
    return rec("AV8", "a daemon restart at B during AV1", "A's next segment re-makes the entry as unconfirmed, and B's answer "
               "makes it open", steps, {"B's entry after A's segment": e1, "after B's answer": e2})


def av9():
    n = Net()
    script = [(0, "A", "B", 40000, 22, P.SYN, "SYN"), (1, "B", "A", 22, 40000, P.SYN | P.ACK, "SYN+ACK"),
              (2, "A", "B", 40000, 22, P.ACK, "ACK"), (3, "A", "B", 40000, 22, P.ACK | P.PSH, "data"),
              (10, "A", "B", 40000, 22, P.FIN | P.ACK, "FIN from A"), (11, "B", "A", 22, 40000, P.FIN | P.ACK, "FIN from B")]
    steps, states = [], []
    for t, f, to, sp, dp, fl, lab in script:
        s = n.send(f, to, ack(f, to, sp, dp, fl), t, lab)
        assert all(x["verdict"] == "pass" for k, x in s.items() if k.startswith("at "))
        s["B's entry after"] = n.entry("B", "A")
        states.append(s["B's entry after"][0]["state"])
        steps.append(s)
    assert states == ["opening", "open", "open", "open", "open", "closing"]
    s = n.send("B", "A", ack("B", "A", 22, 40000), 22, "B, 11 s after the closing state began")
    v(s["at B (out)"], "drop", "no rule")
    s["B's entry after"] = n.entry("B", "A")
    assert s["B's entry after"] == []
    steps.append(s)
    return rec("AV9", "the entry lifetimes for a scripted TCP connection", "opening, open, closing", steps,
               {"lifetimes (s)": OrderedDict([("opening", 30), ("open", 7440), ("closing", 10)])})


def av10(order):
    n = Net()
    s0 = n.send("A", "B", udp("A", "B", 40001, 5005), 0, "AV4's packet")
    data = ST.state("the datagram's UDP payload (2,992 bytes)", ST.made(bytes(range(256)) * 11 + bytes(range(256))[:176]))          # 2,992 bytes: a 3,000-byte UDP datagram
    whole = P.ipv4(V4["B"], V4["A"], P.UDP, P.udp(V4["B"], V4["A"], 5005, 40001, data), ident=0x2000)
    fr = P.fragments_v4(whole, [1480, 1480, 40])
    steps = [s0]
    for k in order:
        s = n.send("B", "A", fr[k], 1, "fragment %d of 3" % (k + 1))
        v(s["at B (out)"], "pass"), v(s["at A (in)"], "pass")
        steps.append(s)
    by = [s["at A (in)"]["by"] for s in steps[1:]]
    assert by[0] == "the flow" and by[1:] == ["the fragment table"] * 2
    return steps


def av10_rec():
    return rec("AV10", "a 3,000-byte UDP answer from B on AV4's flow, in three fragments", "all three pass (the first as a "
               "reply on the flow, the others by the fragment table), in order and with the last before the middle",
               OrderedDict([("in order", av10([0, 1, 2])), ("the last before the middle", av10([0, 2, 1]))]))


def av11():
    n = Net()
    s1 = n.send("C", "B", syn("C", "B", 40000, 8443), 0, "C to B, TCP 8443")
    s2 = n.send("C", "B", udp("C", "B", 40002, 8443), 0, "C to B, UDP 8443")
    for s in (s1, s2):
        v(s["at C (out)"], "pass"), v(s["at B (in)"], "pass")
    return rec("AV11", "C to B, TCP 8443 and UDP 8443 under R5", "allowed by R5", [s1, s2])


# ---------------------------------------------------------------------------- negative
def an1():
    n = Net()
    s = n.send("C", "B", syn("C", "B", 40000, 22), 0, "C to B, TCP 22", force=True)
    v(s["at C (out)"], "drop", "no rule", ANSWER_OUT, "no rule")
    v(s["at B (in)"], "drop", "no rule", ANSWER_IN, "no rule")
    return rec("AN1", "C to B, TCP 22 (no rule)", "dropped; ICMP administratively prohibited to C, from B's address; a "
               "refusal record 'no rule'", [s])


def an2():
    n = Net()
    s = n.send("B", "A", syn("B", "A", 40000, 22), 0, "B to A, TCP SYN to port 22", force=True)
    v(s["at B (out)"], "drop", "no rule"), v(s["at A (in)"], "drop", "no rule")
    return rec("AN2", "B to A, TCP SYN to port 22 (rules run one way)", "dropped at B's sender check and, if forced past "
               "it, at A", [s])


def an3():
    n = Net()
    pk = P.ipv4(V4["C"], V4["B"], P.TCP, P.tcp(V4["C"], V4["B"], 40000, 22, P.SYN))
    s = n.at("B", "A", "in", pk, 0, "in A's session, a packet whose source is C's address")
    v(s["verdict"], "drop", "bad source", record="bad source")
    return rec("AN3", "in A's session, a packet whose source is C's address", "dropped: bad source", [s])


def an4():
    n = Net()
    steps = []
    for dst, lab in ((V4["C"], "addressed to C"), ("255.255.255.255", "to a broadcast address"),
                     ("224.0.0.1", "to a multicast address")):
        pk = P.ipv4(V4["A"], dst, P.UDP, P.udp(V4["A"], dst, 40000, 5005, b"x"))
        s = n.at("B", "A", "in", pk, 0, "in A's session, a packet " + lab)
        v(s["verdict"], "drop", "bad destination")
        steps.append(s)
    return rec("AN4", "in A's session, a packet addressed to C, to a broadcast address, to a multicast address",
               "dropped: bad destination", steps)


def an5():
    n = Net()
    s = n.send("A", "B", ack("A", "B", 40000, 443), 0, "A to B, TCP ACK only, no entry, port 443", force=True)
    v(s["at A (out)"], "drop", "no rule"), v(s["at B (in)"], "drop", "no rule")
    return rec("AN5", "A to B, a TCP segment with ACK only and no entry, to port 443", "dropped", [s])


def an6():
    n = Net()
    steps = []
    for port in (5011, 4999):
        s = n.send("A", "B", udp("A", "B", 40001, port), 0, "A to B, UDP %d" % port, force=True)
        v(s["at A (out)"], "drop", "no rule"), v(s["at B (in)"], "drop", "no rule")
        steps.append(s)
    return rec("AN6", "A to B, UDP 5011; UDP 4999", "dropped", steps)


def an7():
    steps = []
    n = Net()
    whole = P.ipv4(V4["A"], V4["B"], P.UDP, P.udp(V4["A"], V4["B"], 40001, 5005, ST.state("the fragmented datagram's UDP payload (2000 bytes)", rep(0x79, 2000))), ident=0x3000)
    fr = P.fragments_v4(whole, [1480, 528])
    s = n.at("B", "A", "in", fr[1], 0, "a non-first fragment with no entry in the fragment table")
    v(s["verdict"], "drop", "a later fragment with no entry in the fragment table")
    steps.append(s)
    # IPv6: a destination-options header inside the fragmented part; then a fragment at offset 1 (8 bytes)
    n = Net()
    seg = P.tcp(ADDR6["A"], ADDR6["B"], 40000, 22, P.SYN, ST.state("the IPv6 TCP segment's payload (64 bytes)", rep(0x7a, 64)))
    part = P.ext(P.TCP) + seg
    first = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(60, 0, True, 0x7777) + part[:48])
    later = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(60, 8, True, 0x7777) + part[8:56])
    s1 = n.at("B", "A", "in", first, 0, "an IPv6 first fragment (destination options and TCP in the fragmented part)")
    v(s1["verdict"], "pass")
    s2 = n.at("B", "A", "in", later, 0, "a fragment at offset 1 (8 bytes), below its entry's hdr_end (28)")
    v(s2["verdict"], "drop", "a later fragment below its entry's hdr_end")
    steps += [s1, s2]
    n = Net()
    seg = P.tcp(V4["A"], V4["B"], 40000, 22, P.SYN)
    cut = P.ipv4(V4["A"], V4["B"], P.TCP, seg[:16], mf=True, ident=0x3100)
    s = n.at("B", "A", "in", cut, 0, "an IPv4 first fragment whose TCP header is cut short (16 bytes)")
    v(s["verdict"], "drop", "form: a first fragment that does not hold the headers")
    steps.append(s)
    chain = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(60, 0, True, 0x7778) + P.ext(P.TCP, 1)[:10])
    s = n.at("B", "A", "in", chain, 0, "an IPv6 first fragment whose header chain is cut short")
    v(s["verdict"], "drop", "form: an extension header runs past the payload")
    steps.append(s)
    n = Net()
    whole = P.ipv4(V4["A"], V4["B"], P.UDP, P.udp(V4["A"], V4["B"], 40001, 5005, ST.state("the fragmented datagram's UDP payload (2000 bytes)", rep(0x77, 2000))), ident=0x3200)
    fr = P.fragments_v4(whole, [1480, 528])
    s1 = n.at("B", "A", "in", fr[0], 0, "a first fragment (it passes, under R4)")
    v(s1["verdict"], "pass")
    s2 = n.at("B", "A", "in", fr[1], 11, "its later fragment, 11 seconds after")
    v(s2["verdict"], "drop", "a later fragment with no entry in the fragment table")
    steps += [s1, s2]
    return rec("AN7", "a non-first fragment with no entry; a fragment below its entry's hdr_end (IPv6, destination options "
               "inside the fragmented part, offset 1); a first fragment whose header chain or TCP header is cut short; a "
               "fragment 11 seconds after its first", "dropped", steps)


def an8():
    n = Net()
    tcpseg = P.tcp(V4["A"], V4["B"], 40000, 22, P.SYN)
    good = P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg)
    seg6 = P.tcp(ADDR6["A"], ADDR6["B"], 40000, 22, P.SYN)
    cases = [
        ("a truncated IPv4 header", good[:10], "form: truncated header"),
        ("a total length beyond the bytes present", P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg, total=100),
         "form: total length"),
        ("version 5", bytes([0x55]) + good[1:], "form: version"),
        ("IPv4 with header length 24 (an option)", P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg, ihl=6, options=b"\x01" * 4),
         "form: IPv4 header length not 20 (options)"),
        ("IPv4 with header length 60 and total length 40", P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg, ihl=15, total=40),
         "form: IPv4 header length not 20 (options)"),
        ("IPv4 with total length 19", P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg, total=19), "form: total length"),
        ("IPv6 with payload length 0", P.ipv6(ADDR6["A"], ADDR6["B"], P.TCP, seg6, plen=0), "form: payload length"),
        ("an extension header that runs past the payload", P.ipv6(ADDR6["A"], ADDR6["B"], 60, P.ext(P.TCP, 2)[:16]),
         "form: an extension header runs past the payload"),
        ("two fragment headers", P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(44, 0, True, 1) + P.frag6(P.TCP, 0, True, 2)
                                        + seg6), "form: two fragment headers"),
        ("hop-by-hop after another header", P.ipv6(ADDR6["A"], ADDR6["B"], 60, P.ext(0) + P.ext(P.TCP) + seg6),
         "form: hop-by-hop not first"),
        ("a TCP packet 2 bytes long past its IP header", P.ipv4(V4["A"], V4["B"], P.TCP, tcpseg[:2]),
         "form: upper header too short"),
    ]
    steps = []
    for lab, pk, why in cases:
        s = n.at("B", "A", "in", pk, 0, lab)
        v(s["verdict"], "drop", why)
        steps.append(s)
    return rec("AN8", "malformed packets", "dropped; the daemon keeps running", steps,
               {"the daemon keeps running": "every check returned a verdict; none raised"})


def an9():
    n = Net()
    seg6 = P.tcp(ADDR6["A"], ADDR6["B"], 40000, 22, P.SYN)
    nine = b"".join(P.ext(60) for _ in range(8)) + P.ext(P.TCP)
    cases = [("an IPv6 packet with 9 extension headers", P.ipv6(ADDR6["A"], ADDR6["B"], 60, nine + seg6),
              "form: more than 8 extension headers"),
             ("an IPv6 routing header, segments left 0", P.ipv6(ADDR6["A"], ADDR6["B"], 43, P.routing(P.TCP, 0) + seg6),
              "form: a routing header"),
             ("an IPv6 routing header, segments left 1", P.ipv6(ADDR6["A"], ADDR6["B"], 43, P.routing(P.TCP, 1) + seg6),
              "form: a routing header"),
             ("an IPv4 packet with a source-route option (LSRR)",
              P.ipv4(V4["A"], V4["B"], P.TCP, P.tcp(V4["A"], V4["B"], 40000, 22, P.SYN), ihl=7,
                     options=bytes([131, 7, 4]) + ipaddress.IPv4Address("198.18.0.1").packed + b"\0"),
              "form: IPv4 header length not 20 (options)")]
    steps = []
    for lab, pk, why in cases:
        s = n.at("B", "A", "in", pk, 0, lab)
        v(s["verdict"], "drop", why)
        steps.append(s)
    return rec("AN9", "9 extension headers; a routing header (segments left 0 and 1); an IPv4 source-route option",
               "dropped", steps)


def open_av1(n, t=0):
    return [n.send("A", "B", syn("A", "B", 40000, 22), t, "AV1: SYN"),
            n.send("B", "A", syn("B", "A", 22, 40000, P.SYN | P.ACK), t, "AV1: SYN+ACK")]


def an10():
    n = Net()
    steps = open_av1(n)
    whole = P.ipv4(V4["A"], V4["B"], P.TCP, P.tcp(V4["A"], V4["B"], 40000, 22, P.ACK, ST.state("the fragmented segment's TCP payload (2000 bytes)", rep(0x64, 2000))), ident=0x4000)
    fr = P.fragments_v4(whole, [1480, 540])
    s = n.send("A", "B", fr[0], 1, "a first fragment of the flow (it passes)")
    v(s["at B (in)"], "pass")
    steps.append(s)
    r = rules_av()
    del r["R1"]
    n.apply(2, rules=r)
    steps.append(OrderedDict([("t", 2), ("what", "a new state removes R1"), ("B's entry", n.entry("B", "A")),
                              ("A's entry", n.entry("A", "B"))]))
    assert n.entry("B", "A") == [] and n.entry("A", "B") == []
    s1 = n.send("A", "B", ack("A", "B", 40000, 22), 3, "A's next segment", force=True)
    s2 = n.send("B", "A", ack("B", "A", 22, 40000), 3, "B's next segment", force=True)
    s3 = n.at("B", "A", "in", fr[1], 3, "the later fragment of the flow")
    v(s1["at B (in)"], "drop", "no rule"), v(s2["at A (in)"], "drop", "no rule")
    v(s3["verdict"], "drop", "a later fragment with no entry in the fragment table")
    return rec("AN10", "AV1's connection is open; a new state removes R1", "the entry is deleted when the state is applied; "
               "the next segment either way is dropped; a fragment of that flow whose first fragment passed before the "
               "change is dropped", steps + [s1, s2, s3])


def an11():
    n = Net()
    steps = open_av1(n)
    n.apply(1, suspended=["A"])
    assert n.entry("B", "A") == [] and PID["A"] not in n.M["B"].sessions
    steps.append(OrderedDict([("t", 1), ("what", "A is suspended"), ("B's entry", []),
                              ("B's session with A", "gone (Control §7; policy §2 applied again)")]))
    s = n.at("B", "A", "in", ack("A", "B", 40000, 22), 2, "a segment from A")
    v(s["verdict"], "drop", "not a member", record="not a member")
    assert "answer" not in s["verdict"]
    log_a = [x for x in n.M["B"].log if x[1] == "A"]
    assert len(log_a) == 1 and log_a[0][3:] == ("not a member", None, None, None), log_a
    return rec("AN11", "AV1's connection is open; A is suspended", "the same, and the session goes (Control §7); a segment "
               "from A after that is dropped unparsed and recorded with the reason 'not a member', with no protocol and no "
               "ports", steps + [s], OrderedDict([("B's refusal log, A's record", [log_rec(x) for x in log_a])]))


def an12():
    n = Net()
    last = None
    pkts = []
    for i in range(8193):
        pk = udp("A", "B", 1 + i, 5005)
        pkts.append(pk.hex())
        r = n.M["B"].check("in", PID["A"], pk, 0)
        if i < 8192:
            assert r["verdict"] == "pass", (i, r)
        last = r
    v(last, "drop", "table full", record="table full")
    assert n.M["B"].counters.get("table full") == 1
    s = n.send("C", "B", syn("C", "B", 40000, 443), 0, "C to B, TCP 443, after")
    v(s["at B (in)"], "pass")
    return rec("AN12", "8,193 flows from A: A to B, UDP to port 5005 (R4), one packet from each source port 1 to 8193 in that "
               "order, within one second; then C to B, TCP 443",
               "the first 8,192 pass at B; the last is dropped, counted for a full table and recorded with the reason "
               "'table full'; C's flow passes: C's flows are unaffected",
               [OrderedDict([("t", 0), ("what", "8,193 UDP packets from A to B port 5005, source ports 1 to 8,193 in that "
                                               "order, each judged at B (in)"),
                             ("packets", pkts), ("the first 8,192", "pass"), ("the 8,193rd", last),
                             ("B's counter 'table full'", 1)]), s])


def an13():
    n = Net()
    W = n.M["B"].W
    lines = []
    for me, peer, lab in (("B", "E", "E (no rule to B) sends B an INIT"), ("B", "D", "D sends B an INIT"),
                          ("D", "B", "B sends D an INIT")):
        row, adm = MT.admit_at_most(W, PID[me], PID[peer])
        assert adm == "no"
        lines.append(OrderedDict([("what", lab), ("at", me), ("§2", "%s: admit at most %s" % (row, adm)),
                                  ("result", "no answer")]))
    row, adm = MT.admit_at_most(W, PID["B"], PID["H"])
    assert adm == "yes"
    lines.append(OrderedDict([("what", "D's heartbeat"), ("result", "reaches B through a hub: B's session with H is "
                                                                    "normal (%s)" % row)]))
    return rec("AN13", "E sends B an INIT; D sends B an INIT; B sends D one", "no answer to any of them; D's heartbeat "
               "reaches B through a hub", lines)


def hub_ids():
    """H's path ids, as its randomness gives them, in order."""
    return [ST.state("H's path id %d (8 bytes)" % (k + 1), rep(0x60 + k, 8)) for k in range(8)]


@HG.stating                 # the RELAY_OPENs given to the hub: stated with their fields (a vector's inputs are stated)
def an14():
    from .. import relay as RL
    n = Net()
    W = n.M["B"].W
    hub = RL.Hub(PID["H"], hub_ids(), ST.state("H's first set number (8 bytes)", rep(0x50, 8)),
                 may_talk=lambda x, y: MT.may_talk(W, x, y)[0])
    for x in "CDE":
        hub.add_peer(RL.HubPeer(PID[x], ("198.18.1.%d" % (ord(x)), 40000)))
    out = []
    for target in "ED":
        (to, ct, body), = hub.on_open(PID["C"], hub.peers[PID["C"]].current(), RL.f_open(9, PID[target], 1), 0.0)
        assert ct == RL.RELAY_REFUSE and body[4] == 2
        out.append(OrderedDict([("what", "RELAY_OPEN from C naming %s" % target), ("RELAY_REFUSE", body.hex()),
                                ("code", body[4])]))
    return rec("AN14", "RELAY_OPEN from C naming E; naming D", "refused, code 2 (Relay §3)", out)


def an15():
    n = Net()
    steps = open_av1(n)
    stray = udp("B", "A", 5005, 40009)
    err1 = P.ipv4(V4["A"], V4["B"], P.ICMP4, P.icmp4(3, 3, b"\0\0\0\0", quote(stray)))
    s1 = n.send("A", "B", err1, 1, "an ICMP error from A quoting a packet of no known flow", force=True)
    v(s1["at A (out)"], "drop", "an ICMP error that quotes no flow of this peer")
    v(s1["at B (in)"], "drop", "an ICMP error that quotes no flow of this peer")
    before = n.entry("A", "B")
    q = syn("A", "B", 40000, 22)
    err2 = P.ipv4(V4["C"], V4["A"], P.ICMP4, P.icmp4(3, 4, (68).to_bytes(4, "big"), quote(q)))
    s2 = n.send("C", "A", err2, 1, "an ICMP error from C quoting A's packet of its flow with B (fragmentation needed, 68)",
                force=True)
    v(s2["at A (in)"], "drop", "an ICMP error that quotes no flow of this peer")
    for x in (s1["at A (out)"], s1["at B (in)"], s2["at A (in)"]):
        assert "refusal record" not in x and "answer" not in x, x          # §3.2 step 1 (draft 7)
    assert n.entry("A", "B") == before and len(n.M["A"].flows) == 1
    return rec("AN15", "an ICMP error quoting a packet of no known flow, from A; an ICMP error from C quoting a packet of "
               "B's flow with A (fragmentation needed, 68)", "dropped, both; no flow is opened; B's flow with A is "
               "untouched", steps + [s1, s2], {"A's entry with B, after": before})


def an16():
    n = Net()
    s0 = n.send("A", "B", udp("A", "B", 40001, 5005), 0, "AV4: A to B")
    s1 = n.send("B", "A", udp("B", "A", 5005, 40001), 0, "B answers")
    s2 = n.send("B", "A", udp("B", "A", 5005, 40001), 181, "B replies 181 seconds after the last packet", force=True)
    v(s2["at B (out)"], "drop", "no rule"), v(s2["at A (in)"], "drop", "no rule")
    return rec("AN16", "B replies on AV4's flow 181 seconds after the last packet", "dropped: the entry is gone and no rule "
               "allows B to A", [s0, s1, s2])


def an17():
    X = rep(0x58, 16)
    r = OrderedDict([("R6", Rule(2, X, 2, PID["B"], 6, 22, 22)), ("R7", Rule(2, PID["D"], 2, PID["B"], 6, 22, 22)),
                     ("R8", Rule(2, PID["H"], 2, PID["B"], 6, 22, 22))])
    words = {"R6": "member 58 sixteen times (no member) -> member B, TCP 22", "R7": "member D -> member B, TCP 22",
             "R8": "member H (a hub) -> member B, TCP 22"}
    n = Net(rules=r)
    m = n.M["B"]
    assert list(m.W.rules_named) == list(r.items())
    q = EN.Parsed()
    q.proto, q.dport = 6, 22
    match = OrderedDict()
    for k, f in (("R6", X), ("R7", PID["D"]), ("R8", PID["H"])):
        match[k] = m.rule_matches(r[k], f, PID["B"], q)
        assert match[k] is False
    s = n.send("D", "B", syn("D", "B", 40000, 22), 0, "D to B, TCP 22 (R7 names D)", force=True)
    v(s["at B (in)"], "drop", "the peer may not talk", record="the peer may not talk")
    return rec("AN17", "rules R6, R7, R8 (and no others): a rule naming a peer_id that isn't a member; a kind-2 rule naming D; "
               "naming a hub", "each matches nothing; D to B, TCP 22, under R7: dropped, and the refusal record's reason is "
               "'the peer may not talk'",
               [s], OrderedDict([("rules (and no others)", rules_shown(r, words)),
                                 ("R6, R7, R8 match (with F the machine each names, T = B, TCP 22)", match)]))


@HG.stating                 # the RELAY_OPEN given to the hub: stated with its fields
def an18():
    from .. import relay as RL
    n = Net()
    steps = []
    s6 = P.ipv6("::5", ADDR6["B"], P.TCP, P.tcp("::5", ADDR6["B"], 40000, 22, P.SYN))
    s4 = P.ipv4("0.0.0.0", V4["B"], P.UDP, P.udp("0.0.0.0", V4["B"], 40000, 5005, b"x"))
    c2 = udp("A", "B", 40001, 5005)
    for lab, pk, cls in (("an IPv6 TCP packet with source ::5", s6, 0), ("an IPv4 packet with source 0.0.0.0", s4, 0),
                         ("a class 2 packet", c2, 2)):
        s = n.at("B", "H", "in", pk, 0, "on H's own session with B: " + lab, cls=cls)
        v(s["verdict"], "drop", "not a member", record="not a member")
        assert "answer" not in s["verdict"], s
        steps.append(s)
    log_h = [r for r in n.M["B"].log if r[1] == "H"]
    assert [r[3:] for r in log_h] == [("not a member", None, None, None)] * 3, log_h     # none of the three is parsed
    W = n.M["B"].W
    hub = RL.Hub(PID["H"], hub_ids(), ST.state("H's first set number (8 bytes)", rep(0x50, 8)),
                 may_talk=lambda x, y: MT.may_talk(W, x, y)[0])
    for x in "AB":
        hub.add_peer(RL.HubPeer(PID[x], ("198.18.1.%d" % ord(x), 40000)))
    got = hub.on_open(PID["B"], hub.peers[PID["B"]].current(), RL.f_open(9, PID["A"], 1), 0.0)
    assert [ct for _to, ct, _b in got] == [RL.RELAY_GRANT, RL.RELAY_GRANT]
    steps.append(OrderedDict([("what", "a RELAY_OPEN on B's session with H naming A (a control frame, not a packet here)"),
                              ("result", "processed: RELAY_GRANT to B and to A (the session is normal)")]))
    return rec("AN18", "on H's own session with B: an IPv6 TCP packet with source ::5; an IPv4 packet with source 0.0.0.0; "
               "any class 2 packet", "dropped after authentication, counted, and each recorded in B's refusal log with the "
               "reason 'not a member', with no protocol and no ports (none of the three is parsed), and no answer; nothing "
               "reaches the tunnel interface. A RELAY_OPEN on B's session "
               "with H is processed (the session is normal)", steps,
               OrderedDict([("B's refusal log, H's records", [log_rec(x) for x in log_h])]))


def an19():
    n = Net()
    steps = []
    for lab, proto in (("SCTP to port 8443", 132), ("IP-in-IP (4)", 4), ("GRE (47)", 47), ("IPv6-in-IPv4 (41)", 41),
                       ("ESP (50)", 50)):
        body = (40000).to_bytes(2, "big") + (8443).to_bytes(2, "big") + b"\0" * 16
        pk = P.ipv4(V4["C"], V4["B"], proto, body)
        s = n.send("C", "B", pk, 0, "C to B, " + lab, force=True)
        v(s["at C (out)"], "drop", "not a carried protocol"), v(s["at B (in)"], "drop", "not a carried protocol")
        steps.append(s)
    s = n.send("C", "B", ping("C", "B", 8), 0, "C to B, an ICMP echo under R5", force=True)
    v(s["at B (in)"], "drop", "no rule")
    steps.append(s)
    return rec("AN19", "under R5: C to B, SCTP to 8443; IP-in-IP; GRE; IPv6-in-IPv4; ESP", "dropped at §3.1: not a carried "
               "protocol. An ICMP echo under R5: dropped (the range is not 0-65535)", steps)


def an20():
    r = OrderedDict([("R9", Rule(0, MT.ANY, 0, MT.ANY, 0, 0, 65535))])
    n = Net(rules=r)
    s1 = n.send("A", "D", syn("A", "D", 40000, 22), 0, "A to D, TCP 22", force=True)
    s2 = n.send("D", "B", syn("D", "B", 40000, 443), 0, "D to B, TCP 443", force=True)
    for s, f, t in ((s1, "A", "D"), (s2, "D", "B")):
        o, i = ends(s, f, t)
        v(o, "drop", "the peer may not talk"), v(i, "drop", "the peer may not talk")
    return rec("AN20", "rule R9 (and no other), {any -> any, proto 0, 0-65535}: A to D, TCP 22; D to B, TCP 443",
               "dropped: no rule matches the signer's machine, so may_talk is false for each pair and the refusal record's "
               "reason is 'the peer may not talk', not 'no rule'", [s1, s2],
               OrderedDict([("rules (and no others)", rules_shown(r, {"R9": "any -> any, proto 0, 0-65535"}))]))


def an21():
    n = Net()
    steps = []
    redirect = P.ipv4(V4["A"], V4["B"], P.ICMP4, P.icmp4(5, 1, ipaddress.IPv4Address(V4["C"]).packed, b"\0" * 28))
    stamp = P.ipv4(V4["A"], V4["B"], P.ICMP4, P.icmp4(13, 0, b"\x12\x34\0\1", b"\0" * 12))
    for lab, pk in (("a redirect", redirect), ("a timestamp request", stamp)):
        s = n.send("A", "B", pk, 0, "A to B, " + lab, force=True)
        v(s["at A (out)"], "drop", "form: ICMP type"), v(s["at B (in)"], "drop", "form: ICMP type")
        steps.append(s)
    steps.append(n.send("A", "B", ping("A", "B", 8), 1, "A pings B (A opens the echo flow)"))
    s = n.send("B", "A", ping("B", "A", 8), 2, "an echo request from B on that flow", force=True)
    v(s["at B (out)"], "drop", "no rule"), v(s["at A (in)"], "drop", "no rule")
    steps.append(s)
    reply_reason = "an echo reply that belongs to no flow it may be sent on"
    s = n.send("A", "B", ping("A", "B", 0, ident=0x4321), 3, "an echo reply with no flow", force=True)
    v(s["at B (in)"], "drop", reply_reason)
    assert "refusal record" not in s["at B (in)"] and "answer" not in s["at B (in)"]
    steps.append(s)
    s = n.send("A", "B", ping("A", "B", 0), 4, "an echo reply from A, the end that opened the flow, on that flow",
               force=True)
    v(s["at A (out)"], "drop", reply_reason), v(s["at B (in)"], "drop", reply_reason)
    assert all("refusal record" not in x and "answer" not in x for k, x in s.items() if k.startswith("at "))
    steps.append(s)
    return rec("AN21", "ICMP: a redirect; a timestamp request; an echo request from B on the flow A's ping opened; an echo "
               "reply with no flow; an echo reply from A, the end that opened the flow, on that flow", "dropped; each of "
               "the two echo replies is counted, with no refusal record and no answer (§3.2)", steps)


def an22():
    n = Net()
    steps = open_av1(n)
    s = n.send("B", "A", syn("B", "A", 22, 40000), 1, "a TCP SYN without ACK from B on the same four ports", force=True)
    v(s["at B (out)"], "drop", "no rule"), v(s["at A (in)"], "drop", "no rule")
    return rec("AN22", "AV1's connection: a TCP SYN without ACK from B on the same four ports", "dropped: only the opener "
               "may", steps + [s])


def an23():
    n = Net()
    steps = [n.send("A", "B", udp("A", "B", 40001, 5005), 0, "A opens a UDP flow to B"),
             n.send("B", "A", udp("B", "A", 5005, 40001), 0, "B answers at once")]
    verdicts = []
    for t in (60, 120, 180, 240):
        s = n.send("B", "A", udp("B", "A", 5005, 40001), t, "B alone sends, at %d s" % t, force=True)
        verdicts.append((s["at A (in)"]["verdict"], s["at A (in)"].get("reason")))
        steps.append(s)
    assert verdicts == [("pass", None), ("pass", None), ("drop", "no rule"), ("drop", "no rule")], verdicts
    return rec("AN23", "A opens a UDP flow to B; B alone sends on it every 60 seconds", "B's packets 60 and 120 seconds after "
               "A's last packet pass; the one at exactly 180 seconds is dropped (§4.1: the entry is gone at its life), "
               "with the reason 'no rule'", steps)


def an24_27():
    r = OrderedDict([("R10", Rule(2, PID["A"], 2, PID["B"], 6, 22, 22)),
                     ("R11", Rule(2, PID["B"], 2, PID["A"], 6, 40000, 50000))])
    n = Net(rules=r)
    steps = [n.send("A", "B", syn("A", "B", 45000, 22), 0, "A opens A:45000 -> B:22"),
             n.send("B", "A", syn("B", "A", 22, 45000, P.SYN | P.ACK), 0, "B's SYN+ACK")]
    n.M["B"].restart()
    steps.append(OrderedDict([("t", 1), ("what", "B's daemon restarts")]))
    s = n.send("B", "A", ack("B", "A", 22, 45000), 2, "B's side sends first")
    v(s["at B (out)"], "pass")
    steps.append(s)
    e_before = n.entry("B", "A")
    r2 = OrderedDict([("R11", r["R11"])])
    n.apply(3, rules=r2)
    e_after = n.entry("B", "A")
    assert e_after == [OrderedDict([("state", e_after[0]["state"]), ("openers", ["me"]), ("life", e_after[0]["life"])])]
    steps.append(OrderedDict([("t", 3), ("what", "the A -> B rule (R10) is removed"), ("B's entry before", e_before),
                              ("B's entry after", e_after)]))
    s = n.at("B", "A", "in", ack("A", "B", 45000, 22), 4, "A's segment on the connection")
    v(s["verdict"], "pass")
    steps.append(s)
    an24 = rec("AN24", "rules R10 and R11 (and no others), {A -> B, TCP 22} and {B -> A, TCP 40000-50000}; A opened "
               "A:45000 -> B:22; B's daemon restarts and B's side sends first; then the A -> B rule is removed",
               "the entry B's packet made has B as opener under the second rule and stays, for that direction only; A's "
               "segments still pass on it as replies", steps,
               OrderedDict([("rules (and no others)", rules_shown(r, {"R10": "member A -> member B, TCP 22",
                                                                       "R11": "member B -> member A, TCP 40000-50000"})),
                            ("at B", "the entry was made with both ends as openers (both rules allowed it then); the "
                                     "removal leaves B alone")]))
    s = n.at("B", "A", "in", syn("A", "B", 45000, 22), 5, "A sends a fresh SYN on the same four ports")
    v(s["verdict"], "drop", "no rule")
    an27 = rec("AN27", "AN24's connection after the A -> B rule is removed: A sends a fresh SYN on the same four ports",
               "dropped: A is no longer an opener", [s])
    return an24, an27


def log_rec(x):
    t, who, d, why, proto, sport, dport = x
    return OrderedDict([("t", t), ("peer", who), ("protocol", proto), ("ports", None if sport is None else [sport, dport]),
                        ("direction", d), ("reason", why)])


def an25():
    n = Net()
    m = n.M["B"]
    pkts = []
    for port in range(10000, 20000):
        pk = syn("C", "B", 40000, port)
        pkts.append(pk.hex())
        r = m.check("in", PID["C"], pk, 0)
        assert r["verdict"] == "drop" and r["reason"] == "no rule", (port, r)
    pa = syn("A", "B", 40000, 23)
    ra = m.check("in", PID["A"], pa, 0)
    v(ra, "drop", "no rule", record="no rule")
    by = {}
    for x in m.log:
        by[x[1]] = by.get(x[1], 0) + 1
    c_ports = [x[6] for x in m.log if x[1] == "C"]
    assert by == {"C": 32, "A": 1}, by
    assert c_ports == list(range(19968, 20000)), c_ports
    return rec("AN25", "10,000 refused ports from C, then one refusal from A: C to B, TCP SYN from source port 40000 to each "
               "destination port 10000 to 19999 in that order (no rule: R2 has 443 and R5 8443), within one second; then A "
               "to B, TCP SYN to port 23", "the refusal log (§6) at B still holds A's record and 32 of C's, C's being its "
               "last 32 (ports 19968 to 19999)",
               [OrderedDict([("t", 0), ("what", "10,000 TCP SYNs from C to B, source port 40000, destination ports 10000 to "
                                               "19999 in that order, each judged at B (in): dropped, no rule"),
                             ("packets", pkts)]),
                OrderedDict([("t", 0), ("what", "A to B, TCP SYN to port 23, at B (in)"), ("packet", pa.hex()),
                             ("verdict", ra)]),
                OrderedDict([("B's refusal log, by peer", by), ("B's refusal log", [log_rec(x) for x in m.log])])])

def an26():
    n = Net()
    data = ST.state("the fragmented segment's TCP payload (76 bytes)", rep(0x71, 76))
    seg = P.tcp(ADDR6["A"], ADDR6["B"], 40000, 22, P.SYN, data)              # 96 bytes: 20 header + 76
    first = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(P.TCP, 0, True, 0x9999) + seg[:48])
    mid = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(60, 48, True, 0x9999) + seg[48:88])
    last = P.ipv6(ADDR6["A"], ADDR6["B"], 44, P.frag6(P.TCP, 88, False, 0x9999) + seg[88:96])
    steps = []
    for lab, pk in (("the first fragment", first), ("a later fragment whose fragment header's next-header is 60", mid),
                    ("the last fragment, carrying 8 bytes of TCP", last)):
        s = n.at("B", "A", "in", pk, 0, lab)
        v(s["verdict"], "pass")
        steps.append(s)
    assert [s["verdict"]["by"] for s in steps[1:]] == ["the fragment table", "the fragment table"]
    return rec("AN26", "an IPv6 later fragment whose fragment header's next-header is 60; a last TCP fragment carrying 8 "
               "bytes (both with an entry in the fragment table)", "passed: steps 4, 6 and 7 don't apply to later "
               "fragments", steps)


def an28():
    n = Net(suspended=["C"])
    W = n.M["A"].W
    out = []
    for x, lab in (("B", "member B"), ("D", "the signer's machine D"), ("C", "a suspended member (C)")):
        kind = "normal" if EN.Machine(PID["A"], W, n.names).admitted(PID[x]) else \
            "K5P §2's limited session (a suspended member at a hub)"
        out.append(OrderedDict([("what", "at hub H, a handshake from " + lab), ("session", kind)]))
    assert [o["session"] for o in out] == ["normal", "normal", "K5P §2's limited session (a suspended member at a hub)"]
    return rec("AN28", "at hub H: a handshake from member B; from the signer's machine D; from a suspended member",
               "sessions with B and D as the control plane says (normal); the suspended member gets K5P §2's limited "
               "session", out, {"note": "at a hub admit is the control plane's answer alone (policy §2, K5P §2): a member "
                                        "or the signer's machine, not removed, gets a normal session; a suspended one the "
                                        "limited session"})


def p2_6():
    """§2's last but one bullet: the table only lowers what the lease left."""
    n = Net()
    W = n.M["C"].W
    out = []
    for peer, lease in (("B", "normal"), ("B", "control-only"), ("E", "normal"), ("E", "control-only")):
        row, adm = MT.admit_at_most(W, PID["C"], PID[peer])
        kind = MT.session_kind(adm, lease)
        out.append(OrderedDict([("at", "C"), ("peer", peer), ("the lease leaves", lease), ("§2", "%s: admit at most %s"
                                % (row, adm)), ("the session", kind)]))
    assert [o["the session"] for o in out] == ["normal", "control-only", "none", "none"]
    return rec("S2-LEASE", "C's sessions with B (R2 and R5 connect them) and with E (no rule does), with the lease leaving each "
               "normal or control-only", "§2: 'A session that the lease has made control-only (Control §6.3) stays as "
               "the control spec says; this table only lowers'", out)


def s4_lifetimes():
    """§4.1's lives (draft 7: gone at exactly the life): each state's entry, and the answering end's packet one second
    before its life (it passes on the entry) and at its life (no entry, no rule: dropped)."""
    cases = OrderedDict()

    def run(name, life, opener, answer, gone="no rule"):
        out = []
        for t in (life - 1, life):
            n = Net()
            for t0, f, to, pk in opener:
                n.send(f, to, pk, t0, "opening")
            s = n.send("B", "A", answer, t, "B's packet at %d s" % t, force=True)
            out.append((t, s["at A (in)"]["verdict"], s["at A (in)"].get("reason")))
        assert out == [(life - 1, "pass", None), (life, "drop", gone)], (name, out)
        cases[name] = OrderedDict([("life (s)", life), ("B's packet", [OrderedDict([("t", t), ("at A (in)", v),
                                                                                    ("reason", r)]) for t, v, r in out])])
    run("TCP opening (a SYN, no answer yet)", 30, [(0, "A", "B", syn("A", "B", 40000, 22))],
        syn("B", "A", 22, 40000, P.SYN | P.ACK))
    run("UDP, one direction", 30, [(0, "A", "B", udp("A", "B", 40001, 5005))], udp("B", "A", 5005, 40001))
    run("ICMP echo", 30, [(0, "A", "B", ping("A", "B", 8))], ping("B", "A", 0),
        gone="an echo reply that belongs to no flow it may be sent on")
    run("TCP open", 7440, [(0, "A", "B", syn("A", "B", 40000, 22)), (0, "B", "A", syn("B", "A", 22, 40000, P.SYN | P.ACK))],
        ack("B", "A", 22, 40000))
    run("TCP closing", 10, [(0, "A", "B", syn("A", "B", 40000, 22)), (0, "B", "A", syn("B", "A", 22, 40000, P.SYN | P.ACK)),
                            (0, "A", "B", ack("A", "B", 40000, 22, P.FIN | P.ACK)),
                            (0, "B", "A", ack("B", "A", 22, 40000, P.FIN | P.ACK))], ack("B", "A", 22, 40000))
    return OrderedDict([("id", "S4-LIFETIMES"), ("spec", "§4.1 (draft 7): an entry is alive while less than its life has "
                                                         "passed since it was last extended, and gone at its life"),
                        ("what", "for each state, B's answering packet one second before the entry's life and at it "
                                 "(at it: no entry; a TCP or UDP packet then meets no rule, an echo reply opens nothing)"),
                        ("cases", cases)])


def s6_rules_in_words():
    n = Net()
    W = n.M["A"].W
    out = OrderedDict((x, MT.rules_in_words(W, PID[x])) for x in "ABCDE")
    assert out["D"] == [] and out["E"] == ["R1: Any member of role 1 may open TCP port 22 to this machine",
                                           "R3: Any member of role 1 may open ICMP echo to this machine"], out["E"]
    return OrderedDict([("id", "S6-RULES-IN-WORDS"), ("spec", "§6: the rules that apply to this machine, in words, from "
                                                              "the working state"), ("what", "§8's world: each member's"),
                        ("rules in words", out)])


def all_vectors():
    out = OrderedDict()
    for f in (av1, av2, av3, av4, av6, av7, av8, av9, av10_rec, av11, an1, an2, an3, an4, an5, an6, an7, an8, an9, an10,
              an11, an12, an13, an14, an15, an16, an17, an18, an19, an20, an21, an22, an23, an25, an26, an28):
        r = ST.row(f)
        out[r["id"]] = r
    a24, a27 = an24_27()
    out["AN24"], out["AN27"] = a24, a27
    return out


def s6_record_fields():
    """§3 and §6 (draft 9): a refusal record carries the protocol and the ports only of a packet that passed §3.1; a packet
    refused before §3.1 (unparsed: 'not a member') or in it has neither."""
    X58 = rep(0x58, 16)
    cases = []

    def one(n, at, peer_pid, peer_name, pkt, label, reason, fields, cls=0):
        m = n.M[at]
        before = len(m.log)
        r = m.check("in", peer_pid, pkt, 0, cls)
        v(r, "drop", reason, record=reason)
        assert "answer" not in r or reason in ("no rule", "the peer may not talk")
        new = m.log[before:]
        assert len(new) == 1 and new[0][1] == peer_name and new[0][3] == reason and new[0][4:] == fields, (label, new)
        cases.append(OrderedDict([("case", label), ("at", "%s (in)" % at), ("packet", pkt.hex()), ("verdict", r),
                                  ("the record", log_rec(new[0]))]))

    n = Net()
    one(n, "B", PID["H"], "H", udp("A", "B", 40000, 5005), "on H's session with B: a UDP packet (a hub is no member)",
        "not a member", (None, None, None))
    one(n, "B", X58, X58.hex()[:8], udp("A", "B", 40000, 5005),
        "from 58 sixteen times, a machine the working state does not hold", "not a member", (None, None, None))
    sctp = P.ipv4(V4["C"], V4["B"], 132, (40000).to_bytes(2, "big") + (8443).to_bytes(2, "big") + b"\0" * 16)
    one(n, "B", PID["C"], "C", sctp, "C to B, SCTP to port 8443: refused in §3.1 (step 4)", "not a carried protocol",
        (None, None, None))
    spoof = P.ipv4(V4["A"], V4["B"], P.TCP, P.tcp(V4["A"], V4["B"], 40000, 22, P.SYN))
    one(n, "B", PID["C"], "C", spoof, "on C's session, a TCP SYN with A's source address: refused in §3.1 (step 2)",
        "bad source", (None, None, None))
    one(n, "B", PID["C"], "C", syn("C", "B", 40000, 23), "C to B, TCP SYN to port 23: passed §3.1, no rule", "no rule",
        (6, 40000, 23))
    ns = Net(suspended=["A"])
    one(ns, "B", PID["A"], "A", ack("A", "B", 40000, 22), "from A, a suspended member", "not a member", (None, None, None))
    nb = Net(suspended=["B"])
    one(nb, "B", PID["C"], "C", syn("C", "B", 40000, 443), "at B while B itself is suspended: C to B, TCP 443",
        "not a member", (None, None, None))
    return OrderedDict([("id", "S6-RECORD-FIELDS"),
                        ("spec", "§3 and §6 (draft 9): 'not a member' (a hub, a machine the state does not hold, a "
                                 "suspended member, this machine no member) is refused before §3.1 and not parsed; a "
                                 "record carries the protocol and ports only of a packet that passed §3.1"),
                        ("required", "each refusal recorded once at B with its reason; protocol and ports only in the "
                                     "record of the packet that passed §3.1 (TCP, 40000 to 23)"),
                        ("cases", cases)])


def main(out_dir):
    vecs = all_vectors()
    os.makedirs(out_dir, exist_ok=True)
    world = OrderedDict([("members", OrderedDict((n, OrderedDict([("peer_id", PID[n].hex()), ("role", MT.ROLES[n]),
                                                                   ("v4", V4[n]), ("v6", V6[n])])) for n in "ABCDE")),
                         ("hub", OrderedDict([("H", PID["H"].hex())])),
                         ("rules", OrderedDict((k, OrderedDict([("rule", d), ("bytes", r.encode().hex())]))
                                               for k, (r, d) in MT.av5_rules().items()))])
    hashes = OrderedDict()
    order = sorted(vecs, key=lambda k: (k[:2], int(k[2:])))
    for name, fn in (("s4-lifetimes.json", s4_lifetimes), ("s6-rules-in-words.json", s6_rules_in_words),
                     ("s6-record-fields.json", s6_record_fields)):
        body = json.dumps(fn(), indent=1) + "\n"
        with open(os.path.join(out_dir, name), "w") as f:
            f.write(body)
        hashes[name[:-5].upper()] = hashlib.sha256(body.encode()).hexdigest()
    extra = p2_6()
    body = json.dumps(extra, indent=1) + "\n"
    with open(os.path.join(out_dir, "s2-lease.json"), "w") as f:
        f.write(body)
    hashes["S2-LEASE"] = hashlib.sha256(body.encode()).hexdigest()
    for k in order:
        r = vecs[k]
        r["world"] = "the §8 world (world.json), unless the vector names other rules"
        body = json.dumps(r, indent=1) + "\n"
        fn = "%s.json" % k.lower()
        with open(os.path.join(out_dir, fn), "w") as f:
            f.write(body)
        hashes[k] = hashlib.sha256(body.encode()).hexdigest()
    with open(os.path.join(out_dir, "world.json"), "w") as f:
        json.dump(OrderedDict([("spec", "k5net-policy-v1.md draft 8, §8"), ("world", world), ("fixed", FIXED),
                               ("judged by", "the reference's engine (k5pref/policy/engine.py): each packet at the "
                                             "sender's check (out) and, if it passes or the row forces it, at the "
                                             "receiver's (in)")]), f, indent=1)
        f.write("\n")
    return hashes
