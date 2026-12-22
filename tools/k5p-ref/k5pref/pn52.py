"""Paths drafts 19, 21 and 23's row PN52: a control-only session becomes normal (§1; K5P N69), on the paths machine
(pathsm).

B (interfaces 192.0.2.1) holds a session with A and no normal one. Both of B's leases for A are out (K5P §2), so B holds
no relayed path to A. B started that session's handshake and sent its INIT to a direct address (its hint, §9); its
limited table has one path, the direct path P to 198.51.100.20:51820 on lane 0, the address the RESP came from (§1, cause
3: between two members no list comes on a limited session, §7.1), Validated, round-trip time 20 ms; B's pair table for A
is empty (in (b) it holds P's address in Probing). In (d) the session is a hub's with a suspended member and P is a
candidate the member listed to the hub (§7.1). The session's change is given at t = 10,000 ms. Randomness is fixed (the
tags, the tokens)."""

from collections import OrderedDict

from . import pathsm as PM

P_ADDR = ("198.51.100.20", 51820)
T = 10000


def fixed(seed):
    n = [0]

    def r(k):
        n[0] += 1
        return bytes([seed, n[0]]) + bytes(k - 2)
    return r


CAUSE_RESP = "the address the RESP came from: B started the handshake, its INIT to its hint (§1 cause 3)"
CAUSE_LISTED = "a candidate the member listed to the hub (§7.1)"


def world(log, kind="control-only", pair=None):
    m = PM.Machine("B", ["192.0.2.1"], hubs=[("H", ("198.18.0.10", 5000))], log=log, rand=fixed(0x52))
    p = m.create(1000, "A", kind, "direct", P_ADDR, 0, CAUSE_LISTED if kind == "door" else CAUSE_RESP, rank=1)
    m.validate(1000, p)
    p.rtt = 20
    if pair == "older normal session":
        m.create(500, "A", "pair", "direct", P_ADDR, 0, "a candidate on an older normal session", rank=1)
    # paths draft 23 (§1): no relayed path in the limited table, nor in the pair table: both leases are out
    assert not [q for q in m.paths.values() if q.kind == "relayed"]
    return m, p, None


def view(m):
    return [[p.id, p.table, p.kind, "%s:%d" % p.remote if p.kind == "direct" else p.remote, p.state, p.rtt,
             p.tag.hex() if p.tag else None] for p in m.paths.values()]


def case_a():
    log = []
    m, p, r = world(log)
    limited_tag = p.tag
    sent_before = list(m.sent_to)
    m.promoted(T, "A", "control-only", "control-only")
    data = m.choose_for_data(T, "A")
    at_t = OrderedDict([("paths", view(m)), ("probes sent by the move", m.sent_to[len(sent_before):]),
                        ("an IP packet for A at that instant goes on", data.id if data else None),
                        ("hint writes so far", list(m.hint_writes)), ("lists sent", [list(x) for x in m.lists_sent])])
    n_req = len(m.req_tags)
    _p, token = m.request_on(T + 5000, p, False)                   # P's next request (its keepalive)
    m.on_response(T + 5020, p.id, PM.response(token, bytes(4), PM.addr18("192.0.2.1", 51820), 80), P_ADDR)
    out = OrderedDict([("P's tag in the limited table", limited_tag.hex() if limited_tag else None),
                       ("at the instant", at_t),
                       ("requests on P after the move (t, tag carried)", [[t, tg] for t, pid, tg in m.req_tags[n_req:]
                                                                          if pid == p.id]),
                       ("P's tag after its next accepted response", p.tag.hex() if p.tag else None),
                       ("hint writes after P's next answered request", [
                           [t, peer, "%s:%d" % a] for t, peer, a in m.hint_writes]), ("log", log)])
    assert limited_tag is None, out                                                   # a limited table's path has none
    # the pair table holds P, Validated, 20 ms, with no tag, and nothing else: no relayed path is part of the move
    assert [x[1:7] for x in at_t["paths"]] == [["pair", "direct", "198.51.100.20:51820", "Validated", 20, None]], out
    assert at_t["probes sent by the move"] == [] and at_t["an IP packet for A at that instant goes on"] == p.id, out
    assert at_t["hint writes so far"] == [] and len(at_t["lists sent"]) == 1, out
    assert not any(q.table == "control-only" for q in m.paths.values()), out           # the limited table is gone
    reqs = out["requests on P after the move (t, tag carried)"]
    assert reqs[0] == [T + 5000, "00000000"] and len(reqs) == 2 and reqs[1][0] == T + 5020, out
    assert reqs[1][1] == out["P's tag after its next accepted response"] != "00000000", out
    assert [w[0] for w in m.hint_writes] == [T + 5020], out
    return out


def case_b(own_tag=False):
    log = []
    m, p, r = world(log, pair="older normal session")
    q = next(x for x in m.paths.values() if x.table == "pair" and x.kind == "direct")
    if own_tag:
        m.validate(600, q)                                          # validated earlier: a tag of its own
        q.state = "Probing"                                         # then back to Probing
    q_tag = q.tag
    before = {x.id: (x.state, x.rtt) for x in m.paths.values() if x.table == "pair"}
    m.promoted(T, "A", "control-only", "control-only")
    out = OrderedDict([("pair table before", [[k, s_, rt] for k, (s_, rt) in before.items()]), ("paths after", view(m)),
                       ("the pair path's tag before, after", [q_tag.hex() if q_tag else None,
                                                              q.tag.hex() if q.tag else None]), ("log", log)])
    pair = [x for x in m.paths.values() if x.table == "pair"]
    assert len(pair) == 1 and [x.id for x in pair] == list(before), out               # nothing else of the pair table
    d = pair[0]
    assert d.kind == "direct" and (d.state, d.rtt) == ("Validated", 20), out
    assert d.tag == q_tag and ((q_tag is not None) == own_tag), out                    # kept if it had one; else none yet
    if not own_tag:
        _p, token = m.request_on(T + 5000, d, False)
        m.on_response(T + 5010, d.id, PM.response(token, bytes(4), PM.addr18("192.0.2.1", 51820), 80), P_ADDR)
        out["its tag after its next accepted response"] = d.tag.hex() if d.tag else None
        assert d.tag is not None, out
    return out


def case_cd(kind, why):
    log = []
    m, p, r = world(log, kind=kind)
    m.promoted(T, "A", kind, kind)
    out = OrderedDict([("the session", why), ("paths after", view(m)), ("lists sent", [list(x) for x in m.lists_sent]),
                       ("log", log)])
    assert out["paths after"] == [] and m.lists_sent == [] and m.hint_writes == [], out
    return out


def pn52():
    return OrderedDict([
        ("record", "pn52-promotion"),
        ("spec rows", ["PN52 (paths drafts 19, 21 and 23, §1: a control-only session becomes normal; PA4)"]),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) at that instant the pair table holds P, Validated, 20 ms, with no tag (draft 21), and "
                     "nothing else: no relayed path is part of the move (draft 23); P's next request carries zeros, the response to it gives P its tag, and a "
                     "request with that tag follows at once; no probe because of the move; an IP packet for A then goes on P; the limited table is gone; "
                     "the hint is not written until P's next answered request; B sends A its list. (b) an older normal "
                     "session's pair table holds P's address in Probing: it takes Validated and 20 ms; nothing else of the pair table changes; that path has no tag until its next accepted "
                     "response, and in a second run in which it had one of its own it keeps it. (c) a restricted session's table, (d) "
                     "a door's: nothing moves; the table goes with its session"),
        ("readings", ["the instant of P's next request after the move (15,000 ms, in (a) and (b)) is this driver's: the "
                      "spec fixes none (§1 L45, paths draft 25: a path that moved keeps its "
                      "schedule of requests as it is, 'its keepalive, §6, at the latest'), and the record asserts the order only: that request carries zeros, the response to it "
                      "gives P its tag, and the request with that tag follows at once"]),
        ("(a) as stated", case_a()), ("(b) the pair table holds P's address, not Validated", case_b()),
        ("(b) a second run: that path had a tag of its own", case_b(own_tag=True)),
        ("(c) a restricted session (a normal one becomes Established)", case_cd("restricted", "restricted")),
        ("(d) a hub's session with a suspended member (the suspension ends)", case_cd("door", "the door")),
    ])


RECORDS = (pn52,)
