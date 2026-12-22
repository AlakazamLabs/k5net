"""Control draft 108, row CN173: the direct lease is the pair's, the smaller of the two roles' (§6.3 rule 4), as a node
record.

The leases are the values a network is born with (§3.5: 900 for role 4, 86,400 for the other roles, 604,800 for relayed
paths). A is a member of role 4 and B of role 1; each holds a normal session with the other, a Validated direct path and a
Validated relayed path, and each has just accepted the same heartbeat, so that est = top at each (top 0 here, est each
machine's own clock in seconds). The signer is then silent and neither restarts. Each has an IP packet for the other in
every second of the windows shown. (a) the clocks agree; (a') B's est is 2 seconds ahead of A's. (b) C and D, both of
role 1, the same. (c) A and a hub.

The paths side is the reference's paths machine (k5pref.pathsm): a sender's IP goes on a Validated path of a kind whose
lease holds at the sender (paths §5, PN27), and what arrives is dropped after it authenticates, and counted, when the
receiver's lease for that kind is out (paths draft 24, §5, PN55; Relay §4 step 5 for a relayed path). A session's admit
is yes while either lease holds, else control-only (K5P draft 80, §2)."""

from .. import stated as ST
from ..wire import rep
import json
import os
from collections import OrderedDict

from .. import pathsm as PM
from ..n84 import answer

BORN = [86400, 86400, 86400, 900, 86400, 604800]       # §3.5: roles 1..5, then the relayed-path lease


def direct_lease(leases, own_role, peer_role, own_hub=False, peer_hub=False):
    """§6.3 rule 4 (control draft 108): the smaller of lease(role of X) and lease(the machine's own role); a machine its
    working state does not list as a member uses lease(role of X) alone. Rule 6: a hub's own session is never leased
    (None: no lease)."""
    if own_hub or peer_hub:
        return None
    if own_role is None:
        return leases[peer_role - 1]
    return min(leases[peer_role - 1], leases[own_role - 1])


def relayed_lease(leases, own_hub=False, peer_hub=False):
    return None if (own_hub or peer_hub) else leases[5]


class End:
    def __init__(self, name, role, ip, peer, peer_role, ahead=0, hub=False, peer_hub=False):
        self.name, self.role, self.peer, self.peer_role, self.ahead = name, role, peer, peer_role, ahead
        self.hub, self.peer_hub = hub, peer_hub
        self.log = []
        self.pm = PM.Machine(name, [ip], log=self.log, rand=lambda n: ST.state("%s's random bytes (%d bytes)" % (name, n), rep(0x41, n)) if n >= ST.MIN_LEN else rep(0x41, n))
        self.addr = (ip, 51820)
        self.top = 0

    def paths_to(self, other):
        self.direct = self.pm.create(0, other.name, "pair", "direct", other.addr, 0, "a candidate record", rank=1)
        self.relayed = self.pm.create(0, other.name, "pair", "relayed", "relayed via a hub", 0, "a relayed grant", rank=3)
        self.pm.validate(0, self.direct)
        self.pm.validate(0, self.relayed)

    def est(self, t):
        return t + self.ahead

    def lease(self):
        return direct_lease(BORN, self.role, self.peer_role, self.hub, self.peer_hub)

    def holds(self, t):
        e = self.est(t) - self.top
        d, r = self.lease(), relayed_lease(BORN, self.hub, self.peer_hub)
        return OrderedDict([("direct", d is None or e <= d), ("relayed", r is None or e <= r)])

    def at(self, t):
        self.pm.leases[self.peer] = self.holds(t)


def second(t, a, b):
    """One second: each end's leases from its own est, then each sends its IP packet for the other."""
    a.at(t)
    b.at(t)
    row = OrderedDict([("t", t), ("est - top at %s, %s" % (a.name, b.name), [a.est(t) - a.top, b.est(t) - b.top])])
    for x, y in ((a, b), (b, a)):
        h = x.holds(t)
        p = x.pm.choose_for_data(t, y.name)
        if p is None:
            fate = None
        else:
            assert x.pm.send(t, p, "data")
            if p.kind == "direct":
                fate = y.pm.on_authenticated(t, x.name, "ip", 100, src=x.addr)
            else:
                fate = y.pm.on_authenticated(t, x.name, "ip", 100, relayed=y.relayed.id)
        row["at %s: leases for %s (direct, relayed), admit, its IP on, at %s" % (x.name, y.name, y.name)] = [
            [h["direct"], h["relayed"]], answer(h["direct"], h["relayed"]), p.kind if p is not None else None, fate]
    return row


def pair(na, ra, nb, rb, windows, ahead_b=0):
    a = End(na, ra, "198.18.0.1", nb, rb)
    b = End(nb, rb, "198.18.0.2", na, ra, ahead=ahead_b)
    a.paths_to(b)
    b.paths_to(a)
    rows = [second(t, a, b) for w in windows for t in w]
    drops = lambda m: m.pm.counters.get("IP on a direct path whose lease is out: dropped after it authenticated", 0)
    rdrops = lambda m: m.pm.counters.get("IP on a relayed path whose lease is out: dropped after it authenticated", 0)
    return OrderedDict([
        ("the direct lease at %s for %s, and at %s for %s" % (na, nb, nb, na), [a.lease(), b.lease()]),
        ("seconds", rows),
        ("IP dropped at %s, at %s (direct, relayed)" % (na, nb), [[drops(a), rdrops(a)], [drops(b), rdrops(b)]]),
        ("lines at %s" % na, a.log), ("lines at %s" % nb, b.log),
    ])


def hub_case():
    out = OrderedDict()
    for est in (0, 900, 901, 86401, 604801):
        a = End("A", 4, "198.18.0.1", "hub", None, peer_hub=True)
        out["est - top = %d" % est] = OrderedDict([
            ("at A for the hub: direct, relayed", [direct_lease(BORN, 4, None, peer_hub=True),
                                                   relayed_lease(BORN, peer_hub=True)]),
            ("at the hub for A: direct, relayed", [direct_lease(BORN, None, 4, own_hub=True),
                                                   relayed_lease(BORN, own_hub=True)]),
            ("at A, data toward the hub stopped by a lease", not (a.holds(est)["direct"] and a.holds(est)["relayed"]))])
    return out


def kinds_on(rec, who):
    key = [k for k in rec["seconds"][0] if k.startswith("at %s:" % who)][0]
    return [(r["t"], r[key][2], r[key][3]) for r in rec["seconds"]]


def cn173():
    a = pair("A", 4, "B", 1, [range(898, 904), range(604798, 604804)])
    a2 = pair("A", 4, "B", 1, [range(896, 904)], ahead_b=2)
    b = pair("C", 1, "D", 1, [range(898, 904), range(86398, 86404)])
    c = hub_case()
    check(a, a2, b, c)
    return OrderedDict([
        ("record", "node-pair-lease"), ("rows", "CN173 (control draft 108, §6.3 rule 4; paths draft 24, PN55)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) at A the direct lease for B holds while est - top <= 900 and is out at 901, exactly as B's for A "
                     "is: lease(role of B) = 86,400 keeps nothing open at A. Each moves its IP packets to the relayed path "
                     "in the step its own lease goes out and sends none on the direct path after it, so with clocks that "
                     "agree nothing is dropped. With B's est 2 seconds ahead of A's, the IP packets A sends on the direct "
                     "path in those 2 seconds are dropped at B and counted, and none after. Both relayed leases hold to "
                     "604,800, and from 604,801 each session is control-only. (b) each direct lease holds to 86,400. (c) no "
                     "lease at either end, at any est (rule 6)"),
        ("(a) A of role 4, B of role 1, the clocks agree", a),
        ("(a') the same, B's est 2 seconds ahead of A's", a2),
        ("(b) C and D, both of role 1", b),
        ("(c) A and a hub", c),
    ])


def check(a, a2, b, c):
    assert a["the direct lease at A for B, and at B for A"] == [900, 900], a
    for who in ("A", "B"):
        got = kinds_on(a, who)
        assert [k for t, k, _f in got if t <= 900] == ["direct"] * 3, a
        assert [k for t, k, _f in got if 901 <= t <= 604800] == ["relayed"] * 6, a
        assert [k for t, k, _f in got if t >= 604801] == [None] * 3, a          # control-only: no IP on any path
        assert all(f is None or f.startswith("delivered") for _t, _k, f in got), a
    adm = [r["at A: leases for B (direct, relayed), admit, its IP on, at B"][1] for r in a["seconds"]]
    assert adm == ["yes"] * 9 + ["control-only"] * 3, a
    assert a["IP dropped at A, at B (direct, relayed)"] == [[0, 0], [0, 0]], a
    # (a'): B's est 2 s ahead: B's lease out at t = 899, A's at 901; A's IP at 899 and 900 on the direct path, dropped
    ga = kinds_on(a2, "A")
    assert [(t, k, f) for t, k, f in ga if f == "dropped and counted"] == [(899, "direct", "dropped and counted"),
                                                                           (900, "direct", "dropped and counted")], a2
    assert [k for t, k, _f in ga if t >= 901] == ["relayed"] * 3, a2
    assert [k for t, k, _f in kinds_on(a2, "B") if t >= 899] == ["relayed"] * 5, a2
    assert a2["IP dropped at A, at B (direct, relayed)"] == [[0, 0], [2, 0]], a2
    # (b)
    assert b["the direct lease at C for D, and at D for C"] == [86400, 86400], b
    for who in ("C", "D"):
        got = kinds_on(b, who)
        assert [k for t, k, _f in got if t <= 86400] == ["direct"] * 9, b
        assert [k for t, k, _f in got if t >= 86401] == ["relayed"] * 3, b
    assert b["IP dropped at C, at D (direct, relayed)"] == [[0, 0], [0, 0]], b
    # (c)
    for v in c.values():
        assert v["at A for the hub: direct, relayed"] == [None, None], c
        assert v["at the hub for A: direct, relayed"] == [None, None], c
        assert v["at A, data toward the hub stopped by a lease"] is False, c


def main(out_dir):
    rec = cn173()
    with open(os.path.join(out_dir, "node-pair-lease.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["(a) A of role 4, B of role 1, the clocks agree"]["the direct lease at A for B, and at B for A"]
