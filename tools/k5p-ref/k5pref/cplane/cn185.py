"""Control draft 126, row CN185: the second slot (§6.2, "A heartbeat signed by the key the awaited re-root makes
active"), on part KC's time machine (timecase.TimeMachine) with both slots.

CN179's world (cn179.py): M on E5 (epoch 5), top 9,000, K1 active with generation 1, hubs ha and hb, H0 accepted
before each case. R' is CN179's re-root at epoch 6 on E5 that makes K2 active (generation 2, time 10,000). B' is K2's
heartbeat for it (signer_gen 2, issued 10,001, epoch 6, head R'). F is B' with one bit of its signature changed (the
lowest bit of byte 86). B'3 is B' with signer_gen 3, signed so by K2. E6 is CN179's E6 (epoch 6 on E5) and V is K1's
heartbeat naming it (issued 9,060, epoch 6). E7' is CN179's ordinary entry at epoch 7 on R'. P is a peer that is no
hub of M's list (a member, on its session with M). Times are M's own clock from the first arrival."""

import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .cn179 import World as World179, Run as Run179, LEASE
from .tier1 import H

HUBS = ["ha", "hb"]


class World(World179):
    def __init__(self):
        super().__init__()
        rp = E.SignedEntry.decode(self.objs["R'"][1])
        rp_id = E.entry_id(rp.body.encode())
        e6 = E.entry_id(E.SignedEntry.decode(self.objs["E6"][1]).body.encode())
        self.objs["B'"] = ("hb", O.heartbeat(self.k2, self.nid, 2, 10001, 6, rp_id))
        f = bytearray(self.objs["B'"][1])
        f[86] ^= 1
        self.objs["F"] = ("hb", bytes(f))
        self.objs["B'3"] = ("hb", O.heartbeat(self.k2, self.nid, 3, 10001, 6, rp_id))
        self.objs["V"] = ("hb", O.heartbeat(self.k1, self.nid, 1, 9060, 6, e6))


class Run(Run179):
    """CN179's run (H0 accepted at top 8,999 before the case), each heartbeat from the peer named."""

    def at(self, t, ev, name=None, via="ha"):
        m = self.m
        while m.now + 1 <= t:
            m.tick()
        m.clock_t = t
        n0 = len(self.log)
        if ev == "restart":
            self.log.append("RESTART M")
            m.restart()
        else:
            kind, b = self.W.objs[name]
            self.log.append("GIVE M %s" % name + (" (from %s)" % via if kind == "hb" else ""))
            if kind == "hb":
                m.give_heartbeat(b, name, via=via)
            elif kind == "rr":
                m.give_reroot(b, name)
            else:
                m.give_entry(b, name)
        self.trace.append(OrderedDict([
            ("t", t), ("lines", self.log[n0:]), ("top", m.top),
            ("first slot", m.kept[4] if m.kept else None), ("second slot", m.kept2[3] if m.kept2 else None),
            ("a heartbeat accepted since the start or the last re-root", m.last_hb_at is not None),
            ("direct lease holds", m.lease_holds(LEASE)), ("saved heartbeat", self.name_of(m.held_hb))]))
        return self


def run(W):
    def one(*evs):
        r = Run(W)
        for e in evs:
            r.at(*e)
        res = r.result()
        res["at the end"]["second slot"] = r.m.kept2[3] if r.m.kept2 else None
        return res
    g = lambda t, n, via="ha": (t, "give", n, via)
    return OrderedDict([
        ("(a)", one(g(0, "B'"), g(0.2, "R'"))),
        ("(b)", one(g(0, "B'", "P"), g(0.2, "R'"))),
        ("(c)", one(g(0, "V"), g(0.1, "B'"), g(0.2, "E6"))),
        ("(d)", one(g(0, "F"), g(0.2, "R'"), g(1, "E7'"))),
        ("(e)", OrderedDict([("B' then F", one(g(0, "B'"), g(0.1, "F"), g(0.2, "R'"))),
                             ("F then B'", one(g(0, "F"), g(0.1, "B'"), g(0.2, "R'")))])),
        ("(f)", OrderedDict([("R' at 151 s", one(g(0, "B'"), g(151, "R'"))),
                             ("a restart at 1 s", one(g(0, "B'"), (1, "restart"), g(2, "R'")))])),
        ("(g)", one(g(0, "B'3"), g(0.2, "R'"))),
    ])


def row(x, t):
    return [r for r in x["trace"] if r["t"] == t][0]


def none_after(x):
    """After R': top 10,000 and no heartbeat accepted since it."""
    end = x["trace"][-1]
    return end["top"] == 10000 and not end["a heartbeat accepted since the start or the last re-root"] \
        and end["second slot"] is None


def check(x):
    a = x["(a)"]
    assert row(a, 0)["lines"] == ["GIVE M B' (from ha)", "> KEEP2 M B'"] and row(a, 0)["top"] == 9000, x
    assert row(a, 0)["second slot"] == "B'" and row(a, 0)["first slot"] is None, x
    assert a["GET_ENTRIES sent (t, from epoch, to)"] == [[0, 6, HUBS]], x             # it shows epoch 6
    assert row(a, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'", "> ACCEPT M B'"] and row(a, 0.2)["top"] == 10001, x
    assert row(a, 0.2)["second slot"] is None and row(a, 0.2)["saved heartbeat"] == "B'", x

    b = x["(b)"]
    assert row(b, 0)["lines"] == ["GIVE M B' (from P)", "> REFUSE M B'"] and row(b, 0)["second slot"] is None, x
    assert row(b, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'"] and none_after(b), x

    c = x["(c)"]
    assert row(c, 0)["first slot"] == "V" and row(c, 0.1)["second slot"] == "B'" and row(c, 0.1)["first slot"] == "V", x
    assert row(c, 0.2)["lines"] == ["GIVE M E6", "> APPLY M E6", "> ACCEPT M V"] and row(c, 0.2)["top"] == 9060, x
    assert row(c, 0.2)["second slot"] == "B'", x                                       # still kept, not judged
    assert "B'" not in c["signatures verified (heartbeats)"], x

    d = x["(d)"]
    assert row(d, 0)["second slot"] == "F", x
    assert row(d, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'", "> DROP M F"] and row(d, 0.2)["second slot"] is None, x
    assert row(d, 1)["lines"] == ["GIVE M E7'", "> APPLY M E7'"] and none_after(d), x

    e1, e2 = x["(e)"]["B' then F"], x["(e)"]["F then B'"]
    assert row(e1, 0.1)["lines"] == ["GIVE M F (from ha)", "> EMPTIED2 M B'", "> KEEP2 M F"], x
    assert row(e1, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'", "> DROP M F"] and none_after(e1), x
    assert row(e2, 0.1)["lines"] == ["GIVE M B' (from ha)", "> EMPTIED2 M F", "> KEEP2 M B'"], x
    assert row(e2, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'", "> ACCEPT M B'"] and row(e2, 0.2)["top"] == 10001, x

    f1, f2 = x["(f)"]["R' at 151 s"], x["(f)"]["a restart at 1 s"]
    assert row(f1, 151)["lines"] == ["GIVE M R'", "> EMPTIED2 M B'", "> APPLY M R'"] and none_after(f1), x
    assert row(f2, 1)["lines"] == ["RESTART M", "> EMPTIED2 M B'"], x
    assert row(f2, 2)["lines"] == ["GIVE M R'", "> APPLY M R'"] and none_after(f2), x

    g = x["(g)"]
    assert row(g, 0)["lines"] == ["GIVE M B'3 (from ha)", "> REFUSE M B'3"] and row(g, 0)["second slot"] is None, x
    assert row(g, 0.2)["lines"] == ["GIVE M R'", "> APPLY M R'"] and none_after(g), x
    # the two slots do not touch: the first never holds a second-slot heartbeat, nor the second the first's
    for y in (a, b, c, d, e1, e2, f1, f2, g):
        for r in y["trace"]:
            assert r["first slot"] in (None, "V") and r["second slot"] in (None, "B'", "F"), x


REQUIRED = (
    "(a) B' is not accepted at 0 s and is kept in the second slot; M asks for the entries (it shows epoch 6). At 0.2 s "
    "M applies R' (top 10,000) and accepts B': top 10,001, and no second heartbeat is needed. (b) not kept: after R', "
    "top 10,000 and no heartbeat accepted. (c) V is kept in the first slot and B' in the second; at 0.2 s M applies E6 "
    "and accepts V (top 9,060); B' is still kept, and was not judged. (d) F is kept at 0 s; at 0.2 s it is judged, step "
    "2 refuses it, and the slot is empty: the entry at 1 s finds nothing to judge. top 10,000, no heartbeat accepted. "
    "(e) the newest holds the slot: first, F displaces B', is refused at R', and M waits for the signer's next "
    "heartbeat; second, B' displaces F and is accepted, top 10,001. (f) the slot is empty in both: after R', top 10,000 "
    "and no heartbeat accepted. (g) not kept (its generation is two above): after R', top 10,000 and no heartbeat "
    "accepted")

READINGS = [
    "CN179's world and clock (its readings hold here): M's hub list is [ha, hb]; H0 is accepted at top 8,999 before each "
    "case. 'On its session with that hub': every heartbeat named 'from ha' comes on M's session with ha; P is a member "
    "that is no hub of M's list",
    "The second slot is judged once, at a re-root, after the first slot is judged again; judged, it shows nothing again "
    "(§8.2), and whatever the result the slot is empty: refused at step 3 it is dropped, not kept, and it never moves to "
    "the first slot",
    "The log is CN179's grammar with two lines of the reference's own: KEEP2 M x (x kept in the second slot) and "
    "EMPTIED2 M x (the second slot emptied: a newer one arrived, a restart, or more than 150 s). A second-slot heartbeat "
    "judged at a re-root is ACCEPTed or DROPped, as the first slot's",
    "(b) and (g): refused at arrival at step 2 (not verifiable by K1, and not taken by the second slot). (e)'s first: "
    "'M waits for the signer's next heartbeat' is shown by no heartbeat accepted after R'",
    "B'3 is the same heartbeat body with signer_gen 3, signed by K2 so; F flips the lowest bit of byte 86 (the "
    "signature's first byte), as CN179's (g)",
]


def cn185():
    W = World()
    x = run(W)
    check(x)
    names = ["B'", "F", "B'3", "V", "R'", "E6", "E7'"]
    return OrderedDict([
        ("record", "node-heartbeat-second-slot"),
        ("rows", "CN185 (control draft 126, §6.2: a heartbeat signed by the key the awaited re-root makes active)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        ("M's hubs (E5's state)", OrderedDict([("ha", H(W.ha_pid)), ("hb", H(W.hb_rec.peer_id))])),
        ("objects", OrderedDict((n, W.record_of(n)) for n in ["H0"] + names)),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn185()
    with open(os.path.join(out_dir, "node-heartbeat-second-slot.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec["cases"] if k.startswith("(")]
