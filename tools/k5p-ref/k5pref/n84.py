"""K5P draft 80's row N84: a session's kind follows the leases, not the paths (§2, §9.3), on the clock of §10.

N84: A and B hold a pair key and a normal session made at 0 s (B starts it; no latency), and one path, a direct one. At
10 s B's direct-path lease for A goes out; its relayed-path lease holds, and B holds no relayed path to A (none has been
granted). At 20 s B starts a handshake and it completes. At 30 s a relayed path is granted to both and each validates
it. At 40 s B's relayed-path lease for A goes out too. A's leases hold throughout. B is given an IP packet for A and a
HEAD to send at 15, 25, 35 and 45 s.

The K5P machines here have one path between them; the paths and B's two leases are a layer above them in this record:
B's answer admit(A) is computed from its two leases (§2) and given to its machine when it changes (§9.3); an IP packet is
sealed only if B holds a path of a kind whose lease holds (paths §5: the direct path while the direct lease holds, else
the relayed path once granted and validated while the relayed lease holds), and the record names that path."""

from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from .wire import rep
from . import scenarios as SC
from .n69n70 import keyed_sim
from .n80n81 import head_body, got_head, sent_on

ASKED = (15.0, 25.0, 35.0, 45.0)


def answer(direct, relayed):
    """K5P draft 80, §2: admit(peer) with no path: control-only when the answer is control-only on both kinds of path,
    yes while it is yes on either. It never depends on which paths the pair holds."""
    return "yes" if direct or relayed else "control-only"


class BLayer:
    """B's two leases for A and its paths to A."""

    def __init__(self, B, peer_id):
        self.B, self.peer_id = B, peer_id
        self.lease = {"direct": True, "relayed": True}
        self.paths = OrderedDict([("direct", "Validated")])
        self.last = answer(True, True)
        self.log = []

    def admit(self):
        return answer(self.lease["direct"], self.lease["relayed"])

    def lease_out(self, kind, t):
        self.lease[kind] = False
        if kind == "relayed":
            self.paths.pop("relayed", None)        # relay §7: no relayed path to a peer while that lease is out
        return self._changed(t)

    def granted(self, t):
        if self.lease["relayed"]:
            self.paths["relayed"] = "Validated"     # granted, and validated by its own probe
        return self._changed(t)

    def _changed(self, t):
        a = self.admit()
        self.log.append([t, OrderedDict(self.lease), list(self.paths), a])
        if a == self.last:
            return []
        self.last = a
        self.B.resp.roster.entries[self.peer_id].admit_answer = a
        return self.B.admit_changed(a, t)

    def ip_path(self):
        """Paths §5: data only on a path of a kind whose lease holds."""
        for kind in ("direct", "relayed"):
            if self.paths.get(kind) == "Validated" and self.lease[kind]:
                return kind
        return None


def n84():
    sim, A, B, I = keyed_sim(latency=0.0)
    L = BLayer(B, I.peer_id)
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N84)"))
    sim.at(10.0, "B", lambda t: L.lease_out("direct", t))
    sim.at(20.0, "B", lambda t: B.start_hs(t, "by hand (N84)"))
    sim.at(30.0, "B", lambda t: L.granted(t))
    sim.at(40.0, "B", lambda t: L.lease_out("relayed", t))
    seen = OrderedDict()

    def asked(t):
        s0 = min((s for s in B.sessions.values() if s.established_at is not None), key=lambda s: s.established_at)
        cur = B.current
        p = L.ip_path()
        row = OrderedDict([
            ("admit(A) at B", L.admit()),
            ("B's leases for A (direct, relayed)", [L.lease["direct"], L.lease["relayed"]]),
            ("B's paths to A", list(L.paths)),
            ("the session of 0 s at B: kind, current, previous, treated as restricted",
             [s0.kind, cur is s0, s0 in B.previous, bool(getattr(s0, "admit_limited", False))]),
            ("B's current session: kind, Established at, treated as restricted",
             [cur.kind, cur.established_at, bool(getattr(cur, "admit_limited", False))] if cur is not None else None),
            ("B's control-only slot", B.slot["control-only"].local_index.hex() if B.slot["control-only"] else None),
            ("the path B's IP packet goes on", p),
        ])
        seen[t] = row
        out = B._send([], t)
        if p is not None:
            out += B.send_ip(t)
        out += B.send_control([(SC.HEAD, head_body())], t)
        return out
    for t in ASKED:
        sim.at(t, "B", asked)
    sim.run(50.0)
    out = OrderedDict()
    for t in ASKED:
        row = seen[t]
        row["what B sent (frame, kind at B, index)"] = [x[1:] for x in sent_on(sim, B, t, t)]
        row["IP packets A took"] = len([e for e in sim.trace if e["t"] == t and e["from"] == "B" and e["what"] == "IP packet"
                                        and not e["lost"] and "dropped at the receiver" not in e])
        row["a HEAD taken at A, on"] = got_head(A, t)
        out["at %g s" % t] = row
    s20 = [s for s in B.sessions.values() if s.established_at == 20.0]
    a20 = [s for s in A.sessions.values() if s.established_at == 20.0]
    out["the session of 20 s: kind at B, kind at A"] = [s20[0].kind if s20 else None, a20[0].kind if a20 else None]
    out["B's lease and path changes (t, leases, paths, admit(A))"] = L.log
    check(out)
    return out


def check(out):
    r15, r25, r35, r45 = (out["at %g s" % t] for t in ASKED)
    # from 10 s admit(A) is yes: the session of 0 s stays normal, not treated as restricted; no IP (no path may carry
    # it); control frames go on it as before
    assert r15["admit(A) at B"] == "yes", out
    assert r15["the session of 0 s at B: kind, current, previous, treated as restricted"] == ["normal", True, False, False], out
    assert r15["the path B's IP packet goes on"] is None and r15["IP packets A took"] == 0, out
    assert [x[0] for x in r15["what B sent (frame, kind at B, index)"]] == ["HEAD"] and r15["a HEAD taken at A, on"], out
    # the session of 20 s is normal at B, current; the session of 0 s previous; no control-only session
    assert out["the session of 20 s: kind at B, kind at A"] == ["normal", "normal"], out
    assert r25["B's current session: kind, Established at, treated as restricted"] == ["normal", 20.0, False], out
    assert r25["the session of 0 s at B: kind, current, previous, treated as restricted"][1:3] == [False, True], out
    assert r25["B's control-only slot"] is None and r25["the path B's IP packet goes on"] is None, out
    # at 30 s no kind changes; IP on the relayed path from then
    assert r35["B's current session: kind, Established at, treated as restricted"] == ["normal", 20.0, False], out
    assert r35["the path B's IP packet goes on"] == "relayed" and r35["IP packets A took"] == 1, out
    assert r35["B's control-only slot"] is None, out
    # at 40 s admit(A) is control-only: the current session treated as restricted; no relayed path
    assert r45["admit(A) at B"] == "control-only", out
    assert r45["B's current session: kind, Established at, treated as restricted"] == ["normal", 20.0, True], out
    assert r45["B's paths to A"] == ["direct"] and r45["the path B's IP packet goes on"] is None, out
    assert r45["IP packets A took"] == 0 and r45["a HEAD taken at A, on"], out


def set_n84():
    return OrderedDict([
        ("id", "N84"), ("what", "K5P draft 80: a session's kind follows the leases, not the paths (§2, §9.3)"),
        ("rows", "N84 (K5P draft 80, §2, §9.3)"), ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        (HG.KEY, [HG.given(t, "B", SC.HEAD, head_body(), "the session K5P draft 76's §5 picks") for t in ASKED]),
        ("result", n84()),
    ])


SETS = [("n84-kind-follows-leases", set_n84)]
