"""K5P draft 76's rows N80 and N81: which session carries a control frame (§5), on the clock of §10.

N80: A and B hold a pair key and a normal session made at 0 s (B starts it; no latency). At 10 s B's lease goes out
(admit(A) is control-only at B) and A's does not. At 20 s B starts a handshake and it completes: control-only at B,
normal and current at A, where the session of 0 s becomes previous. Nothing is sent on the session of 0 s after 20 s.
At 40 s B is given a HEAD to send to A.

N81: A and B hold a pair key and a normal session made at 0 s (B starts it; no latency). At 5 s a holder of B's X25519
key alone (not its ML-KEM key, not the pair key) completes a handshake with A from its own address: a restricted session
at A beside the normal one. At 6 s A is given a HEAD to send to B. A second run in which A's lease is out from before
0 s, so that its session of 0 s with B is a control-only one. Each run goes on to 30 s, with a HEAD given to A at 6, 12,
18 and 24 s."""

from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from .wire import rep
from . import scenarios as SC
from .n69n70 import keyed_sim
from .n76 import restricted_at
from .wire import T_DATA


def head_body():
    """A HEAD frame's body naming the head 48... (32 bytes), made where it is used (its frame is stated)."""
    return SC.head_body(rep(0x48, 32))


def sent_on(sim, m, t0, t1=None):
    """(t, frame, kind at m, m's index) of every packet on a session that m sent in [t0, t1], from the trace."""
    name = "A" if m is sim.A else "B"
    by_remote = {x.remote_index: x for x in m.sessions.values()}
    out = []
    for e in sim.trace:
        if e["from"] != name or e["t"] < t0 or (t1 is not None and e["t"] > t1) or e["packet"][0] != T_DATA:
            continue
        x = by_remote.get(bytes(e["packet"][4:8]))
        out.append([e["t"], "HEAD" if e["what"] == "0x%02x" % SC.HEAD else e["what"], x.kind if x else None,
                    x.local_index.hex() if x else None])
    return out


def got_head(m, t):
    return [x.split(" on ")[-1] for x in m.events if x.startswith("t=%g " % t) and
            (" got control frame 0x%02x on " % SC.HEAD) in x]


def n80():
    sim, A, B, I = keyed_sim(latency=0.0)
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N80)"))
    s0 = {}

    def lease_out(t):
        s0["B"] = B.current
        s0["A"] = A.current
        B.resp.roster.entries[I.peer_id].admit_answer = "control-only"
        return B.admit_changed("control-only", t)
    sim.at(10.0, "B", lease_out)
    sim.at(20.0, "B", lambda t: B.start_hs(t, "by hand (N80)"))
    seen = {}

    def at40(t):
        sa, sb = s0["A"], s0["B"]
        co = B.slot["control-only"]
        seen["at B"] = OrderedDict([
            ("the session of 0 s: kind, current, treated as restricted, erased",
             [sb.kind, B.current is sb, bool(getattr(sb, "admit_limited", False)), sb.erased]),
            ("the session of 20 s: kind, Established at", [co.kind, co.established_at] if co is not None else None),
            ("the session §5 picks", B.control_session().local_index.hex())])
        seen["at A"] = OrderedDict([
            ("the session of 0 s erased", sa.erased),
            ("A's current session: kind, Established at", [A.current.kind, A.current.established_at])])
        seen["idx"] = (sb.local_index.hex(), co.local_index.hex() if co is not None else None)
        return B.send_control([(SC.HEAD, head_body())], t)
    sim.at(40.0, "B", at40)
    sim.run(41.0)
    sa = s0["A"]
    a_erased = [float(x.split()[0][2:]) for x in A.events if sa.local_index.hex() in x and "erase" in x]
    out = OrderedDict([
        ("at 40 s, at B", seen["at B"]), ("at 40 s, at A", seen["at A"]),
        ("A erased the session of 0 s at (s)", a_erased[:1]),
        ("what B sent on the session of 0 s after 20 s (t, frame)", [[x[0], x[1]] for x in sent_on(sim, B, 20.0)
                                                                     if x[3] == seen["idx"][0]]),
        ("what B sent at 40 s (frame, kind, index)", [x[1:] for x in sent_on(sim, B, 40.0, 40.0)]),
        ("a HEAD taken at A at 40 s, on", got_head(A, 40.0)),
    ])
    b = out["at 40 s, at B"]
    assert b["the session of 0 s: kind, current, treated as restricted, erased"] == ["normal", True, True, False], out
    assert b["the session of 20 s: kind, Established at"] == ["control-only", 20.0], out
    assert out["at 40 s, at A"]["the session of 0 s erased"] is True and out["A erased the session of 0 s at (s)"], out
    assert out["A erased the session of 0 s at (s)"][0] < 40.0, out
    assert out["at 40 s, at A"]["A's current session: kind, Established at"] == ["normal", 20.0], out
    assert out["what B sent on the session of 0 s after 20 s (t, frame)"] == [], out
    assert out["what B sent at 40 s (frame, kind, index)"] == [["HEAD", "control-only", seen["idx"][1]]], out
    assert len(out["a HEAD taken at A at 40 s, on"]) == 1, out
    return out


def n81_run(lease_out):
    sim, A, B, I = keyed_sim(latency=0.0)
    if lease_out:
        A.resp.roster.entries[B.me.peer_id].admit_answer = "control-only"
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N81)"))
    held = {}

    def imp(t):
        held["restricted"] = restricted_at(sim, A, B.me, t).hex()
        return []
    sim.at(5.0, "A", imp)
    for t in (6.0, 12.0, 18.0, 24.0):
        sim.at(t, "A", lambda t: A.send_control([(SC.HEAD, head_body())], t))
    sim.run(30.0)
    s0 = next(s for s in A.sessions.values() if s.established_at == 0.0)
    out = OrderedDict([
        ("A's session of 0 s: kind, index", [s0.kind, s0.local_index.hex()]),
        ("the restricted session of 5 s at A: index, live at 30 s", [held["restricted"],
                                                                      not A.sessions[bytes.fromhex(held["restricted"])].erased]),
        ("what A sent at 6 s (frame, kind, index)", [x[1:] for x in sent_on(sim, A, 6.0, 6.0)]),
        ("control frames A sent on the restricted session (t, frame)", [[x[0], x[1]] for x in sent_on(sim, A, 5.0)
                                                                         if x[3] == held["restricted"]]),
        ("HEADs A sent (t, index)", [[x[0], x[3]] for x in sent_on(sim, A, 0.0) if x[1] == "HEAD"]),
        ("a HEAD taken at B at 6 s, on", got_head(B, 6.0)),
    ])
    kind = "control-only" if lease_out else "normal"
    assert out["A's session of 0 s: kind, index"][0] == kind, out
    assert out["the restricted session of 5 s at A: index, live at 30 s"][1] is True, out
    assert out["what A sent at 6 s (frame, kind, index)"] == [["HEAD", kind, s0.local_index.hex()]], out
    assert out["control frames A sent on the restricted session (t, frame)"] == [], out
    assert [x[1] for x in out["HEADs A sent (t, index)"]] == [s0.local_index.hex()] * 4, out
    assert len(out["a HEAD taken at B at 6 s, on"]) == 1, out
    return out


def n81():
    return OrderedDict([("a normal session of 0 s", n81_run(False)),
                        ("second run: A's lease out, a control-only session of 0 s", n81_run(True))])


def set_n80_n81():
    doc = __doc__.split("\n\n")
    return OrderedDict([
        ("id", "N80, N81"), ("what", "K5P draft 76: which session carries a control frame (§5)"),
        ("records", [
            OrderedDict([("id", "N80"), ("rows", "N80 (K5P draft 76, §5)"), ("input", doc[1].replace("\n", " ")),
                         (HG.KEY, [HG.given(40.0, "B", SC.HEAD, head_body(), "the session K5P draft 76's §5 picks")]),
                         ("result", n80())]),
            OrderedDict([("id", "N81"), ("rows", "N81 (K5P draft 76, §5: the security rule)"),
                         ("input", doc[2].replace("\n", " ")), 
                         (HG.KEY, [HG.given(t, "A", SC.HEAD, head_body(), "the session K5P draft 76's §5 picks", case=c)
                                   for c in ("a normal session of 0 s", "second run") for t in (6.0, 12.0, 18.0, 24.0)]),
                         ("result", n81())]),
        ]),
    ])


SETS = [("n80-n81-control-session", set_n80_n81)]
