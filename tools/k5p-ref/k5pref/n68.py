"""K5P draft 68's row N68: a packet at a previous session's limit, with no timer run (§5 KEEP_PREVIOUS), on the clock of
§10, where at each instant a machine takes its deliveries and hand actions before it is asked what is due.

V1, V8 and V2 at 0 s; at 1 s A starts a handshake by hand, so at each end V2's normal session becomes previous at
t = 1 s and nothing arrives on it. The packets given to B on it were sealed by A on that session at 0.5 s (genuine, never
seen, counters 1, 2, ...) and are given to B by hand at the run's instants."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from .scenarios import hs_inputs
from .wire import Drop

T = 1.0                                  # the instant V2's session becomes previous at each end


def run(times):
    sim = CK.Sim()
    CK.start_v1(sim)
    A, B = sim.A, sim.B
    a_idx, b_idx = hs_inputs(2)["index_i"], hs_inputs(2)["index_r"]
    pkts = []
    sim.at(0.5, "A", lambda t: (pkts.extend(A.sessions[a_idx].seal(F.ip_packet, lane=0, now=t) for _ in times), [])[1])
    sim.at(T, "A", lambda t: A.start_hs(t, "by hand (N68)"))
    seen = []

    def give(i):
        def go(t):
            before = len(B.delivered)
            try:
                B.receive("data", pkts[i], t)
                verdict = "accepted" if len(B.delivered) > before else "taken, nothing delivered"
            except Drop as d:
                verdict = "dropped %s" % d.step
            seen.append((t, verdict))
            return []
        return go
    for i, t in enumerate(times):
        sim.at(t, "B", give(i))
    sim.run(max(times) + 1.0)
    sb = B.sessions[b_idx]
    sent_on_it = [(e["t"], e["what"]) for e in sim.trace if e["from"] == "B" and e["packet"][4:8] == a_idx and e["t"] > T]
    return OrderedDict([
        ("B's session (previous from 1 s)", b_idx.hex()), ("previous at B from", sb.prev_at),
        ("verdicts (t, verdict)", [list(x) for x in seen]),
        ("counted at B as for no session (t, index)", [[t, i.hex()] for t, i in B.no_session_drops]),
        ("delivered at B on it after 1 s", len([d for d in B.delivered if d[0] == b_idx and d[1] == "ip"])),
        ("erased at B", sb.erased),
        ("B's packets on it after 1 s (t, what)", [list(x) for x in sent_on_it]),
        ("B's KEEP_PREVIOUS firings for it", [t for t, w in B.fired if "KEEP_PREVIOUS" in w and b_idx.hex() in w]),
    ])


def n68():
    a = run([11.0])
    b = run([10.999, 20.998])
    c = run([10.999, 20.999])
    out = OrderedDict([("(a) one at t + 10 s", a), ("(b) t + 9.999 s, then t + 19.998 s", b),
                       ("(c) t + 9.999 s, then t + 19.999 s", c)])
    for r in (a, b, c):
        assert r["previous at B from"] == T, out
    assert a["verdicts (t, verdict)"] == [[11.0, "dropped 4.5/no-session"]], out
    assert a["counted at B as for no session (t, index)"] == [[11.0, a["B's session (previous from 1 s)"]]], out
    assert a["delivered at B on it after 1 s"] == 0 and a["erased at B"] and a["B's KEEP_PREVIOUS firings for it"] == [11.0], out
    assert b["verdicts (t, verdict)"] == [[10.999, "accepted"], [20.998, "accepted"]], out
    assert b["counted at B as for no session (t, index)"] == [], out
    assert c["verdicts (t, verdict)"] == [[10.999, "accepted"], [20.999, "dropped 4.5/no-session"]], out
    assert c["counted at B as for no session (t, index)"] == [[20.999, c["B's session (previous from 1 s)"]]], out
    # nothing sent on it at or after its limit: the keepalive the packet of 10.999 s owes is due at 20.999 s, the limit
    assert all(t < 20.999 for t, _w in c["B's packets on it after 1 s (t, what)"]), out
    return OrderedDict([
        ("id", "N68"), ("rows", "N68 (K5P draft 68; §5 KEEP_PREVIOUS: the limit holds from its instant)"),
        ("input", "on the clock: V1, V8 and V2 at 0 s; at 1 s A starts a handshake by hand, so V2's normal session is "
                  "previous at each end from t = 1 s and nothing arrives on it. Three runs, each packet sealed by A on "
                  "that session at 0.5 s and given to B at the instant, before B is asked what is due there: (a) one at "
                  "11 s (t + 10); (b) one at 10.999 s, then one at 20.998 s; (c) one at 10.999 s, then one at 20.999 s"),
        ("required", "(a) dropped and counted, nothing delivered, and the session is gone. (b) both accepted: the first "
                     "moved the limit to t + 19.999 s, and the second came a millisecond before it. (c) the first "
                     "accepted, the second dropped: it came at the limit; and nothing is sent on the session at or after "
                     "its limit"),
        ("observed", out),
    ])


def set_n68():
    return OrderedDict([("id", "N68"), ("what", "K5P draft 68: a previous session's limit, timer or no timer"),
                        ("records", [n68()])])


SETS = [("n68-previous-limit", set_n68)]
