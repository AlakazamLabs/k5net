"""N56 (K5P draft 43): several previous sessions, and §5's limit of 4, on the clock of §10.

From V1, V8 and V2 at t = 0 (session 1 is V2's normal session), A starts a handshake by hand at
2, 4, 6, 8 and 10 s, each naming the pair key, so sessions 2 to 6 are normal and each makes the one
before it previous. At 9 s B sends §10's IP packet on each of the four previous ones. At 10.5 s B
sends on the first session: B's own copy was erased at 10 s by the same limit (both ends hold the
same sessions), so that packet is sealed from B's session 1 as it was at 9 s, to show what A does
with it.
"""

import copy
from collections import OrderedDict

from . import fixtures as F
from .clock import Sim, start_v1, summary, check_v8_bytes, check_v2_bytes

END = 21.0
HS_AT = (2.0, 4.0, 6.0, 8.0, 10.0)


def n56():
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    for t in HS_AT:
        sim.at(t, "A", lambda tt: sim.A.start_hs(tt, "by hand (N56)"))
    order = {}                                          # B's sessions in the order they were Established

    def b_sends(t):
        normals = sorted((x for x in B.sessions.values() if x.kind == "normal"), key=lambda x: x.established_at)
        order["B"] = normals
        out = []
        for x in normals[:4]:                           # sessions 1 to 4: previous at B and at A
            out += B._seal(x, F.ip_packet, t, "IP packet on session %d" % (normals.index(x) + 1))
        order["snapshot"] = copy.deepcopy(normals[0])   # B's session 1 as it was at 9 s
        return out
    sim.at(9.0, "B", b_sends)

    def b_sends_on_first(t):
        snap = order["snapshot"]
        return [("IP packet on session 1 (sealed from B's session 1 as it was at 9 s)", snap.seal(F.ip_packet, lane=0, now=t))]
    sim.at(10.5, "B", b_sends_on_first)
    sim.run(END)
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    normals_A = sorted((x for x in A.sessions.values() if x.kind == "normal"), key=lambda x: x.established_at)
    assert [x.established_at for x in normals_A] == [0.0, 2.0, 4.0, 6.0, 8.0, 10.0], [x.established_at for x in normals_A]
    s1, s2, s3, s4, s5, s6 = normals_A
    ends = OrderedDict()
    for k, x in enumerate(normals_A, 1):
        ev = [e for e in A.events if x.local_index.hex() in e and "erased" in e]
        ends["session %d (%s)" % (k, x.local_index.hex())] = ev
    late = [e for e in sim.trace if e["t"] == 10.5]
    assert late and "dropped at the receiver" in late[0] and "4.5" in late[0]["dropped at the receiver"], late
    assert any("erased the previous session %s" % s1.local_index.hex() in e and e.startswith("t=10 ") for e in A.events)
    assert all(any(w.startswith("KEEP_PREVIOUS ended: session %s" % x.local_index.hex()) and t == 19.0 for t, w in A.fired)
               for x in (s2, s3, s4)), A.fired
    assert any(w.startswith("KEEP_PREVIOUS ended: session %s" % s5.local_index.hex()) and t == 20.0 for t, w in A.fired)
    assert A.current is s6 and not s6.erased
    out = OrderedDict([
        ("id", "N56"),
        ("what", "after V1, V8 and V2 (t = 0; session 1 is V2's normal session), A starts a handshake by hand at %s s, each "
                 "naming the pair key (sessions 2 to 6, normal). At 9 s B sends §10's IP packet on each of the four previous "
                 "sessions (1 to 4). At 10.5 s B sends on session 1: B's own copy was erased at 10 s by the same limit, so the "
                 "packet is sealed from B's session 1 as it was at 9 s. Run to t = %g s" % (", ".join("%g" % t for t in HS_AT), END)),
        ("required", "at 9 s each of the four is accepted on, in its own session. At 10 s a fifth becomes previous and the oldest "
                     "(the first session) is erased at once, though the peer sent on it a second before: the packet at 10.5 s is "
                     "dropped (no such index). The others end each by its own rule: sessions 2 to 4 (last heard at 9 s) at 19 s, "
                     "session 5 (previous since 10 s, not heard since) at 20 s"),
        ("observed", "A's sessions 1 to 6 were Established at 0, 2, 4, 6, 8 and 10 s, each normal; each new one made the one before it "
                     "previous. At 9 s B's four IP packets authenticated on sessions 1 to 4 at A. At 10 s session 6 made session 5 "
                     "previous, the fifth, and A erased session 1 at once (§5's limit of 4). The packet at 10.5 s was dropped at %s. "
                     "Sessions 2, 3 and 4 ended at KEEP_PREVIOUS at 19 s (10 s after 9 s), session 5 at 20 s (10 s after it became "
                     "previous). At B the same limit erased B's session 1 at 10 s" % late[0]["dropped at the receiver"]),
        ("how each of A's sessions ended", ends)])
    out.update(summary(sim))
    return out


SETS = [("n56-previous-sessions", lambda: OrderedDict([("id", "N56"), ("N56", n56())]))]
