"""K5P draft 88, row N90: which suite an initiator offers (§4.1, "Which suite"), on the clock.

Two members A and B (the reference's clocked machines, k5pref.clock) hold a pair key and no session; each holds its own
record and the other's, with the lists given (A's own list is the list B holds for A, and the other way). Every packet
takes 1 ms on the way (the row gives no path delay; this driver's is 1 ms each way). A is given an IP packet to send B at
0 s (§10's), and holds it as a standing want (§9.1). (a) Both list both suites; every datagram A sends before 6 s is
lost. (b) A lists both, B lists suite 2 alone. (c) A lists suite 2 alone, B lists both. (d) A lists suite 1 alone and B
suite 2 alone (a record written against control §3.3). Each runs to 20 s."""

from collections import OrderedDict

from . import suites as SU
from .n69n70 import keyed_sim
from .n86 import is_init, is_resp

LAT = 0.001
UNTIL = 20.0
LISTS = OrderedDict([("a", ((1, 2), (1, 2))), ("b", ((1, 2), (2,))), ("c", ((2,), (1, 2))), ("d", ((1,), (2,)))])
TITLES = OrderedDict([("a", "(a) both list both suites; every datagram A sends before 6 s is lost"),
                      ("b", "(b) A lists both, B lists suite 2 alone"),
                      ("c", "(c) A lists suite 2 alone, B lists both"),
                      ("d", "(d) A lists suite 1 alone, B suite 2 alone")])


def sessions(m):
    return [[s.local_index.hex(), s.kind, s.suite, round(s.established_at, 3)]
            for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]


def run(case):
    a_list, b_list = LISTS[case]
    sim, A, B, _I = keyed_sim(latency=LAT)
    A.suites, A.peer_suites = a_list, b_list
    B.suites, B.peer_suites = b_list, a_list
    if case == "a":
        sim.lose = lambda t, frm, desc: frm == "A" and t < 6.0
    jitter = []
    orig_rand = A._rand

    def rand(label, n):
        out = orig_rand(label, n)
        if label == "jitter":
            jitter.append(out[0])
        return out
    A._rand = rand
    status = OrderedDict()

    def snap(t):
        status["%g s" % t] = A.status().get("no suite in common")
        return []
    sim.at(0.0, "A", A.send_ip)
    for t in (0.0, 10.0, UNTIL):
        sim.at(t, "A", snap)
    sim.run(UNTIL)

    def who(e):
        return "A" if e["from"] == "A" else "B"
    return OrderedDict([
        ("path delay (s, each way)", LAT),
        ("A's own list, and the list it holds for B", [SU.text(a_list), SU.text(b_list)]),
        ("B's own list, and the list it holds for A", [SU.text(b_list), SU.text(a_list)]),
        ("the suite A offers (§4.1)", A.offered_suite()),
        ("INITs (t, from, what, suite, lost)", [[e["t"], who(e), e["what"], e["packet"][2], e["lost"]]
                                                for e in sim.trace if is_init(e["packet"])]),
        ("RESPs (t, from, what, suite, lost)", [[e["t"], who(e), e["what"], e["packet"][2], e["lost"]]
                                                for e in sim.trace if is_resp(e["packet"])]),
        ("every datagram (t, from, what, lost)", [[e["t"], who(e), e["what"], e["lost"]] for e in sim.trace]),
        ("A's give-ups", [x for x in A.events if "given up" in x]),
        ("the back-off's random bytes at A (each give-up's, in order)", jitter),
        ("A's sessions (index, kind, suite, Established at)", sessions(A)),
        ("B's sessions (index, kind, suite, Established at)", sessions(B)),
        ("A's status: no suite in common (at 0 s, 10 s, 20 s)", status),
        ("A's lines", [x for x in A.events if any(w in x for w in (
            "Established", "given up", "back-off", "INIT", "no handshake", "want"))]),
        ("B's lines", [x for x in B.events if any(w in x for w in ("Established", "INIT", "no handshake"))]),
    ])


def check(case, x):
    inits = x["INITs (t, from, what, suite, lost)"]
    a_inits = [i for i in inits if i[1] == "A"]
    assert not [i for i in inits if i[1] == "B"], x                                  # B never initiates here
    if case == "d":
        # no INIT and no cookie request, at 0 s or later; its status names B; B sends nothing
        assert x["the suite A offers (§4.1)"] is None and x["every datagram (t, from, what, lost)"] == [], x
        st = x["A's status: no suite in common (at 0 s, 10 s, 20 s)"]
        assert len(st) == 3 and all(v and "no suite in common" in v and x["B's lines"] == [] for v in st.values()), x
        assert all(v.startswith("the peer ") for v in st.values()), x
        assert x["A's sessions (index, kind, suite, Established at)"] == [], x
        return
    want = 1 if case == "a" else 2
    assert x["the suite A offers (§4.1)"] == want, x
    assert all(i[3] == want for i in a_inits), x                                     # every INIT of A's in that suite
    assert all(r[3] == want for r in x["RESPs (t, from, what, suite, lost)"]), x
    if case == "a":
        # 0 s, resent at 1 and 3 s, given up at 5 s; the INIT after the back-off's first wait answered: suite 1
        assert [i[0] for i in a_inits] == [0.0, 1.0, 3.0, 6.0], x
        assert [i[4] for i in a_inits] == [True, True, True, False], x
        assert len(x["A's give-ups"]) == 1 and x["the back-off's random bytes at A (each give-up's, in order)"] == [0], x
    else:
        assert [i[0] for i in a_inits] == [0.0] and not a_inits[0][4], x
    a, b = x["A's sessions (index, kind, suite, Established at)"], x["B's sessions (index, kind, suite, Established at)"]
    assert len(a) == 1 and len(b) == 1 and a[0][1] == b[0][1] == "normal" and a[0][2] == b[0][2] == want, x
    assert all(v is None for v in x["A's status: no suite in common (at 0 s, 10 s, 20 s)"].values()), x


def n90():
    cases = OrderedDict()
    for c in LISTS:
        x = run(c)
        check(c, x)
        cases[TITLES[c]] = x
    a, b, c, d = cases.values()
    return OrderedDict([
        ("id", "N90"), ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) A's INIT of 0 s is in suite 1, and so are its resends at 1 s and 3 s; it is given up at 5 s, "
                     "and the INIT that follows the back-off's first wait is in suite 1 too. That one is answered and the "
                     "session is in suite 1. No INIT of A's is in suite 2. (b), (c) A's INIT is in suite 2 and the "
                     "session is in suite 2. (d) A sends no INIT and no cookie request, at 0 s or later; its status names "
                     "B and says that the two list no suite in common; B sends nothing"),
        ("observed", "(a) A's INITs at %s s, all in suite 1 (the first three lost; given up at 5 s; the back-off's "
                     "random byte 0x00, so the wait is 1 s); the session in suite 1 at both ends. (b) one INIT at 0 s, "
                     "suite %d; the session in suite %d. (c) one INIT at 0 s, suite %d; the session in suite %d. (d) no "
                     "datagram from either end; A's status: %s"
                     % (", ".join("%g" % i[0] for i in a["INITs (t, from, what, suite, lost)"]),
                        b["INITs (t, from, what, suite, lost)"][0][3], b["A's sessions (index, kind, suite, Established at)"][0][2],
                        c["INITs (t, from, what, suite, lost)"][0][3], c["A's sessions (index, kind, suite, Established at)"][0][2],
                        d["A's status: no suite in common (at 0 s, 10 s, 20 s)"]["20 s"])),
        ("readings", ["the row gives no path delay: this driver's is 1 ms each way",
                      "each machine holds the other's record with the other's own list (no entry is spreading)"]),
        ("cases", cases),
    ])


def set_n90():
    return OrderedDict([("what", "K5P draft 88: N90 (which suite an initiator offers, §4.1; clocked)"),
                        ("vectors", [n90()])])


SETS = [("n90-which-suite", set_n90)]
