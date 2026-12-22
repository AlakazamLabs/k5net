"""Paths draft 32, row PN64: a list at a hub's end of the door (§7.1, "Receiving" and "Sending"; K5P draft 109, §2),
stepped, from the spec alone.

H is a hub (198.18.5.1) that holds a control-only session with a suspended member M: H's end is the door (K5P §2). Each
list comes as a CAND body (§7.1's bytes) on that session, read by H's paths machine (pathsm.Machine.on_cand_body). The
addresses: A1 to A8 are 203.0.113.11 to 203.0.113.18 and X is 198.51.100.7, each with port 4000 (A-records) or 40000
(X); times are whole milliseconds. (a) M's list: host A1 on lane 0, host A2 on lane 1, host A3 on lane 0, host A4 on lane
1, host A5 on lane 0, and last reflexive X on lane 0. (b) eight records: host A1, then reflexive A2, A3, A4 on lane 1, A2
again, A5, A6 and A7, on lane 0 but for A4. (c) gen 3 with records of lane 1 alone; then gen 3 again with a reflexive
record on lane 0 (A1); then a list one byte short, gen 4. (d) six reflexive records on lane 0 (A1 to A6); 6 seconds later,
gen 2, a list with a host record on lane 1 at A6's address and reflexive A8 on lane 0. (e) a list of 5 records (A1 to A5,
host, lane 0), and one with a record on lane 1 (host A1), each on a restricted session and on a join session with H. (f)
the member's side: M, with two lanes (ports 51820 and 51821) and five interface addresses (192.0.2.1 to 192.0.2.5), has a
normal session S1 with its hub, Established at 0 s, and H's observed for it is X; M's list went there at 0 s. A notice
against M comes into force at M at 8 s (in a second run at 2 s); at 14 s M's interfaces are read in another order (the
first two swapped); at 20 s a new session S2 with that hub, control-only at M, is Established, and H's response to M's first
request on it comes at 20.002 s with the same observed X; at 30 s M's first interface address becomes 192.0.2.9.
Each run goes to 31 s."""

from collections import OrderedDict

from . import pathsm as PM
from .pathsvec import Rand, cand_body, rec

H_IP = "198.18.5.1"
A = {i: ("203.0.113.%d" % (10 + i), 4000) for i in range(1, 9)}
X = ("198.51.100.7", 40000)
HOST, REFL = 1, 2
M_IFACES = ["192.0.2.%d" % i for i in range(1, 6)]
M_PORTS = [51820, 51821]
NAMES = dict([(v, "A%d" % k) for k, v in A.items()] + [(X, "X")])


def nm(a):
    return NAMES.get(a, "%s:%d" % a)


def hub(cls=PM.Machine):
    log = []
    return cls("H", [H_IP], log=log, rand=Rand()), log


def paths_of(h, table):
    return [[p.id, nm(p.remote), "lane %d" % p.lane, p.state] for p in h.paths.values() if p.table == table]


def give(h, t, body, table="door:s1", door=True, limited=True):
    return h.on_cand_body(t, "M", table, True, table, body, 2, limited=limited, door=door)


def acks(log):
    return [l for l in log if " CAND_ACK " in l]


def case_a(cls=PM.Machine):
    h, log = hub(cls)
    recs = [(HOST, 0, A[1]), (HOST, 1, A[2]), (HOST, 0, A[3]), (HOST, 1, A[4]), (HOST, 0, A[5]), (REFL, 0, X)]
    r = give(h, 0, cand_body(1, recs))
    return OrderedDict([("M's list (kind, lane, address)", [[k, ln, nm(a)] for k, ln, a in recs]), ("result", r),
                        ("CAND_ACKs", len(acks(log))), ("the door's paths, in the order made", paths_of(h, "door:s1")),
                        ("the pair table's paths", paths_of(h, "pair")), ("H's lines", log)])


def check_a(x):
    assert x["result"] == "applied" and x["CAND_ACKs"] == 1, x
    assert [p[1] for p in x["the door's paths, in the order made"]] == ["X", "A1", "A3", "A5"], x
    assert x["the pair table's paths"] == [], x


def case_b(cls=PM.Machine):
    h, log = hub(cls)
    recs = [(HOST, 0, A[1]), (REFL, 0, A[2]), (REFL, 0, A[3]), (REFL, 1, A[4]), (REFL, 0, A[2]), (REFL, 0, A[5]),
            (REFL, 0, A[6]), (REFL, 0, A[7])]
    r = give(h, 0, cand_body(1, recs))
    return OrderedDict([("M's list (kind, lane, address)", [[k, ln, nm(a)] for k, ln, a in recs]), ("result", r),
                        ("CAND_ACKs", len(acks(log))), ("the door's paths, in the order made", paths_of(h, "door:s1")),
                        ("H's lines", log)])


def check_b(x):
    assert x["result"] == "applied" and x["CAND_ACKs"] == 1, x
    assert [p[1] for p in x["the door's paths, in the order made"]] == ["A2", "A3", "A5", "A6"], x


def case_c(cls=PM.Machine):
    h, log = hub(cls)
    first = cand_body(3, [(HOST, 1, A[1]), (REFL, 1, A[2])])
    second = cand_body(3, [(REFL, 0, A[1])])
    short = cand_body(4, [(REFL, 0, A[3])])[:-1]
    out = OrderedDict()
    for t, label, body in ((0, "gen 3, lane 1 alone", first), (1000, "gen 3 again, a reflexive record on lane 0", second),
                           (2000, "gen 4, one byte short", short)):
        n = len(acks(log))
        res = give(h, t, body)
        out[label] = OrderedDict([("body (hex)", body.hex()), ("result", res), ("acknowledged", len(acks(log)) > n),
                                  ("the door's paths after it", paths_of(h, "door:s1"))])
    out["the gen taken on the door"] = h.lists.get(("M", "door:s1"), {}).get("gen")
    out["counted"] = dict(h.counters)
    out["H's lines"] = log
    return out


def check_c(x):
    a, b, c = (x[k] for k in ("gen 3, lane 1 alone", "gen 3 again, a reflexive record on lane 0", "gen 4, one byte short"))
    assert a["result"] == "applied" and a["acknowledged"] and a["the door's paths after it"] == [], x
    assert b["result"] == "acknowledged and ignored" and b["acknowledged"] and b["the door's paths after it"] == [], x
    assert c["result"].startswith("dropped and counted") and not c["acknowledged"], x
    assert x["the gen taken on the door"] == 3 and x["counted"].get("a malformed CAND") == 1, x


def case_d(cls=PM.Machine):
    h, log = hub(cls)
    first = [(REFL, 0, A[i]) for i in range(1, 7)]
    second = [(HOST, 1, A[6]), (REFL, 0, A[8])]
    out = OrderedDict()
    for t, gen, label, recs in ((0, 1, "six reflexive records on lane 0", first),
                                (6000, 2, "6 s later: host A6 on lane 1, reflexive A8 on lane 0", second)):
        n = len(acks(log))
        res = give(h, t, cand_body(gen, recs))
        out[label] = OrderedDict([("result", res), ("acknowledged", len(acks(log)) > n),
                                  ("the door's paths after it", paths_of(h, "door:s1"))])
    out["H's lines"] = log
    return out


def check_d(x):
    a, b = x["six reflexive records on lane 0"], x["6 s later: host A6 on lane 1, reflexive A8 on lane 0"]
    assert a["acknowledged"] and [p[1] for p in a["the door's paths after it"]] == ["A1", "A2", "A3", "A4"], x
    assert b["acknowledged"] and [p[1] for p in b["the door's paths after it"]] == ["A8"], x


def case_e(cls=PM.Machine):
    out = OrderedDict()
    five = [(HOST, 0, A[i]) for i in range(1, 6)]
    lane1 = [(HOST, 1, A[1])]
    for kind, table in (("a restricted session", "limited:r1"), ("a join session", "limited:j1")):
        for label, recs in (("5 records", five), ("a record on lane 1", lane1)):
            h, log = hub(cls)
            res = give(h, 0, cand_body(1, recs), table=table, door=False)
            out["%s, %s" % (kind, label)] = OrderedDict([
                ("result", res), ("acknowledged", bool(acks(log))), ("counted", dict(h.counters)),
                ("paths", paths_of(h, table)), ("H's lines", log)])
    return out


def check_e(x):
    for k, v in x.items():
        assert v["result"] == "dropped whole" and not v["acknowledged"] and not v["paths"], (k, v)
        assert sum(v["counted"].values()) == 1, (k, v)


# ---------------------------------------------------------------------------------------------- (f) the member's side
class Member:
    """M's lists to its hub (§7.1 'Sending'): on a normal session once it is Established, and again whenever its list for
    that hub changes, at most once every 5 seconds; while the suspension is in force at M, a limited session's list, on the
    one session with that hub that carries its control frames (the one Established last) and on no other. Each rule is a
    method of its own, so a test can put a mutation in its place."""

    def __init__(self, cls=PM.Machine):
        self.pm = cls("M", M_IFACES, hubs=[("H", (H_IP, 51820))])
        self.ifaces = [(ip, "physical") for ip in M_IFACES]
        self.suspended = False
        self.sessions = []                       # [name, kind at M, Established at (ms)]
        self.observed = {}                       # session -> H's observed for M on it
        self.last = {}                           # session -> (ms, records, gen) the list last sent on it
        self.waiting = None                      # (ms due, session)
        self.sent = []                           # [s, session, gen, n, records]

    def full_list(self, s):
        return self.pm.candidates("H", self.ifaces, M_PORTS, observed_by_peer=self.observed.get(s))

    def control_session(self):
        """K5P §5: of the normal and the control-only one, the one Established last."""
        return max(self.sessions, key=lambda x: x[2])[0] if self.sessions else None

    def list_for(self, s):
        full = self.full_list(s)
        return self.pm.door_list(full, self.observed.get(s)) if self.suspended else full

    def sends_on(self, s):
        """While the suspension is in force at M its list goes on the session that carries its control frames alone."""
        return s == self.control_session() if self.suspended else True

    def consider(self, t):
        for s, _k, _e in self.sessions:
            if s not in self.observed or not self.sends_on(s):
                continue
            lst = self.list_for(s)
            last = self.last.get(s)
            if last is not None and self.pm.same_list(lst, last[1]):
                continue
            if last is not None and t - last[0] < PM.LIST_EVERY_MS:
                self.waiting = (last[0] + PM.LIST_EVERY_MS, s)
                continue
            gen = 1 if last is None else last[2] + 1
            self.last[s] = (t, lst, gen)
            self.sent.append([t / 1000.0, s, gen, len(lst), [[k, ln, "%s:%d" % a] for k, ln, a in lst]])

    def tick(self, t):
        if self.waiting is not None and t >= self.waiting[0]:
            self.waiting = None
            self.consider(t)


def run_f(notice_at, cls=PM.Machine, member=Member):
    m = member(cls)
    m.sessions.append(["S1", "normal", 0])
    m.observed["S1"] = X
    m.consider(0)
    events = [(notice_at, "suspended"), (14000, "reorder"), (20000, "S2"), (20002, "S2 observed"), (30000, "order")]
    for t in range(0, 31001):
        for et, what in events:
            if et != t:
                continue
            if what == "suspended":
                m.suspended = True
            elif what == "reorder":
                m.ifaces = [m.ifaces[1], m.ifaces[0]] + m.ifaces[2:]
            elif what == "order":
                m.ifaces = [("192.0.2.9", "physical") if ip == "192.0.2.1" else (ip, k) for ip, k in m.ifaces]
            elif what == "S2":
                m.sessions.append(["S2", "control-only", 20000])
                continue                          # its first list waits for H's observed on it
            elif what == "S2 observed":
                m.observed["S2"] = X
            m.consider(t)
        m.tick(t)
    return OrderedDict([("the notice in force at M at (s)", notice_at / 1000.0),
                        ("lists M sent (s, session, gen, records, the records)", m.sent)])


def check_f(x):
    sent = x["lists M sent (s, session, gen, records, the records)"]
    first = sent[0]
    assert first[:4] == [0.0, "S1", 1, 11], x                      # 5 interfaces x 2 lanes, and X for H alone
    later = sent[1:]
    at = max(x["the notice in force at M at (s)"], 5.0)
    assert [r[:3] for r in later] == [[at, "S1", 2], [20.002, "S2", 1], [30.0, "S2", 2]], x
    for r in later:
        assert r[3] <= 4 and all(rec_[1] == 0 for rec_ in r[4]) and r[4][0][2] == "%s:%d" % X, x


def case_f(cls=PM.Machine, member=Member):
    return OrderedDict([("the notice at 8 s", run_f(8000, cls, member)), ("the notice at 2 s", run_f(2000, cls, member))])


def check_f_both(x):
    check_f(x["the notice at 8 s"])
    check_f(x["the notice at 2 s"])


CASES = OrderedDict([("a", (case_a, check_a)), ("b", (case_b, check_b)), ("c", (case_c, check_c)),
                     ("d", (case_d, check_d)), ("e", (case_e, check_e)), ("f", (case_f, check_f_both))])

READINGS = [
    "a list at the hub's end of the door is judged as on a normal session (at most 32 records, §7.1's gen rules), "
    "acknowledged and its gen taken, and then trimmed; §7.1's skip rules and its path rule read the trimmed list (the "
    "row's 'every rule below reads what is left as the list'), and the paths are made in the trimmed list's order",
    "an address listed twice is an IP and port listed twice; a record of a kind that is neither host nor reflexive is not "
    "among the ones used (§7.1's skip rule would skip it anyway)",
    "(c): a body whose length is not 8 + 20n is malformed: dropped and counted, not acknowledged, its gen not taken (the "
    "row's 'dropped and counted, not acknowledged')",
    "(d): the first list's four paths are in Probing (nothing answers in a stepped record) when the second replaces it, so "
    "§7.1's 'erased if it is Probing' leaves the path to A8 alone",
    "(e): a limited session's list that is dropped whole is counted (the row's 'dropped whole and counted')",
    "(f): the suspended member's list puts the address the hub observed first and then the other records of lane 0 in its "
    "normal list's order, to 4 (§7.1 fixes only the first). Its first list on a new session goes when the hub's observed "
    "for that session is known (as PN63's times have it); the 5 seconds are counted for each session from its last list",
    "the 20 ms between the paths a list makes are §7.1's clock and not run in a stepped record (PN63 runs them)",
]


def pn64():
    cases = OrderedDict()
    for k, (run, check) in CASES.items():
        x = run()
        check(x)
        cases["(%s)" % k] = x
    return rec("pn64-a-list-at-the-door", ["PN64 (paths draft 32, §7.1: at a hub's end of the door a list is trimmed, not dropped "
                                 "whole; what a member that knows it is suspended sends)", "PN39 (on the sessions it speaks "
                                 "of: (e))", "PN12 (not a hub's end of the door)"],
               " ".join(__doc__.split("\n\n", 1)[1].split()),
               "(a) acknowledged; paths to X, A1, A3 and A5, made in that order; the pair table is untouched. (b) "
               "acknowledged; paths to A2, A3, A5 and A6. (c) the first two acknowledged, no path from either: the first "
               "took the gen; the third dropped and counted, not acknowledged. (d) both acknowledged; after the second, a "
               "path to A8 and no other. (e) each dropped whole and counted, not acknowledged (PN39). (f) a new list on "
               "the normal session, at once, or when 5 seconds have passed since the last one there: at most 4 records, "
               "all of lane 0, the address that hub observed the first; then one on the new session, of the same kind, "
               "and none on the older one (nor a later change: it goes on the new session alone)",
               OrderedDict([("readings", READINGS), ("cases", cases)]))


RECORDS = (pn64,)
