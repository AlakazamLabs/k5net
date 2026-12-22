"""Paths draft 27's row PN56: a handshake with two relayed paths, one hub stopped (§9, "Which one, when it holds more
than one"), on the K5P clock (k5pref.clock) over the path states of §4 to §6 (k5pref.pathsclock).

A and B are members with a normal session that A initiated, Established at 0 s, and no direct path. A holds a relayed
path to B through each of two hubs, H1 and H2, both Validated at 0 s, H1's first in A's own order. Every datagram is
1 ms on its way from A through its hub to B, and 1 ms back. A is given an IP packet for B every 100 ms from 0.1 s and
sends it on the path §5 has it use. (a) H1 stops at 10 s; (b) H1 stops at 119.8 s. H1 stays down until 200 s. Both
runs go to 181 s, past the old session's REJECT_AFTER at 180 s."""

import bisect
import re
from collections import OrderedDict

from . import clock as CK
from . import pathsclock as PC
from . import stated as ST
from .pairkey import pair_key_id
from .wire import T_DATA, T_FRAG, T_RESP, Drop, rep

H1, H2 = "H1", "H2"
ORDER = (H1, H2)                    # A's own order (§9: "Among paths of one rank the order is the machine's own")
LAT_MS = 1
UP_AGAIN_MS = 200000
UNTIL_MS = 181000
DATA_EVERY_MS = 100
STOPS = OrderedDict([("a", 10000), ("b", 119800)])
FIRST_RANK = ("Validated", "Suspect")


# ---------------------------------------------------------------------------------------------------- §4 to §6, at A

class PathsRun(PC.Sim):
    """pathsclock's machine for A's two relayed paths, run once over the whole case (the network does not depend on
    K5P's traffic): each request it sends and each response it takes, and its states, path in use and copy as they
    changed."""

    def __init__(self):
        super().__init__()
        self.requests, self.responses, self.hist = [], [], []

    def request(self, t, p, small=True, why=""):
        super().request(t, p, small, why)
        self.requests.append((t, p.id))

    def emit(self, t, *w):
        super().emit(t, *w)
        if w and w[0] == "RESPONSE":
            self.responses.append((t, w[1]))


def run_paths(stop_ms, until_ms=UNTIL_MS):
    s = PathsRun()
    for pid in ORDER:
        s.add(0, pid, "relayed", 1, rtt=2 * LAT_MS)
        s.net[pid]["inbound"] = False      # B sends no data: on these paths only responses authenticate (§6)
    last = None
    for t in range(0, until_ms + 1):
        if t == stop_ms:
            s.net[H1]["up"] = s.net[H1]["large"] = False
            s.emit(t, "H1 STOPS")
        s.step(t)
        snap = (tuple((p.id, p.state) for p in s.paths.values()), s.in_use.id if s.in_use else None,
                s.copy.id if s.copy else None)
        if snap != last:
            s.hist.append((t,) + snap)
            last = snap
    s.times = [h[0] for h in s.hist]
    return s


def at(paths, t_ms):
    """A's path states, path in use and copy after the paths' step at t_ms."""
    return paths.hist[bisect.bisect_right(paths.times, t_ms) - 1][1:]


def rank(states, hub_live):
    """§9: first the Validated or Suspect paths; then those through a hub A holds a live session with; then any other;
    within a rank, A's own order. states: [(path, state)] in A's own order."""
    first = [p for p, st in states if st in FIRST_RANK]
    second = [p for p, _st in states if p not in first and hub_live(p)]
    return first + second + [p for p, _st in states if p not in first and p not in second]


def hub_live(_p):
    """A's sessions with the hubs are not run here; both are taken as live. The row does not rest on it: a path that is
    not in the first rank comes after H2's, in the second rank or the third."""
    return True


# ---------------------------------------------------------------------------------------------------- the router

HS = re.compile(r"(INIT|INIT resend|cookie request|CONF resend) \(handshake (\d+)\)$")


class Router:
    """Which relayed path each datagram goes on (§9 L285): told by its cause. The first INIT of a handshake on the
    first path of the ranking made when it starts; each timer resend on the next, wrapping round; a datagram answering
    one that came (the CONF, an INIT answering a cookie reply, a RESP) on the path that one came through; A's
    transport packets on the path in use (and the copy's, §5); B's, which answer nothing, on the path B last heard A
    on."""

    def __init__(self, paths):
        self.paths = paths
        self.hs = OrderedDict()      # k -> {"started", "ranking", "states", "i", "resp"}
        self.b_last = None

    def ranking(self, t_ms):
        states, _use, _copy = at(self.paths, t_ms)
        return rank(list(states), hub_live), OrderedDict(states)

    def first(self, k, t_ms):
        r, states = self.ranking(t_ms)
        self.hs[k] = {"started": t_ms, "ranking": r, "states": states, "i": 0, "on": r[0],
                     "resp": None}
        return [r[0]]

    def resend(self, k, t_ms):
        h = self.hs[k]
        h["i"] += 1
        h["on"] = h["ranking"][h["i"] % len(h["ranking"])]
        return [h["on"]]

    def with_resend(self, k):
        """A cookie request the timer sends goes with that resend, on its path."""
        return [self.hs[k]["on"]]

    def conf_path(self, k, incoming):
        """K5P §4.3 step 9 read for INITs on more than one path: the CONF on the path the RESP came through."""
        self.hs[k]["resp"] = incoming
        return [incoming]

    def conf_resend(self, k):
        return [self.hs[k]["resp"]]

    def data(self, t_ms):
        states, use, copy = at(self.paths, t_ms)
        st = dict(states)
        if use is None or st[use] not in FIRST_RANK:
            return []
        return [use] + ([copy] if st[use] == "Suspect" and copy is not None else [])

    def route(self, frm, desc, pkt, t_ms, incoming, k_now):
        if frm == "B":
            if incoming is not None:
                self.b_last = incoming
            return [self.b_last]
        m = HS.match(desc)
        if m:
            kind, k = m.group(1), int(m.group(2))
            if kind == "INIT":
                return self.first(k, t_ms)
            if kind == "INIT resend":
                return self.resend(k, t_ms)
            if kind == "cookie request":
                return [incoming] if incoming is not None else self.with_resend(k)
            return self.conf_resend(k)
        if pkt[0] != T_DATA and incoming is not None:
            if desc == "CONF":
                return self.conf_path(k_now, incoming)
            return [incoming]
        if pkt[0] == T_DATA:
            return self.data(t_ms)
        raise AssertionError("no route for %r from %s at %d ms" % (desc, frm, t_ms))


# ---------------------------------------------------------------------------------------------------- K5P's clock

class Sim(CK.Sim):
    def __init__(self, router, stop_ms):
        super().__init__(latency=0.0)
        self.router, self.stop_ms = router, stop_ms
        self.incoming = None
        self.probes = []             # (t ms, path, what)

    def up(self, pid, t_ms):
        return pid is not None and not (pid == H1 and self.stop_ms <= t_ms < UP_AGAIN_MS)

    def send(self, frm, desc, pkt, t_ms):
        inc = self.incoming[1] if self.incoming is not None and self.incoming[0] == frm else None
        k_now = self.A.hs.k if frm == "A" and self.A.hs is not None else None
        on = self.router.route(frm, desc, pkt, t_ms, inc, k_now)
        dst = self.other[frm]
        if not on:
            self.trace.append(OrderedDict([("t", CK.sec(t_ms)), ("from", frm), ("to", dst), ("what", desc),
                                           ("path", None), ("lost", True), ("packet", pkt)]))
        for pid in on:
            lost = not self.up(pid, t_ms)
            e = OrderedDict([("t", CK.sec(t_ms)), ("from", frm), ("to", dst), ("what", desc), ("path", pid),
                             ("lost", lost), ("packet", pkt)])
            self.trace.append(e)
            if not lost:
                self.queue.append([t_ms + self.latency, self.seq, dst, desc, pkt, e])
                self.seq += 1

    def _deliver_all(self, name, t_ms):
        m = self.m[name]
        progressed = False
        while True:
            ready = sorted([q for q in self.queue if q[2] == name and q[0] <= t_ms], key=lambda q: q[1])
            if not ready:
                return progressed
            q = ready[0]
            self.queue.remove(q)
            progressed = True
            self.incoming = (name, q[5]["path"])
            if name == "B":
                self.router.b_last = q[5]["path"]
            try:
                try:
                    out = m.receive(q[3], q[4], CK.sec(t_ms))
                except Drop as d:
                    q[5]["dropped at the receiver"] = "%s (%s)" % (d.step, d.reason)
                    continue
                for desc, pkt in out:
                    self.send(name, desc, pkt, t_ms)
            finally:
                self.incoming = None

    # paths §2 and K5P §5: a probe counts as an empty packet for KEEPALIVE_AFTER and DEAD_AFTER, sent or received
    def probe(self, t_ms, pid):
        sa = self.A.current
        if sa is None or sa.erased:
            self.probes.append((t_ms, pid, "request: A has no session to send it on"))
            return
        sa.ka_from = None
        self.probes.append((t_ms, pid, "request"))
        if not self.up(pid, t_ms):
            return
        self.hand.append((t_ms + LAT_MS, "B", lambda t, sa=sa, pid=pid: self._probe_at_b(t, sa, pid)))

    def _probe_at_b(self, t, sa, pid):
        t_ms = CK.ms(t)
        sb = next((s for s in self.B.sessions.values() if s.local_index == sa.remote_index and not s.erased), None)
        if sb is None:
            self.probes.append((t_ms, pid, "request at B: no session for it"))
            return []
        self.B._after_auth(sb, t, b"")
        sb.ka_from = None
        if self.up(pid, t_ms):
            self.hand.append((t_ms + LAT_MS, "A", lambda t2, sa=sa, pid=pid: self._response_at_a(t2, sa, pid)))
        return []

    def _response_at_a(self, t, sa, pid):
        if not sa.erased:
            self.A._after_auth(sa, t, b"")
            self.probes.append((CK.ms(t), pid, "response"))
        return []


def world(stop_ms, router_cls=Router):
    paths = run_paths(stop_ms)
    router = router_cls(paths)
    sim = Sim(router, stop_ms)
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (sim.A, sim.B):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    sim.at(0.0, "A", lambda t: sim.A.start_hs(t, "by hand (the session the row starts with)"))
    sim.run(0.0)
    s0 = sim.A.current
    assert s0 is not None and s0.kind == "normal" and s0.established_at == 0 and CK.age0(s0) == 0, s0
    sim.latency = LAT_MS
    for t_ms in range(DATA_EVERY_MS, UNTIL_MS + 1, DATA_EVERY_MS):
        sim.hand.append((t_ms, "A", lambda t: sim.A.send_ip(t)))
    for t_ms, pid in paths.requests:
        if t_ms > 0:
            sim.hand.append((t_ms, "A", lambda t, pid=pid: sim.probe(CK.ms(t), pid) or []))
    held = OrderedDict()

    def snap(t):
        now = CK.sec(180000)
        held["at 180 s (after every step of that instant): A's sessions for data with B, not at REJECT_AFTER"] = [
            s.local_index.hex() for s in sorted(sim.A.sessions.values(), key=lambda s: s.est_order)
            if s.established_at is not None and not s.erased and s.kind == "normal" and not sim.A._expired(s, now)]
        held["at 180 s: A's current session"] = sim.A.current.local_index.hex() if sim.A.current is not None else None
        return []
    sim.hand.append((180001, "A", snap))
    sim.run(CK.sec(UNTIL_MS))
    return sim, paths, router, s0, held


def is_resp(pkt):
    return pkt[0] == T_RESP or (pkt[0] == T_FRAG and pkt[2] == T_RESP)


def run(case, router_cls=Router):
    stop = STOPS[case]
    sim, paths, router, s0, held = world(stop, router_cls)
    A = sim.A
    got = [(t, p) for t, p, w in sim.probes if w == "response"]

    def who(e):
        return "A" if e["from"] == "A" else "B"

    def hs_line(k, h):
        return OrderedDict([("handshake", k), ("started at (s)", CK.sec(h["started"])),
                            ("A's path states then", list(h["states"].items())), ("the ranking", h["ranking"])])

    new = [s for s in sorted(A.sessions.values(), key=lambda s: s.est_order)
           if s.established_at is not None and s is not s0]
    return OrderedDict([
        ("H1 stops at (s)", CK.sec(stop)), ("H1 up again at (s)", CK.sec(UP_AGAIN_MS)),
        ("A's path states, path in use and copy as they changed (t ms, states, in use, copy)",
         [[h[0], [list(x) for x in h[1]], h[2], h[3]] for h in paths.hist]),
        ("A's path lines (t ms)", [x for x in paths.log if " STATE " in x or "IN USE" in x or "DUPLICAT" in x
                                   or "STOPS" in x]),
        ("probe requests A sent (by path)", OrderedDict((p, sum(1 for _t, q in paths.requests if q == p)) for p in ORDER)),
        ("probe responses A took (by path)", OrderedDict((p, sum(1 for _t, q in got if q == p)) for p in ORDER)),
        ("probe responses: the same at K5P as at §6's machine, each at its millisecond",
         got == [(t, p) for t, p in paths.responses if t > 0]),
        ("each handshake A started: its ranking", [hs_line(k, h) for k, h in router.hs.items()]),
        ("handshake datagrams (t, from, what, path, lost)",
         [[e["t"], who(e), e["what"], e["path"], e["lost"]] for e in sim.trace if e["packet"][0] != T_DATA]),
        ("RESPs (t, from, path, lost)", [[e["t"], who(e), e["path"], e["lost"]] for e in sim.trace
                                         if is_resp(e["packet"])]),
        ("A's sessions (index, kind, role, keys derived at, Established at, erased by the end)",
         [[s.local_index.hex(), s.kind, s.role, CK.age0(s), s.established_at, s.erased]
          for s in sorted(A.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]),
        ("the first session made after 0 s: Established at A (s)", new[0].established_at if new else None),
    ] + list(held.items()) + [
        ("A's handshake lines", [x for x in A.events if any(w in x for w in (
            "REKEY_AFTER", "DEAD_AFTER", "INIT", "resend", "given up", "back-off", "REJECT_AFTER"))]),
        ("B's transport packets: ACKs and keepalives (t, what, path, lost)",
         [[e["t"], e["what"], e["path"], e["lost"]] for e in sim.trace if e["from"] == "B"
          and e["packet"][0] == T_DATA]),
    ])


def inits(x):
    return [r for r in x["handshake datagrams (t, from, what, path, lost)"] if r[1] == "A" and r[2].startswith("INIT")]


def check(case, x):
    assert x["probe responses: the same at K5P as at §6's machine, each at its millisecond"] is True, x
    hs = x["each handshake A started: its ranking"]
    assert hs[0]["started at (s)"] == 0 and hs[0]["the ranking"] == [H1, H2], x
    later = [h for h in hs if h["started at (s)"] > 0]
    assert later and later[0]["started at (s)"] == 120.0, x                      # REKEY_AFTER's, and none before it
    assert [l for l in x["A's handshake lines"] if "DEAD_AFTER" in l] == [], x
    k = later[0]["handshake"]
    mine = [r for r in inits(x) if "(handshake %d)" % k in r[2]]
    resp = [r for r in x["RESPs (t, from, path, lost)"] if r[0] > 120]
    confs = [r for r in x["handshake datagrams (t, from, what, path, lost)"] if r[0] > 120 and r[2] == "CONF"]
    if case == "a":
        assert dict(later[0]["A's path states then"])[H1] not in FIRST_RANK, x       # Probing long before 120 s
        assert later[0]["the ranking"][0] == H2, x
        assert mine == [[120.0, "A", "INIT (handshake %d)" % k, H2, False]], x
        assert resp[0][2] == H2 and not resp[0][3], x
        assert x["the first session made after 0 s: Established at A (s)"] < 121, x
    else:
        st = dict(later[0]["A's path states then"])
        assert st[H1] in FIRST_RANK and st[H2] in FIRST_RANK and later[0]["the ranking"] == [H1, H2], x
        assert mine == [[120.0, "A", "INIT (handshake %d)" % k, H1, True],
                        [121.0, "A", "INIT resend (handshake %d)" % k, H2, False]], x
        assert resp[0][2] == H2 and not resp[0][3], x
        assert confs and confs[0][3] == H2 and not confs[0][4], x
        assert x["the first session made after 0 s: Established at A (s)"] < 122, x
    assert x["at 180 s (after every step of that instant): A's sessions for data with B, not at REJECT_AFTER"], x


def pn56():
    doc = __doc__.split("\n\n", 1)[1].replace("\n", " ")
    out = OrderedDict([
        ("record", "pn56-handshake-two-hubs"),
        ("spec rows", ["PN56 (paths draft 27, §9: which relayed path a handshake's INITs go on, when it holds more than "
                       "one)"]),
        ("what", doc),
        ("required (§11)", "(a) H1's path goes Suspect and then to Probing long before 120 s; at 120 s H2's path is the "
                           "only one Validated or Suspect and first in the ranking: the INIT of REKEY_AFTER goes on H2's "
                           "path and is answered there. (b) At 120 s H1's path is Validated, or Suspect for less than a "
                           "second; both are in the first rank and H1's is first: the INIT of 120 s goes on H1's path "
                           "and is lost; the resend at 121 s goes on H2's path, the RESP comes through it, the CONF goes "
                           "on it, and the new session is Established at A before 122 s. In both the pair holds a "
                           "session when the old one's age reaches REJECT_AFTER at 180 s"),
        ("readings", [
            "every datagram is 1 ms from A through its hub to B (the hub's hop not counted apart), and 1 ms back: a "
            "probe's round trip is 2 ms",
            "B sends no data: on these paths only probe responses authenticate at A (§6), so the path in use is "
            "measured when nothing authenticated on it in the last second, and each Validated path every 5 s",
            "probes are not carried as bytes: each one's effect on K5P's timers (K5P §5: a probe counts as an empty "
            "packet for KEEPALIVE_AFTER and DEAD_AFTER, sent or received) is applied at A and B at the instants it is "
            "sent and taken, on the session A sends data on; they are why DEAD_AFTER never fires in (a)",
            "A's sessions with the hubs are not run; both are taken as live. A path not in the first rank comes after "
            "H2's in the second rank or the third, so the row does not rest on it",
            "B's datagrams that answer one (the RESP, probe responses) go on the path that one came through; any "
            "other goes on the path B last heard A on (B's own §5 is not run)",
            "a datagram is lost when its path's hub is down at the instant it is sent",
            "A's path states are those after the paths' step of that millisecond"]),
    ])
    for case, label in (("a", "(a) H1 stops at 10 s"), ("b", "(b) H1 stops at 119.8 s")):
        x = run(case)
        check(case, x)
        out[label] = x
    return out


RECORDS = (pn56,)
