"""Control draft 129, row CN187: hubs hold sessions with each other (§8, "Which machines hold a session for these
frames"; §4.3, the veto and "When a hold ends"), with K5P draft 94's §5 for the two handshakes that cross.

Hubs ha and hb and a member M, with no session between any two at 0 s. ha's roster address is 198.18.0.1:51820, hb's
198.18.0.2:51820; M has none (behind a NAT, it begins). Every packet takes 1 ms; a handshake's INIT, RESP, CONF and
ACK each take one, so the responder holds the session from the CONF (3 ms after the INIT) and the initiator from the
ACK (4 ms). (a) each machine is started at 0 s. (b) as (a); at 10 s a re-root RH of the form one token (tokA's) is
given to all three, and its hold (100 s, the base's hold for that form) ends at 110 s at each. In a second run a veto
against tokA is typed at ha at 20 s. (c) as (b) without the veto; at 105 s hb ends its end of the session with ha (it
erases every session it holds with ha), and the hold ends 5 s later. Each run goes to 115 s."""

import json
import os
from collections import OrderedDict

from .heldcase import Hub, Machine

HUBS = ("ha", "hb")
ADDR = {"ha": "198.18.0.1:51820", "hb": "198.18.0.2:51820"}
GIVEN, HOLD, VETO_AT, CUT_AT, UNTIL = 10000, 100000, 20000, 105000, 115000      # ms
HEAD_EVERY = 60000
RH, TOK, BASE = "RH", "tokA", "b0"


def starts(x, y):
    """Control §8 (draft 129): who begins a handshake with whom. A member with every hub; a hub with every other hub in
    the list, when it holds no session with it; a hub never with a member."""
    if x in HUBS:
        return y in HUBS and y != x
    return y in HUBS


class Session:
    def __init__(self, sid, i, r):
        self.sid, self.i, self.r = sid, i, r
        self.est = {}               # end -> ms it became Established there
        self.gone = set()           # ends that erased it


class World:
    def __init__(self, veto=False, cut=False, starts_fn=None):
        self.t, self.q, self.seq = 0, [], 0
        self.starts = starts_fn or starts
        self.sessions, self.hs_under_way = [], set()
        self.order = {n: 0 for n in ("ha", "hb", "M")}
        self.est_order = {}                     # (end, sid) -> the order this end established it in
        self.trace, self.frames, self.lines = [], [], []
        self.veto, self.cut = veto, cut
        self.m, self.hub = {}, {}
        for n in ("ha", "hb", "M"):
            m = Machine(n, BASE, [], list(HUBS), [])
            m.emit = (lambda n: lambda *w: self.line(n, *w))(n)
            self.m[n] = m
            if n in HUBS:
                self.hub[n] = Hub(n, BASE, [])
        self.passed = set()                     # (machine, key): a veto already passed on
        self.head_due = {}                      # (end, sid) -> ms of the next HEAD on that session

    # ---- the clock
    def at(self, t, fn):
        self.q.append((t, self.seq, fn))
        self.seq += 1

    def run(self):
        while self.q:
            self.q.sort()
            t, _s, fn = self.q.pop(0)
            if t > UNTIL:
                break
            self.t = t
            fn()

    def line(self, who, *w):
        self.lines.append([self.t / 1000.0, who] + [str(x) for x in w])

    # ---- sessions
    def held(self, x, y):
        """The sessions x holds with y, Established at x and not erased there, oldest first by x's order."""
        out = [s for s in self.sessions if {s.i, s.r} == {x, y} and x in s.est and x not in s.gone]
        return sorted(out, key=lambda s: self.est_order[(x, s.sid)])

    def carrier(self, x, y):
        """K5P §5 (draft 76): a control frame goes on the normal session that became Established last at the sender."""
        h = self.held(x, y)
        return h[-1] if h else None

    def want(self, x):
        for y in ("ha", "hb", "M"):
            if y != x and self.starts(x, y) and not self.held(x, y) and (x, y) not in self.hs_under_way:
                self.handshake(x, y)

    def handshake(self, x, y):
        self.hs_under_way.add((x, y))
        s = Session("%s-%s/%d" % (x, y, len([z for z in self.sessions if (z.i, z.r) == (x, y)]) + 1), x, y)
        self.sessions.append(s)
        t0 = self.t
        self.trace.append([t0 / 1000.0, x, y, "INIT", ADDR.get(y, "the address it last heard " + y + " on")])
        self.trace.append([(t0 + 1) / 1000.0, y, x, "RESP", None])
        self.trace.append([(t0 + 2) / 1000.0, x, y, "CONF", None])
        self.trace.append([(t0 + 3) / 1000.0, y, x, "ACK", None])
        self.at(t0 + 3, lambda: self.established(s, y))
        self.at(t0 + 4, lambda: (self.hs_under_way.discard((x, y)), self.established(s, x)))

    def established(self, s, end):
        s.est[end] = self.t
        self.order[end] += 1
        self.est_order[(end, s.sid)] = self.order[end]
        peer = s.r if end == s.i else s.i
        self.line(end, "ESTABLISHED", s.sid, "with", peer)
        # §4.1 rule 1: HEAD when the session becomes Established, then 60 s after the last one sent on that session
        self.send(end, peer, ("HEAD",), s)
        # §4.3: held re-roots and vetoes in force are offered to every new session
        self.offer(end, peer, s)

    def erase_all(self, x, y):
        for s in self.held(x, y):
            s.gone.add(x)
            self.line(x, "ERASED", s.sid, "(its end, by hand)")
        self.want(x)

    # ---- frames
    def send(self, frm, to, frame, s=None):
        s = s or self.carrier(frm, to)
        if s is None:
            self.line(frm, "NO SESSION FOR", to, frame[0])
            return
        self.frames.append([self.t / 1000.0, frm, to, s.sid] + list(frame))
        if frame[0] == "HEAD":
            self.head_due[(frm, s.sid)] = self.t + HEAD_EVERY
            self.at(self.t + HEAD_EVERY, lambda: self.head_again(frm, to, s))
        self.at(self.t + 1, lambda: self.deliver(frm, to, frame, s))

    def head_again(self, frm, to, s):
        """The HEAD due 60 s after the last on s; it goes only if s is still the session K5P §5 picks for frames."""
        if self.head_due.get((frm, s.sid)) != self.t or frm in s.gone:
            return
        if self.carrier(frm, to) is s:
            self.send(frm, to, ("HEAD",), s)

    def deliver(self, frm, to, frame, s):
        if to not in s.est or to in s.gone:
            self.frames.append([self.t / 1000.0, to, "dropped: no session " + s.sid, frame[0]])
            return
        kind = frame[0]
        if kind == "HEAD":
            return
        if kind == "VETO":
            self.on_veto(to, frame[1])
        elif kind == "ASK":
            h = self.hub[to]
            h.held, h.vetoes = list(self.m[to].held), [k for k in self.m[to].vetoed]
            for f in h.answer(int(frame[1])):
                self.send(to, frm, f, None)
        else:
            self.m[to].receive(frm, frame, lambda a, b, f: self.send(a, b, f))

    def offer(self, x, peer, s):
        for k in self.m[x].vetoed:
            self.send(x, peer, ("VETO", k, BASE), s)

    def on_veto(self, x, key):
        m = self.m[x]
        new = key not in m.vetoed
        m.on_veto(key, BASE)
        if new and (x, key) not in self.passed:
            # §4.3: kept and carried like a notice: passed on once to every session (a hub to every other hub at once)
            self.passed.add((x, key))
            for y in ("ha", "hb", "M"):
                if y != x and self.held(x, y):
                    self.send(x, y, ("VETO", key, BASE))

    # ---- the hold
    def give(self):
        for n in ("ha", "hb", "M"):
            self.m[n].hold(RH, [TOK], "one", False)
            self.line(n, "HOLD", RH, "until", (GIVEN + HOLD) / 1000.0)

    def hold_ends(self):
        for n in ("ha", "hb", "M"):
            m = self.m[n]
            if RH not in m.held:
                continue
            m.hold_ends(RH)
            m.check_self()
            for h in HUBS:
                if h != n:
                    if self.carrier(n, h) is None:
                        self.line(n, "NO SESSION FOR", h, "ASK")
                        continue
                    m.ask(h, lambda a, b, f: self.send(a, b, f))


def run(case, veto=False, starts_fn=None):
    W = World(veto=veto, starts_fn=starts_fn)
    for n in ("ha", "hb", "M"):
        W.at(0, (lambda n: lambda: W.want(n))(n))
    if case in ("b", "c"):
        W.at(GIVEN, W.give)
        W.at(GIVEN + HOLD, W.hold_ends)
    if veto:
        W.at(VETO_AT, lambda: (W.line("ha", "TYPED", "a veto of", TOK), W.on_veto("ha", TOK)))
    if case == "c":
        W.at(CUT_AT, lambda: W.erase_all("hb", "ha"))
    W.run()
    return OrderedDict([
        ("handshake packets (t, from, to, what, to the address)", sorted(W.trace, key=lambda r: r[0])),
        ("frames (t, from, to, session, frame...)", W.frames),
        ("sessions (id, initiator, responder, Established at each end, erased at)", [
            [s.sid, s.i, s.r, OrderedDict((e, v / 1000.0) for e, v in sorted(s.est.items())), sorted(s.gone)]
            for s in W.sessions]),
        ("the session each end sends frames on at the end", OrderedDict(
            ("%s to %s" % (x, y), (W.carrier(x, y).sid if W.carrier(x, y) else None))
            for x in ("ha", "hb", "M") for y in ("ha", "hb", "M") if x != y)),
        ("at the end (applied, held)", OrderedDict((n, [W.m[n].applied, list(W.m[n].held)]) for n in ("ha", "hb", "M"))),
        ("lines (t, machine, what)", W.lines),
    ])


# ------------------------------------------------------------------------------------------------------------ checks

def sent(x, kind, frm=None, to=None):
    return [f for f in x["frames (t, from, to, session, frame...)"] if len(f) > 4 and f[4] == kind
            and (frm is None or f[1] == frm) and (to is None or f[2] == to)]


def check_a(x):
    tr = x["handshake packets (t, from, to, what, to the address)"]
    inits = [r for r in tr if r[3] == "INIT"]
    # ha and hb each start one with the other, to its roster address; M one with each hub; no hub one with M
    assert sorted((r[0], r[1], r[2], r[4]) for r in inits) == sorted([
        (0.0, "ha", "hb", ADDR["hb"]), (0.0, "hb", "ha", ADDR["ha"]),
        (0.0, "M", "ha", ADDR["ha"]), (0.0, "M", "hb", ADDR["hb"])]), x
    assert not [r for r in inits if r[1] in HUBS and r[2] == "M"], x
    # K5P draft 94: both crossed handshakes complete; each hub sends on its own and holds the other's as well
    ends = x["the session each end sends frames on at the end"]
    assert ends["ha to hb"] == "ha-hb/1" and ends["hb to ha"] == "hb-ha/1", x
    # HEADs between the hubs, again 60 s after the last on each one's own session, delivered
    for a, b in (("ha", "hb"), ("hb", "ha")):
        hs = [f[0] for f in sent(x, "HEAD", a, b)]
        assert hs[:3] == [0.003, 0.004, 60.004], (a, hs)
    assert not [f for f in x["frames (t, from, to, session, frame...)"] if len(f) > 2 and str(f[2]).startswith("dropped")], x


def check_b(x, veto):
    check_a(x)
    end = x["at the end (applied, held)"]
    if not veto:
        asks = sent(x, "ASK")
        assert sorted((f[0], f[1], f[2]) for f in asks) == sorted([
            (110.0, "ha", "hb"), (110.0, "hb", "ha"), (110.0, "M", "ha"), (110.0, "M", "hb")]), asks
        assert {f[3] for f in asks if f[1] in HUBS} == {"ha-hb/1", "hb-ha/1"}, asks
        assert end == OrderedDict([("ha", [RH, []]), ("hb", [RH, []]), ("M", [RH, []])]), end
        assert all(l[0] == 110.002 for l in x["lines (t, machine, what)"] if l[2] == "APPLY"), x
    else:
        v = sent(x, "VETO", "ha", "hb")
        # ha passes it to hb at once on their session, before anyone asks
        assert v and v[0][0] == 20.0 and v[0][3] == "ha-hb/1", v
        assert end == OrderedDict([("ha", [None, []]), ("hb", [None, []]), ("M", [None, []])]), end
        drops = [l for l in x["lines (t, machine, what)"] if l[2] == "DROP"]
        assert sorted((l[0], l[1]) for l in drops) == [(20.0, "ha"), (20.001, "M"), (20.001, "hb")], drops
        assert not sent(x, "ASK"), x


def check_c(x):
    check_a_until_cut(x)
    tr = x["handshake packets (t, from, to, what, to the address)"]
    again = [r for r in tr if r[3] == "INIT" and r[0] > 0]
    assert again == [[105.0, "hb", "ha", "INIT", ADDR["ha"]]], again          # the hub that lost it starts again
    asks = [f for f in sent(x, "ASK") if f[1] in HUBS]
    assert sorted((f[1], f[3]) for f in asks) == [("ha", "hb-ha/2"), ("hb", "hb-ha/2")], asks   # on the new session
    end = x["at the end (applied, held)"]
    assert end == OrderedDict([("ha", [RH, []]), ("hb", [RH, []]), ("M", [RH, []])]), end


def check_a_until_cut(x):
    tr = x["handshake packets (t, from, to, what, to the address)"]
    assert sorted((r[1], r[2]) for r in tr if r[3] == "INIT" and r[0] == 0) == sorted(
        [("ha", "hb"), ("hb", "ha"), ("M", "ha"), ("M", "hb")]), x


REQUIRED = (
    "(a) ha starts a handshake with hb and hb with ha, each to the other's address in the roster; M starts one with each "
    "hub; no hub starts one with M. From then ha and hb hold a session and exchange HEAD on it, again every 60 seconds. "
    "(b) With no veto: at the hold's end each hub sends GET_HELD to the other on that session, each answer is whole, "
    "and each applies RH; M asks both and applies it. With the veto: ha passes it to hb at once on their session, "
    "before anyone asks, and RH is dropped at all three. (c) the hub that lost the session starts a handshake again; "
    "the GET_HELD of each goes on the new session, and RH is applied at both. Two hubs that hold no session with each "
    "other, each waiting for the other to begin: neither sends a GET_HELD at the hold's end, RH stays held at both for "
    "good while M applies it")

READINGS = [
    "The two handshakes between the hubs cross: each reaches AwaitAck before the other's CONF arrives, so neither is "
    "abandoned (K5P §5) and both complete. At each hub the other's session is Established first (its CONF, 3 ms) and its "
    "own after (its ACK, 4 ms), so each hub sends on its own; the other's is previous there and is kept, since the peer "
    "has sent nothing non-empty on a newer one (K5P draft 94, KEEP_PREVIOUS; N94 records the K5P side). K5P's own "
    "timers are not run: the run ends at 115 s, before REKEY_AFTER",
    "A HEAD is sent on each session when it becomes Established at the sender, and 60 s after the last one sent on it "
    "while it is still the session K5P §5 picks for control frames; a session that is previous at the sender carries "
    "none (K5P §5, 'Which session carries a control frame')",
    "RH is given to all three in the same instant, so what each passes on of it (§4.3, 'Passed on') is held already at "
    "the receiver and is not listed; the hold's 100 s are the base's hold for that form, a value of this record's",
    "A veto a machine takes is passed on once to every session it holds (§4.3: 'passes it on once to every session'); a "
    "hub passes it to every other hub at once; a second copy of a veto in force changes nothing",
    "In (c) hb erases every session it holds with ha (both) and, holding none, starts again at once (§8: it starts when "
    "it holds none). At ha the new session (hb's) is the newest normal session, so ha sends on it from 105.003 s",
    "The GET_HELD exchange, the answers and the counting are part KH's (heldcase.Machine and Hub): a hub counts what it "
    "holds itself as one whole answer (CHECK), and with two hubs needs the other's whole answer too",
]


def cn187():
    a, b, bv, c = run("a"), run("b"), run("b", veto=True), run("c")
    check_a(a)
    check_b(b, False)
    check_b(bv, True)
    check_c(c)
    return OrderedDict([
        ("record", "node-hubs-hold-sessions"),
        ("rows", "CN187 (control draft 129, §8 'Which machines hold a session for these frames'; §4.3; K5P draft 94 §5)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("cases", OrderedDict([("(a)", a), ("(b) no veto", b), ("(b) a veto typed at ha at 20 s", bv), ("(c)", c)])),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn187()
    with open(os.path.join(out_dir, "node-hubs-hold-sessions.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
