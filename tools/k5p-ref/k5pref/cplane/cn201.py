"""Control draft 147, row CN201: a suspended machine asks what is on hold (§7, "One door stays open"; §8's table, "GET_HELD
from behind the door"), on a clock of whole milliseconds, from the spec alone.

Hub H and member M, an approver's device; a notice against M (approved by token key tokS) is in force at both but where a
case says other. R is a held re-root of the form one token, approved by tokA. M asks H GET_HELD with a nonce; H answers
by §8.1: each held re-root (an ENTRY), HEAD, then HELD_END naming its nonce and the held re-roots; the answer is whole
when M holds every re-root it names (§4.3). Every frame is 1 ms on its way, unless a case loses it. Sessions are
Established when a case says (the handshakes that make them are not run); a session's two ends are erased each by
itself. (a) H holds R and M was never given it. Their session S1, the door at both ends, is Established at 0 s; every
frame arrives. (b) As (a), but H is given R at 10 s; H's HEAD arrives at 60 s; the next session S2 is Established at 120
s. (c) The notice is in force at H, which holds R, and M does not know; M holds a session S0 whose other end H has erased.
At 0 s M is given the notice as a file; its next session with H, S1, is Established at 2 s, and S0 is erased at M in
that instant, before H's answer comes. (d) As (a), but nothing H sends arrives except a HEAD at 60, 120 and 180 s; the
next session S2 is Established at 200 s. (e) As (a), but M restarts before 0 s. (f) As (d), but at 0 s, after its ask,
M applies a reinstate that lifts the notice (H has not); a new session S2 at 30 s, the door at H's end. (g) After
(a): at 5 s M's operator vetoes tokA, the key that approved R; H holds a session with another machine Q."""

import heapq
import json
import os
from collections import OrderedDict

from ..scenarios import door_in_takes, door_from_hub_takes

LAT = 1
RESENDS = (1000, 3000, 7000)          # §8: again 1, 2 and 4 seconds after it was first sent
CT = {"GET_HELD": 0x25, "ENTRY": 0x12, "HEAD": 0x10, "HELD_END": 0x2B, "SUSPENSION": 0x15, "OBJECTION": 0x1A}


def s_(t):
    return round(t / 1000.0, 3)


class Session:
    def __init__(self, name, a, b, est, door_at=()):
        self.name, self.ends, self.est = name, (a, b), est
        self.erased = set()
        self.door_at = set(door_at)       # the ends that are the door's (K5P §2)

    def other(self, x):
        return self.ends[1] if self.ends[0] == x else self.ends[0]

    def live_at(self, x):
        return x not in self.erased


# ------------------------------------------------------------------------------------------------------------- M
class Member:
    """M's rules, each a method of its own so a test can put a mutation in its place."""

    def __init__(self, W, in_force, restarted=False):
        self.W = W
        self.in_force = in_force           # the notice against itself in force here (on its disk)
        self.restarted = restarted
        self.holds = set()                 # re-roots it holds (held, given)
        self.vetoed = set()
        self.asks = OrderedDict()          # session -> {"nonce", "repeats": [ms], "done"}
        self.nonce = 0
        self.sent_own_notice = False       # control §7: in memory only (a restart makes the next a first time)
        self.alarm = []

    def line(self, *w):
        self.W.line("M", *w)

    def sessions(self):
        return [s for s in self.W.sessions if "M" in s.ends and s.live_at("M")]

    def hub_session(self):
        """K5P §5: the session with the hub that became Established last carries what it sends."""
        xs = [s for s in self.sessions() if s.other("M") == "H"]
        return max(xs, key=lambda s: s.est) if xs else None

    # ---- the rules
    def asks_at_in_force(self):
        """§7 (draft 147): when the notice comes into force, on the session it holds with that hub."""
        return True

    def asks_on_each_session(self):
        """§7 (draft 147): once on each later session with a hub while the notice is in force (the first after a restart
        is one: the notice is on the disk)."""
        return True

    def asks_at_head(self, s):
        """§8's table: after the repeats the next trigger is the next session, never a HEAD."""
        return False

    def new_ask_ends_older(self):
        """§7: a new session starts a new ask, and the older one's repeats are over."""
        return True

    def ask_before_notice(self):
        """§7: it asks before it gives the hub the notice against itself."""
        return True

    def asks_end_with_the_suspension(self):
        return True

    def new_nonce(self):
        self.nonce += 1
        return self.nonce

    # ---- the ask
    def ask(self, s, why):
        if self.new_ask_ends_older():
            for other in self.asks.values():
                other["repeats"] = []
        n = self.new_nonce()
        self.asks[s.name] = {"nonce": n, "repeats": [self.W.t + d for d in RESENDS], "done": False}
        self.send(s, "GET_HELD", n, why)

    def send(self, s, what, arg, why=""):
        if "M" in s.door_at or self.in_force:
            if what != "GET_ENTRIES" and not door_in_takes(CT[what], b""):
                self.line("refuses to send", what, "on", s.name, "(its end of the door does not send it)")
                return
        self.W.send("M", s, what, arg, why)

    def give_notice(self, s):
        """§7: the notice against itself, last of the notices it gives on a session; the first time it sends it to a
        hub it starts a handshake with that hub at once."""
        self.send(s, "SUSPENSION", "the notice against M")
        if not self.sent_own_notice:
            self.sent_own_notice = True
            self.W.handshakes.append([s_(self.W.t), "the first time it sends the notice against itself to H (§7)"])
            self.line("starts a handshake with H at once: the first time it sends the notice against itself to H")

    def notice_comes_into_force(self, came_on=None):
        self.in_force = True
        self.line("the notice against itself is in force here")
        s = self.hub_session()
        if s is None:
            return
        if self.ask_before_notice():
            if self.asks_at_in_force():
                self.ask(s, "the notice comes into force (§7)")
            if s is not came_on:
                self.give_notice(s)
        else:
            if s is not came_on:
                self.give_notice(s)
            if self.asks_at_in_force():
                self.ask(s, "the notice comes into force (§7)")

    def on_session(self, s):
        if not self.in_force or s.other("M") != "H":
            return
        if self.ask_before_notice():
            if self.asks_on_each_session():
                self.ask(s, "a later session while the notice is in force (§7)")
            self.give_notice(s)
        else:
            self.give_notice(s)
            if self.asks_on_each_session():
                self.ask(s, "a later session while the notice is in force (§7)")

    def reinstate(self):
        self.in_force = False
        self.line("applies a reinstate that lifts the notice: the notice ends here")
        for s in self.sessions():                       # K5P §2: every session with a hub erased, a handshake at once
            if s.other("M") == "H":
                s.erased.add("M")
                self.line("erases", s.name, "(K5P §2: the suspension has ended here)")
        self.W.handshakes.append([s_(self.W.t), "the suspension has ended here (K5P §2)"])
        if self.asks_end_with_the_suspension():
            for a in self.asks.values():
                a["repeats"] = []

    def veto(self, key):
        """§4.3: a veto goes to every session and every new one; from behind the door, to the hubs through it."""
        self.vetoed.add(key)
        self.line("its operator vetoes", key)
        for s in self.sessions():
            self.send(s, "OBJECTION", ("veto", key))

    # ---- what arrives
    def receive(self, s, what, arg):
        if not s.live_at("M"):
            self.line(what, "on", s.name, ": erased here: dropped")
            return
        if self.in_force and not door_from_hub_takes(CT[what], b""):
            self.line("drops", what, "on", s.name, "(its end of the door does not take it)")
            return
        if what == "ENTRY":
            if arg not in self.holds:
                self.holds.add(arg)
                self.line("holds", arg, "(a held re-root, one token, approved by tokA)")
                if self.in_force:
                    self.alarm.append([s_(self.W.t), "suspended by tokS", "held: " + arg, "the veto offered"])
                    self.line("ALARM: suspended by tokS; held re-root", arg, "(approved by tokA); the veto offered")
        elif what == "HEAD":
            if self.asks_at_head(s) and self.in_force:
                self.ask(s, "a HEAD")
        elif what == "HELD_END":
            nonce, held = arg
            a = self.asks.get(s.name)
            if a is not None and a["nonce"] == nonce and all(r in self.holds for r in held):
                a["done"], a["repeats"] = True, []
                self.W.whole.append([s_(self.W.t), s.name, nonce])
                self.line("the answer to its ask", nonce, "on", s.name, "is whole")

    def repeat_on(self, s):
        """§8's table: the repeats are for each session by itself, on that session."""
        return s

    def tick(self):
        for name, a in self.asks.items():
            s = self.repeat_on(self.W.by_name[name])
            if a["repeats"] and self.W.t >= a["repeats"][0]:
                a["repeats"].pop(0)
                if s is None or not s.live_at("M"):
                    continue
                a["nonce"] = self.new_nonce()
                self.send(s, "GET_HELD", a["nonce"], "§8's repeat")


# ------------------------------------------------------------------------------------------------------------- H
class Hub:
    def __init__(self, W, holds_r, suspends):
        self.W = W
        self.held = ["R"] if holds_r else []
        self.suspends = suspends
        self.vetoed = set()

    def line(self, *w):
        self.W.line("H", *w)

    def announces_new_reroot(self):
        """§7 (draft 147): a re-root a hub is given while such a session is up is not announced on it."""
        return False

    def new_session(self, s):
        """§8.2: its HEAD to each new session; §7: on the door, the notice in force against that machine (given to every
        new session)."""
        if s.other("H") != "M":
            return
        self.W.send("H", s, "HEAD", "the hub's head")
        if self.suspends:
            self.W.send("H", s, "SUSPENSION", "the notice against M")

    def given(self, r):
        self.held.append(r)
        self.line("is given", r, "(held)")
        if self.announces_new_reroot():
            for s in self.W.sessions:
                if "H" in s.ends and s.live_at("H") and s.other("H") == "M":
                    self.W.send("H", s, "ENTRY", r)

    def receive(self, s, what, arg):
        if not s.live_at("H"):
            self.line(what, "on", s.name, ": no session here (its end is erased): lost")
            self.W.lost.append([s_(self.W.t), s.name, what])
            return
        if "H" in s.door_at and not door_in_takes(CT[what], b""):
            self.line("drops", what, "on the door", s.name)
            return
        if what == "GET_HELD":
            for r in self.held:
                self.W.send("H", s, "ENTRY", r)
            self.W.send("H", s, "HEAD", "the hub's head")
            self.W.send("H", s, "HELD_END", (arg, list(self.held)))
        elif what == "SUSPENSION":
            self.line("the notice against M:", "a repeat, dropped" if self.suspends else "acted on")
        elif what == "OBJECTION":
            _v, key = arg
            if key in self.vetoed:
                return
            self.vetoed.add(key)
            if "R" in self.held and key == "tokA":
                self.held.remove("R")
                self.W.dropped_at_h.append([s_(self.W.t), "R"])
                self.line("drops R: its key tokA is vetoed")
            for o in self.W.sessions:                  # §8.2: passed on to every session but the one it came on
                if "H" in o.ends and o.live_at("H") and o is not s:
                    self.W.send("H", o, "OBJECTION", arg)


class Other:
    def __init__(self, W):
        self.W, self.got = W, []

    def receive(self, s, what, arg):
        self.got.append([s_(self.W.t), s.name, what, arg[1] if what == "OBJECTION" else arg])


# ------------------------------------------------------------------------------------------------------------- the world
class World:
    def __init__(self, member=Member, **case):
        self.t, self.q, self.seq = 0, [], 0
        self.lines, self.sends, self.lost, self.whole, self.handshakes, self.dropped_at_h = [], [], [], [], [], []
        self.sessions, self.by_name = [], {}
        self.arrives = case.get("arrives", lambda frm, what, t: True)
        self.M = member(self, case.get("m_in_force", True), case.get("restarted", False))
        self.H = Hub(self, case.get("h_holds_r", True), case.get("h_suspends", True))
        self.Q = Other(self)
        self.nodes = {"M": self.M, "H": self.H, "Q": self.Q}

    def at(self, t, fn):
        heapq.heappush(self.q, (t, self.seq, fn))
        self.seq += 1

    def line(self, who, *w):
        self.lines.append([s_(self.t), who] + [str(x) for x in w if str(x)])

    def session(self, name, a, b, door_at=()):
        s = Session(name, a, b, self.t, door_at)
        if "M" in door_at:
            # K5P §5 (draft 109): one control-only slot; the session a newer one replaces there is erased at once
            for o in self.sessions:
                if "M" in o.ends and "M" in o.door_at and o.live_at("M"):
                    o.erased.add("M")
                    self.line("M", "erases", o.name, "(K5P §5: %s takes its place in the control-only slot)" % name)
        self.sessions.append(s)
        self.by_name[name] = s
        self.line(a, "and", b, ": session", name, "Established", "(the door at %s)" % ", ".join(sorted(door_at))
                  if door_at else "")
        if "H" in s.ends:
            self.H.new_session(s)
        return s

    def send(self, frm, s, what, arg, why=""):
        to = s.other(frm)
        self.sends.append([s_(self.t), frm, s.name, what] + ([arg] if what == "GET_HELD" else []))
        self.line(frm, "sends", what, "on", s.name, ("(%s)" % why) if why else "")
        if not self.arrives(frm, what, self.t):
            self.line(frm, what, "on", s.name, ": lost (the case)")
            self.lost.append([s_(self.t), s.name, what])
            return
        self.at(self.t + LAT, lambda: self.nodes[to].receive(s, what, arg))

    def run(self, until, script):
        for t, fn in script:
            self.at(t, fn)
        for t in range(0, until + 1):
            self.t = t
            while self.q and self.q[0][0] <= t:
                _t, _s, fn = heapq.heappop(self.q)
                fn()
            self.M.tick()
        M = self.M
        return OrderedDict([
            ("M's GET_HELD (s, session, nonce)", [[x[0], x[2], x[4]] for x in self.sends
                                                  if x[1] == "M" and x[3] == "GET_HELD"]),
            ("what M sent (s, session, frame)", [x[:1] + x[2:4] for x in self.sends if x[1] == "M"]),
            ("what H sent (s, session, frame)", [x[:1] + x[2:4] for x in self.sends if x[1] == "H"]),
            ("lost (s, session, frame)", self.lost),
            ("answers whole at M (s, session, nonce)", self.whole),
            ("M holds at the end", sorted(M.holds)),
            ("M's alarm", M.alarm),
            ("handshakes M started (s, why)", self.handshakes),
            ("H holds at the end", list(self.H.held)),
            ("H dropped (s, re-root)", self.dropped_at_h),
            ("Q was sent (s, session, frame, what)", self.Q.got),
            ("lines (s, who, what)", self.lines),
        ])


def run(case, member=Member):
    if case in ("a", "e", "g"):
        W = World(member, restarted=case == "e")
        if case == "e":
            W.M.line("restarted before 0 s: the notice in force is on its disk; what it held in memory is gone")
        script = [(0, lambda: W.M.on_session(W.session("S1", "M", "H", ("M", "H"))))]
        if case == "g":
            script.append((0, lambda: W.session("HQ", "H", "Q")))
            script.append((5000, lambda: W.M.veto("tokA")))
        return W.run(10000, script)
    if case == "b":
        W = World(member, h_holds_r=False)
        return W.run(130000, [(0, lambda: W.M.on_session(W.session("S1", "M", "H", ("M", "H")))),
                              (10000, lambda: W.H.given("R")),
                              (60000, lambda: W.send("H", W.by_name["S1"], "HEAD", "the hub's head")),
                              (120000, lambda: W.M.on_session(W.session("S2", "M", "H", ("M", "H"))))])
    if case == "c":
        W = World(member, m_in_force=False)
        s0 = Session("S0", "M", "H", -1000)              # made before 0 s; H erased its end when the notice came in force
        W.sessions.append(s0)
        W.by_name["S0"] = s0
        s0.erased.add("H")
        W.line("H", "its end of S0 was erased when the notice came into force here")

        def at2():
            s1 = W.session("S1", "M", "H", ("M", "H"))
            s0.erased.add("M")
            W.line("M", "S0 erased here")
            W.M.on_session(s1)
        return W.run(10000, [(0, lambda: W.M.notice_comes_into_force()), (2000, at2)])
    if case in ("d", "f"):
        W = World(member, arrives=lambda frm, what, t: frm != "H" or (what == "HEAD" and t in (60000, 120000, 180000)))
        script = [(0, lambda: W.M.on_session(W.session("S1", "M", "H", ("M", "H"))))]
        if case == "d":
            for t in (60000, 120000, 180000):
                script.append((t, (lambda: W.send("H", W.by_name["S1"], "HEAD", "the hub's head"))))
            script.append((200000, lambda: W.M.on_session(W.session("S2", "M", "H", ("M", "H")))))
            return W.run(220000, script)
        script.append((0, lambda: W.M.reinstate()))
        script.append((30000, lambda: W.M.on_session(W.session("S2", "M", "H", ("H",)))))
        return W.run(40000, script)
    raise ValueError(case)


def asks(x):
    return x["M's GET_HELD (s, session, nonce)"]


def check(x, case):
    a = asks(x)
    if case in ("a", "e"):
        assert a == [[0.0, "S1", 1]], a
        assert x["M holds at the end"] == ["R"] and x["M's alarm"], x
        assert x["answers whole at M (s, session, nonce)"] == [[0.002, "S1", 1]], x
        sent = [f[2] for f in x["what M sent (s, session, frame)"] if f[0] == 0.0]
        assert sent == ["GET_HELD", "SUSPENSION"], sent
    elif case == "b":
        assert [r[:2] for r in a] == [[0.0, "S1"], [120.0, "S2"]] and a[0][2] != a[1][2], a
        assert x["answers whole at M (s, session, nonce)"][:1] == [[0.002, "S1", 1]], x
        assert x["M holds at the end"] == ["R"] and x["M's alarm"][:1] and x["M's alarm"][0][0] == 120.002, x
    elif case == "c":
        assert [r[:2] for r in a] == [[0.0, "S0"], [1.0, "S0"], [2.0, "S1"]], a
        first = [f[2] for f in x["what M sent (s, session, frame)"] if f[0] == 0.0]
        assert first == ["GET_HELD", "SUSPENSION"], first                 # the ask before M's own notice
        assert [l[:3] for l in x["lost (s, session, frame)"] if l[2] == "GET_HELD"] == [[0.001, "S0", "GET_HELD"],
                                                                                         [1.001, "S0", "GET_HELD"]], x
        assert x["M holds at the end"] == ["R"], x
    elif case == "d":
        assert [r[:2] for r in a] == [[t, s] for s, ts in (("S1", (0.0, 1.0, 3.0, 7.0)), ("S2", (200.0, 201.0, 203.0,
                                                                                            207.0))) for t in ts], a
        assert len({r[2] for r in a}) == len(a), a                       # no nonce twice
    elif case == "f":
        assert a == [[0.0, "S1", 1]], a
    elif case == "g":
        assert a == [[0.0, "S1", 1]], a
        assert [f for f in x["what M sent (s, session, frame)"] if f[2] == "OBJECTION"] == [[5.0, "S1", "OBJECTION"]], x
        assert x["H dropped (s, re-root)"] == [[5.001, "R"]] and x["H holds at the end"] == [], x
        assert x["Q was sent (s, session, frame, what)"] == [[5.002, "HQ", "OBJECTION", "tokA"]], x


REQUIRED = ("(a) one GET_HELD at 0 s; M holds R, with the alarm; no other ask on that session. (b) one ask at 0 s, "
            "answered with nothing on hold; none at 60 s; one at 120 s with another nonce, and M holds R. (c) asks at 0 "
            "s, before M's own notice goes, and at 1 s, both lost; one at 2 s on the new session, none for the older "
            "one's end; M holds R; none after. (d) asks at 0, 1, 3 and 7 s, none at the HEADs; then at 200, 201, 203 and "
            "207 s; no nonce twice. (e) as (a). (f) one ask at 0 s and none after it. (g) the veto goes to H through the "
            "door; H drops R and passes the veto to Q")

READINGS = [
    "CN201's world: names, not bytes; the door's frame rules are scenarios.door_in_takes and door_from_hub_takes (K5P "
    "§2), the same as on the K5P machine; a session is the case's, and a handshake that §7 has M start (the first time "
    "it sends the notice against itself to H; in (f) the one the end of the suspension starts) is recorded and not run: "
    "the case names every session there is (the row says so, control draft 147)",
    "a session made while the notice is in force is control-only at M, and a newer one takes the older one's place in "
    "the slot, which is erased at M at that instant (K5P §5, draft 109): S1 at 120 s in (b) and at 200 s in (d)",
    "H's answer is §8.1's: an ENTRY for each held re-root, HEAD, then HELD_END naming the nonce and the held re-roots; "
    "the answer is whole when M holds each re-root it names (§4.3)",
    "on a session made while the notice is in force M asks first and then gives the notice against itself (§7: it asks "
    "before it gives the hub the notice; on a new session that notice goes last); a repeat has a new nonce (§8's table)",
    "(c): the file's notice came on no session, so M passes it on to its session with H, after its ask; the older "
    "session is erased at M at 2 s, in the instant S1 is Established, and its repeats ended there (the new ask's rule)",
    "(e): a restart keeps the notice (on the disk) and forgets what M sent before; the session of 0 s is the first after "
    "it, so M asks on it as in (a)",
    "(f): the reinstate is applied at 0 s after the ask, in the same millisecond; it ends the ask's repeats, and S2 at "
    "30 s is a session of a machine no longer suspended",
    "on each new session with M, H sends its HEAD (§8.2) and, at its end of the door, the notice in force against M "
    "(§7); M drops that notice as a repeat. H's HEAD every 60 seconds (§4.1) is not run: each case names the HEADs that "
    "matter",
    "(g): the veto goes on every session M holds (§4.3), here S1, the door; H takes it there (the door takes OBJECTION), "
    "drops R (one token, tokA's) and passes the veto on to every session but the one it came on",
]


def cn201(member=Member):
    cases = OrderedDict()
    for k in "abcdefg":
        x = run(k, member)
        check(x, k)
        cases["(%s)" % k] = x
    return OrderedDict([("record", "node-asks-behind-the-door"),
                        ("rows", "CN201 (control draft 147, §7 and §8's table: GET_HELD from behind the door)"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS), ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn201()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
