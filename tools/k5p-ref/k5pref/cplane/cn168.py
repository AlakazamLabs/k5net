"""Control draft 100, row CN168: back through the door (§7, "Back through the door"), on a clock, as a node record.

A hub and a member M; a notice against M is in force at both; M holds head H0 and a session with the hub made at 0 s,
the door at both ends. Readings: a handshake takes no time (the session is Established at both ends at the instant it
starts); each session's HEAD frames follow §4.1 rule 1 (one at Established, then every 60 s of that session's own,
from the hub; M's own HEADs are not shown, the hub reads none of them here); M renews its current session with the hub
REKEY_AFTER (120 s) after it became Established (K5P §5); the hub sends its HEAD rounds on its newest session with M;
the back-off holds nothing here (no handshake gives up); GET_ENTRIES is sent again by §8's rule at 1, 3 and 7 s. Control
draft 104: M gives the notice against itself on each new session while it holds it in force, and the first time it
sends it to the hub (on the session of 0 s) it handshakes with the hub at once; a newer door replaces an older one in
its slot at each end (K5P §5); M's first GET_ENTRIES of an ask goes the moment M decides it (a handshake it starts at
that instant replaces nothing before it)."""

import json
import os
from collections import OrderedDict

REKEY_AFTER, HEAD_EVERY = 120, 60
RESENDS = (1, 3, 7)


class Session:
    def __init__(self, sid, t, hub_end, m_end):
        self.sid, self.est = sid, t
        self.hub_end, self.m_end = hub_end, m_end          # "door" or "normal"
        self.hub_live = self.m_live = True
        self.asked = False
        self.next_head = t + HEAD_EVERY


class World:
    """M's rules (1 and 2) and the hub's (rule 3), with switches the mutations turn."""
    ASK_WHERE_NAMED = False         # mutation: ask on the session the first-time HEAD came on
    HANDSHAKE_ON_FIRST = True       # mutation: no handshake when a head is first named
    HUB_DOOR_ANSWERS = False        # mutation: the hub's door answers GET_ENTRIES
    LAST_HEAD = True                # mutation: no HEAD before the hub erases the door
    ASKS = 1 + len(RESENDS)         # mutation: a fifth ask
    ONCE_PER_SESSION = True         # mutation: an ask on every HEAD naming it
    OWN_NOTICE_HANDSHAKE = True     # mutation (control draft 104): no handshake after its own notice

    def __init__(self, lost=None):
        self.t = 0
        self.log = []
        self.lost = lost or (lambda t, frm, what: False)
        self.hub_head, self.hub_suspends, self.hub_entries = "H0", True, []
        self.m_holds, self.m_suspended = "H0", True
        self.remembered, self.named_on = None, None
        self.sessions = []
        self.handshakes = []                            # (t, why)
        self.asks = []                                  # (t, sid, n)
        self.hub_drops = 0
        self.notices = []                               # (t, sid, at the hub): M's notice given to each new session
        self.told_hub = False                           # control draft 104: M has sent the hub its own notice (memory)
        self.timers = []                                # (t, seq, fn)
        self.seq = 0
        self.new_session("the session of 0 s")

    # ---------------------------------------------------------------- the clock
    def at(self, t, fn):
        self.seq += 1
        self.timers.append((t, self.seq, fn))

    def run(self, until):
        while True:
            due = sorted(x for x in self.timers if x[0] <= until)
            heads = [(s.next_head, s) for s in self.hub_sessions()]
            nxt = min([x[0] for x in due] + [h for h, _s in heads if h <= until], default=None)
            if nxt is None:
                return
            self.t = nxt
            for x in [x for x in due if x[0] == nxt]:
                self.timers.remove(x)
                x[2]()
            for s in self.hub_sessions():
                if s.next_head == nxt:
                    self.hub_send_head(s, "its 60-second round")

    def emit(self, *w):
        self.log.append("%5d %s" % (self.t, " ".join(str(x) for x in w)))

    # ---------------------------------------------------------------- sessions and handshakes
    def hub_sessions(self):
        live = [s for s in self.sessions if s.hub_live]
        return live[-1:]                                # its HEAD rounds go on its newest session with M

    def m_current(self):
        live = [s for s in self.sessions if s.m_live]
        return live[-1] if live else None

    def new_session(self, why):
        s = Session(len(self.sessions) + 1, self.t, "door" if self.hub_suspends else "normal",
                    "door" if self.m_suspended else "normal")
        for x in self.sessions:
            # K5P §5: a newer control-only session (the door) replaces an older one in its own slot, at each end
            if x.hub_live and x.hub_end == "door" and s.hub_end == "door":
                x.hub_live = False
                self.emit("HUB: %d replaces %d in its slot (K5P §5)" % (s.sid, x.sid))
            if x.m_live and x.m_end == "door" and s.m_end == "door":
                x.m_live = False
                self.emit("M: %d replaces %d in its slot (K5P §5)" % (s.sid, x.sid))
        self.sessions.append(s)
        self.emit("SESSION %d (%s): the hub's end %s, M's end %s" % (s.sid, why, s.hub_end, s.m_end))
        self.at(self.t + REKEY_AFTER, lambda: self.rekey(s))
        if s.hub_end == "door":
            self.emit("HUB > M on %d: SUSPENSION (the notice against M)" % s.sid)
        self.hub_send_head(s, "Established")
        if self.m_suspended:
            self.m_gives_notice(s)
        return s

    def m_gives_notice(self, s):
        """Control draft 104 (§7): every notice M holds in force goes to each new session; the first time M sends the
        hub the notice against itself it starts a handshake with it at once (once, in memory)."""
        self.emit("M > HUB on %d: SUSPENSION (the notice against M, given to a new session)" % s.sid)
        at_hub = "dropped as a repeat" if self.hub_suspends else "refused: the hub holds it lifted (§3.6)"
        self.notices.append((self.t, s.sid, at_hub))
        self.emit("HUB: the notice on %d %s" % (s.sid, at_hub))
        if not self.told_hub:
            self.told_hub = True
            if self.OWN_NOTICE_HANDSHAKE:
                self.handshake("draft 104: its own notice first sent to the hub")

    def handshake(self, why):
        self.handshakes.append((self.t, why))
        self.emit("M HANDSHAKE (%s)" % why)
        self.new_session(why)

    def rekey(self, s):
        if s.m_live and s is self.m_current():
            self.handshake("REKEY_AFTER")

    # ---------------------------------------------------------------- the hub
    def hub_send_head(self, s, why):
        s.next_head = self.t + HEAD_EVERY
        if self.lost(self.t, "hub", "HEAD"):
            self.emit("HUB > M on %d: HEAD %s (%s) LOST" % (s.sid, self.hub_head, why))
            return
        self.emit("HUB > M on %d: HEAD %s (%s)" % (s.sid, self.hub_head, why))
        head = self.hub_head
        self.at(self.t, lambda: s.m_live and self.m_head(s, head))     # M takes it after the hub's own work then

    def hub_applies(self, entry, head, ends_suspension):
        self.hub_head = head
        self.hub_entries.append(entry)
        self.emit("HUB applies %s: head %s" % (entry, head))
        if ends_suspension:
            self.hub_suspends = False
            for s in [s for s in self.sessions if s.hub_live and s.hub_end == "door"]:
                if self.LAST_HEAD:
                    self.hub_send_head(s, "rule 3: the suspension ended")
                s.hub_live = False
                self.emit("HUB erases its end of %d (rule 3)" % s.sid)

    def hub_get_entries(self, s, n):
        if not s.hub_live:
            self.emit("HUB: GET_ENTRIES on %d: no session" % s.sid)
            return
        if s.hub_end == "door" and not self.HUB_DOOR_ANSWERS:
            self.hub_drops += 1
            self.emit("HUB drops GET_ENTRIES on the door %d (counted: %d)" % (s.sid, self.hub_drops))
            return
        ent = self.hub_entries[-1] if self.hub_entries else None
        self.emit("HUB > M on %d: ENTRY %s" % (s.sid, ent))
        self.m_entry(s, ent)

    # ---------------------------------------------------------------- M (rules 1 and 2)
    def m_head(self, s, head):
        if head == self.m_holds:
            return
        if head != self.remembered:
            self.remembered, self.named_on = head, s.sid
            self.emit("M remembers %s for the hub (a first time, on %d)" % (head, s.sid))
            if self.ASK_WHERE_NAMED:
                self.m_ask(s)
            if self.HANDSHAKE_ON_FIRST:
                self.handshake("rule 2: a head first named")
            return
        if s.sid > self.named_on and (not s.asked or not self.ONCE_PER_SESSION):
            self.m_ask(s)

    def m_ask(self, s):
        s.asked = True
        times = [self.t] + [self.t + d for d in RESENDS]
        times += [self.t + RESENDS[-1] + 8 * k for k in range(1, 1 + self.ASKS - len(times))]
        for n, at in enumerate(times[:self.ASKS]):
            if n == 0:
                self.m_send_ask(s, 0)       # the first goes the moment it is decided, before any handshake then
            else:
                self.at(at, lambda n=n: self.m_send_ask(s, n))

    def m_send_ask(self, s, n):
        if not s.m_live or self.m_holds == self.remembered or not self.m_suspended:
            return
        self.asks.append((self.t, s.sid, n))
        self.emit("M > HUB on %d: GET_ENTRIES (%s)" % (s.sid, "first" if n == 0 else "again, %d" % n))
        if self.lost(self.t, "M", "GET_ENTRIES"):
            self.emit("LOST")
            return
        self.hub_get_entries(s, n)

    def m_entry(self, s, ent):
        if ent != "the reinstate":
            return
        self.m_holds, self.m_suspended = self.hub_head, False
        self.emit("M applies the reinstate: holds %s; the notice is ended (rule 1)" % self.m_holds)
        for x in self.sessions:
            if x.m_live:
                x.m_live = False
                self.emit("M erases %d" % x.sid)
        self.handshake("rule 1 / K5P §2: the suspension ended at M")


def summary(W):
    return OrderedDict([
        ("handshakes by M (t, why)", [list(x) for x in W.handshakes]),
        ("sessions (id, made at, the hub's end, M's end)", [[s.sid, s.est, s.hub_end, s.m_end] for s in W.sessions]),
        ("GET_ENTRIES sent (t, on session, n)", [list(x) for x in W.asks]),
        ("dropped and counted at the hub", W.hub_drops),
        ("notices M gave on new sessions (t, on session, at the hub)", [list(x) for x in W.notices]),
        ("M at the end (holds, suspended)", [W.m_holds, W.m_suspended]),
        ("log", W.log),
    ])


def case_a(lost=None, until=60):
    W = World(lost)
    W.at(30, lambda: W.hub_applies("the reinstate", "H1", True))
    W.run(until)
    return W


def check_a(W):
    s = W.sessions
    assert "HUB > M on 2: HEAD H1 (rule 3: the suspension ended)" in [l[6:] for l in W.log if l.startswith("   30")], W.log
    assert W.handshakes[0] == (0, "draft 104: its own notice first sent to the hub") and [list(x)[:1] for x in W.handshakes[1:]] == [[30], [30]], W.handshakes
    assert [(x.hub_end, x.m_end) for x in s] == [("door", "door"), ("door", "door"), ("normal", "door"),
                                                 ("normal", "normal")], W.log
    assert [x[:2] for x in W.asks] == [(30, 3)] and W.hub_drops == 0, W.asks
    assert W.notices == [(0, 1, "dropped as a repeat"), (0, 2, "dropped as a repeat"),
                         (30, 3, "refused: the hub holds it lifted (§3.6)")], W.notices
    assert W.m_holds == "H1" and not W.m_suspended and not s[2].m_live, W.log
    return W


def case_b():
    W = case_a(lost=lambda t, frm, what: frm == "hub" and t == 30, until=140)
    s = W.sessions
    assert [(t, why) for t, why in W.handshakes] == [(0, "draft 104: its own notice first sent to the hub"), (120, "REKEY_AFTER"),
                                                     (120, "rule 2: a head first named"),
                                                     (120, "rule 1 / K5P §2: the suspension ended at M")], W.handshakes
    assert [x[:2] for x in W.asks] == [(120, 4)], W.asks
    assert [(x.hub_end, x.m_end) for x in s][2:] == [("normal", "door"), ("normal", "door"), ("normal", "normal")], W.log
    assert [x[2] for x in W.notices] == ["dropped as a repeat"] * 2 + ["refused: the hub holds it lifted (§3.6)"] * 2, W.notices
    assert not W.m_suspended, W.log
    return W


def case_c(change=True):
    W = World()
    if change:
        W.at(30, lambda: W.hub_applies("an entry that adds another machine", "H1", False))
    W.run(320)
    return W


def check_c(W):
    assert [(t, why) for t, why in W.handshakes] == [(0, "draft 104: its own notice first sent to the hub"), (60, "rule 2: a head first named"),
                                                     (180, "REKEY_AFTER"), (300, "REKEY_AFTER")], W.handshakes
    want = [(t0 + d, sid) for t0, sid in ((60, 3), (180, 4), (300, 5)) for d in (0, 1, 3, 7)]
    assert W.notices == [(t, sid, "dropped as a repeat") for t, sid in ((0, 1), (0, 2), (60, 3), (180, 4), (300, 5))], \
        W.notices
    assert [x[:2] for x in W.asks] == want and W.hub_drops == 12, (W.asks, W.hub_drops)
    assert W.m_suspended and all(s.hub_end == "door" and s.m_end == "door" for s in W.sessions), W.log
    return W


def check_c2(W):
    assert [(t, why) for t, why in W.handshakes] == [(0, "draft 104: its own notice first sent to the hub"), (120, "REKEY_AFTER"), (240, "REKEY_AFTER")], \
        W.handshakes
    assert W.asks == [] and W.hub_drops == 0, W.asks
    return W


def cn168():
    a, b = check_a(case_a()), case_b()
    c, c2 = check_c(case_c()), check_c2(case_c(change=False))
    return OrderedDict([
        ("record", "node-door-back"), ("rows", "CN168 (control draft 100, §7 \"Back through the door\"; K5P draft 72; "
                                               "control draft 104: notices behind the door)"),
        ("what", "a hub and a member M; a notice against M in force at both; M holds H0 and a session with the hub made "
                 "at 0 s, the door at both ends. (a) at 30 s the hub applies a reinstate listing the notice (head H1); its "
                 "HEAD of that instant reaches M. (b) the same, that HEAD lost. (c) at 30 s the hub applies an entry that "
                 "adds another machine (head H1); and a second run in which the hub's head never changes"),
        ("required", "(draft 104) M gives the notice against itself on each new session: the hub drops it as a repeat "
                     "while it holds it in force, and refuses it once it holds it lifted; the first time, on the session "
                     "of 0 s, M handshakes with the hub at once (the session of 0 s is replaced in its slot at both ends), "
                     "and never again for that reason. "
                     "(a) the hub sends HEAD H1 on the session and erases it; M remembers H1, asks nothing there, "
                     "handshakes at 30 s; normal at the hub, the door at M; the HEAD there names H1; M asks once, is "
                     "answered with the reinstate, applies it, erases that session and handshakes at once: normal at both. "
                     "(b) nothing until M's own handshake at 120 s; HEAD H1 there is a first time: no ask, a handshake at "
                     "once; it asks on the session that makes, and from there as (a). (c) HEAD H1 at 60 s: a handshake at "
                     "60 s, no ask on the old session; on the new one the notice and HEAD; GET_ENTRIES at 0, 1, 3 and 7 s, "
                     "each dropped and counted, no fifth; the renewals at 180 and 300 s the same four, no other handshake; "
                     "M stays suspended. Second run: no GET_ENTRIES, no handshake but the renewals"),
        ("readings", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("(a)", summary(a)), ("(b) the hub's HEAD at 30 s lost", summary(b)), ("(c)", summary(c)),
        ("(c) the hub's head never changes", summary(c2)),
    ])


def main(out_dir):
    rec = cn168()
    with open(os.path.join(out_dir, "node-door-back.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
