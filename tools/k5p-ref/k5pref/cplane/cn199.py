"""Control draft 140 and K5P draft 102, row CN199: the machine an entry removes is sent it first (§2.4; §7; K5P §2).

A world of machines with their heads, sessions with two ends each erased by itself, and frames 1 ms on their way: an
entry travels as ENTRY (it names its prev), then a HEAD naming it. Hubs H1 and H2, members M and Q, and the signer's
machine S; M holds a normal session with H1, with H2 and with Q. Every head is E5 unless a case says otherwise. (a) E6
removes M (0x02); at 0 s H1, H2 and Q accept it (in that order). (b) As (a), but M's head is E4 (the frame that carried E5
to it was lost); at 8 s E5 and E6 are given to M from a file (control draft 141 for its first ask). (c) As (a), but the machine removed is a hub G, which holds
a session with H1, with Q and with S, and those three accept E6. (d) As (a), but E6 is a 0x04 that replaces M's device key
by its next key D' (CN196 (a)). (e) As (a), but M is suspended: the notice is in force at the hubs, at Q and at M, and M's
only sessions are the door's, one with each hub; H1, H2 and Q accept E6. (f) A network with one hub H, which holds a
session with M, with Q and with S; every head is E5. E6 is a 0x04 that replaces H's device key by its next key; S
co-signs it and so accepts it first, at 0 s. Each run goes to 2 s, (b) to 9 s. Case (e) also runs on the K5P clock (k5pref.clock):
a hub and its suspended member's door, every packet 1 ms on its way."""

import json
import os
from collections import OrderedDict

from .. import clock as CK
from .. import handgiven as HG
from .. import vectors as V
from ..scenarios import HEAD as HEAD_CT

LAT = 0.001
ENTRY_CT = 0x12


class Session:
    def __init__(self, a, b, kind="normal"):
        self.ends, self.kind = (a, b), kind
        self.erased = set()

    def other(self, x):
        return self.ends[1] if self.ends[0] == x else self.ends[0]

    def name(self):
        return "%s-%s" % self.ends


class Node:
    """A machine's rules here, each a method of its own so a test can put a mutation in its place."""

    def __init__(self, W, name, head, chain):
        self.W, self.name, self.head = W, name, head
        self.chain = list(chain)
        self.pid = name
        self.removed = False
        self.next_key = None
        self.behind, self.asked = False, set()      # §8.2: Synced or Behind, and whom it has asked since (in memory)
        self.shown = None                           # the highest entry a HEAD has shown it (§8.2, in memory)
        self.kept = OrderedDict()                   # §4.1 step 3: entries a walk keeps, each with the session it came on

    def line(self, *w):
        self.W.line(self.name, *w)

    def sessions(self):
        return [s for s in self.W.sessions if self.name in s.ends and self.name not in s.erased]

    # ---- the rules
    def sends_first(self):
        """Control §2.4 (draft 140): the entry and a HEAD go to the machine it takes out, before the erase."""
        return True

    def asks_for_what_it_lacks(self):
        """§8.2: a HEAD above its own head: it asks for the entries above it."""
        return True

    def walks_at_entry(self):
        """Control draft 141 (§8.2's Synced row, §4.1 step 3): an ENTRY above its head whose prev it does not hold is
        kept, and that prev is asked of its sender by name: a step of a walk back."""
        return True

    def walk_step_resent(self):
        """§8's walk row: a step is asked once and never sent again."""
        return False

    def holds(self, e):
        return e in self.chain or e in self.kept

    def ask_whom(self, frm):
        """Control §8.2's rows: Synced, at a HEAD showing a higher epoch: that sender and every hub;
        Behind, at a HEAD from a sender it has not asked since it became Behind: that sender; else no one."""
        if not self.behind:                     # every hub: every hub it holds a session with
            held = {x.other(self.name) for x in self.sessions()}
            return [frm] + [h for h in self.W.hubs if h != frm and h in held]
        return [] if frm in self.asked else [frm]

    # ---- frames
    def take(self, s, kind, entry):
        frm = s.other(self.name)
        if kind == "ENTRY":
            if self.removed:
                return
            if self.holds(entry):
                self.line("%s (a copy on %s): an entry it holds: dropped (§8.2)" % (entry, s.name()))
                return
            prev = self.W.entries[entry][0]
            if prev != self.head and not self.holds(prev):
                self.kept[entry] = s
                self.line("%s (a copy on %s) is above its head %s and its prev %s is not held: kept; it asks %s for %s "
                          "by name (§4.1 step 3, §8.2's %s row)" % (entry, s.name(), self.head, prev, frm, prev,
                                                                     "Behind" if self.behind else "Synced")
                          if self.walks_at_entry() else
                          "%s (a copy on %s) is above its head %s and its prev %s is not held: kept" % (
                              entry, s.name(), self.head, prev))
                if self.walks_at_entry():
                    self.W.send(self.name, s, "GET_ENTRIES by name", prev)
                    if self.walk_step_resent():
                        for d in (1.0, 3.0, 7.0):
                            self.W.at(self.W.t + d, (lambda d: lambda: self.walk_again(s, prev, d))(d))
                return
            self.accept(entry, "a copy on %s" % s.name(), via=s)
        elif kind == "GET_ENTRIES":                         # a catch-up: the entries above the head it names
            for e in self.chain[self.chain.index(entry) + 1:] if entry in self.chain else []:
                self.W.send(self.name, s, "ENTRY", e)
        elif kind == "GET_ENTRIES by name":
            if entry in self.chain:
                self.W.send(self.name, s, "ENTRY", entry)
        elif kind == "HEAD":
            if entry not in self.chain and self.asks_for_what_it_lacks() and not self.removed:
                if self.shown is None or epoch(entry) > epoch(self.shown):
                    self.shown = entry
                row = "Behind" if self.behind else "Synced"
                whom = self.ask_whom(frm)
                self.line("%s: a HEAD from %s names %s, above its head %s: it asks %s (§8.2's %s row)"
                          % (row, frm, entry, self.head, ", ".join(whom) or "no one", row))
                self.behind = True
                for peer in whom:
                    self.asked.add(peer)
                    for x in [x for x in self.sessions() if x.other(self.name) == peer]:
                        self.W.send(self.name, x, "GET_ENTRIES", self.head)
                        for d in (1.0, 3.0, 7.0):           # §8: again 1, 2 and 4 s after, while no answer has come
                            self.W.at(self.W.t + d, (lambda x, d: lambda: self.ask_again(x, d))(x, d))

    def walk_again(self, s, prev, d):
        if not self.removed and not self.holds(prev) and self.name not in s.erased:
            self.line("asks %s for %s by name again (%g s after the first)" % (s.other(self.name), prev, d))
            self.W.send(self.name, s, "GET_ENTRIES by name", prev)

    def pass_on(self, e, via):
        """§8.2: an entry it accepts is passed on by a machine that is Synced, to every session but the one it came on;
        by one that is Behind, to none."""
        if self.behind:
            return
        for x in self.sessions():
            if x is not via:
                self.W.send(self.name, x, "ENTRY", e)

    def ask_again(self, x, d):
        if self.behind and not self.removed and self.name not in x.erased:
            self.line("no answer from %s: it asks again (§8, %g s after the first)" % (x.other(self.name), d))
            self.W.send(self.name, x, "GET_ENTRIES", self.head)

    def accept(self, e, how, via=None):
        if e in self.chain:
            self.line("%s (%s): an entry it holds: dropped (§8.2)" % (e, how))
            return
        if self.removed:
            return
        prev, kind, target = self.W.entries[e]
        if prev != self.head:
            self.line("%s (%s) does not extend its head %s: not applied" % (e, how, self.head))
            return
        self.chain.append(e)
        self.head = e
        self.line("applies %s (%s), and saves it" % (e, how))
        if target != self.name:
            gone = [s for s in self.sessions() if s.other(self.name) == target]
            if gone and self.sends_first():
                for s in gone:
                    self.W.send(self.name, s, "ENTRY", e)
                    self.W.send(self.name, s, "HEAD", e)
            for s in gone:
                s.erased.add(self.name)
                self.line("erases its session %s with %s, and its pair key (§2.4)" % (s.name(), target))
            self.pass_on(e, via)
            self.walk_connects()
            if self.behind and self.shown is not None and epoch(self.head) >= epoch(self.shown):
                self.behind, self.asked = False, set()
                self.line("its head %s is the highest epoch it was shown: Synced; it sends its HEAD to every session "
                          "(§8.2)" % self.head)
                for s in self.sessions():
                    self.W.send(self.name, s, "HEAD", self.head)
            return
        if kind == "0x04" and self.next_key is not None:
            # its own 0x04, to the key it holds: in that step, before its own erasing, the entry and its HEAD on every
            # session it holds (draft 140); then it is its new peer_id (§3.4)
            if self.sends_first():
                for s in self.sessions():
                    self.W.send(self.name, s, "ENTRY", e)
                    self.W.send(self.name, s, "HEAD", e)
            for s in self.sessions():
                s.erased.add(self.name)
            self.pid = "P(%s)" % self.next_key
            self.line("is %s from this step: every session it held erased (§3.4)" % self.pid)
            return
        for s in self.sessions():
            s.erased.add(self.name)
        self.removed, self.behind = True, False
        self.line("is not in the roster it holds: every session erased; it admits no one (§6.3 rule 6)")


    def walk_connects(self):
        """§4.1 step 3 (draft 141): where the walk connects to the head, the kept entries are applied in order, in that
        step, each as an entry that extends the head, and passed on as any accepted entry is."""
        for k, via in list(self.kept.items()):
            if k in self.kept and self.W.entries[k][0] == self.head:
                del self.kept[k]
                self.accept(k, "kept by the walk, from %s" % via.other(self.name), via=via)


def epoch(e):
    return int(e[1:])


class World:
    def __init__(self, entries, sends_first_cls=Node):
        self.t, self.q, self.seq = 0.0, [], 0
        self.lines, self.frames = [], []
        self.entries = entries
        self.nodes, self.sessions = OrderedDict(), []
        self.cls = sends_first_cls
        self.hubs = []

    def node(self, name, head="E5", chain=("E4", "E5")):
        self.nodes[name] = self.cls(self, name, head, chain)
        return self.nodes[name]

    def session(self, a, b, kind="normal"):
        self.sessions.append(Session(a, b, kind))

    def at(self, t, fn):
        self.q.append((round(t, 3), self.seq, fn))
        self.seq += 1

    def line(self, who, *w):
        self.lines.append([round(self.t, 3), who] + [str(x) for x in w])

    def send(self, frm, s, kind, entry):
        to = s.other(frm)
        row = [round(self.t, 3), frm, to, kind, entry]
        self.frames.append(row)

        def deliver():
            if to in s.erased or self.nodes[to].removed:
                row.append("dropped at %s: no session" % to)
                return
            self.nodes[to].take(s, kind, entry)
        self.at(self.t + LAT, deliver)

    def run(self, until=2.0):
        while self.q:
            self.q.sort()
            t, _s, fn = self.q.pop(0)
            if t > until:
                break
            self.t = t
            fn()

    def record(self):
        return OrderedDict([
            ("frames (t, from, to, what, entry, fate)", self.frames),
            ("heads at the end", OrderedDict((n, x.head) for n, x in self.nodes.items())),
            ("peer_ids at the end", OrderedDict((n, x.pid) for n, x in self.nodes.items())),
            ("sessions at the end (ends, kind, erased at)", [[s.name(), s.kind, sorted(s.erased)] for s in self.sessions]),
            ("lines (t, machine, what)", self.lines),
        ])


def run(case, cls=Node):
    E = {"E5": ("E4", "0x01", None), "E6": ("E5", "0x02", "M")}
    if case == "c":
        E["E6"] = ("E5", "0x02", "G")
    if case == "d":
        E["E6"] = ("E5", "0x04", "M")
    if case == "f":
        E["E6"] = ("E5", "0x04", "H")
    W = World(E, cls)
    W.hubs = ["H"] if case == "f" else ["H1", "H2"] + (["G"] if case == "c" else [])
    if case == "f":
        for n in ("H", "M", "Q", "S"):
            W.node(n)
        W.nodes["H"].next_key = "H'"
        for x in ("M", "Q", "S"):
            W.session("H", x)
        W.at(0.0, lambda: W.nodes["S"].accept("E6", "co-signed here"))
    else:
        removed = "G" if case == "c" else "M"
        others = ("H1", "Q", "S") if case == "c" else ("H1", "H2", "Q")
        for n in ("H1", "H2", "M", "Q", "S") + (("G",) if case == "c" else ()):
            W.node(n)
        if case == "b":
            W.nodes["M"].head, W.nodes["M"].chain = "E4", ["E4"]
        if case == "d":
            W.nodes["M"].next_key = "D'"
        for x in others:
            if case == "e" and x == "Q":
                continue                                    # Q holds no session with the suspended M
            W.session(x, removed, "door" if case == "e" else "normal")
        for x in others:
            W.at(0.0, (lambda x: lambda: W.nodes[x].accept("E6", "given"))(x))
        if case == "b":
            W.at(8.0, lambda: (W.nodes["M"].accept("E5", "from a file"), W.nodes["M"].accept("E6", "from a file")))
    W.run(9.0 if case == "b" else 2.0)
    return W.record()


def frames(x, to=None, frm=None):
    return [f for f in x["frames (t, from, to, what, entry, fate)"]
            if (to is None or f[2] == to) and (frm is None or f[1] == frm)]


def check(x, case):
    heads, sess = x["heads at the end"], x["sessions at the end (ends, kind, erased at)"]
    lines = x["lines (t, machine, what)"]
    if case in ("a", "b", "d", "e"):
        to_m = frames(x, to="M")
        senders = ["H1", "H2", "Q"] if case != "e" else ["H1", "H2"]
        assert sorted({f[1] for f in to_m if f[3] in ("ENTRY", "HEAD")}) == senders, to_m
        for s in senders:                                   # the ENTRY, then a HEAD naming E6, from each
            assert [f[3:5] for f in to_m if f[1] == s][:2] == [["ENTRY", "E6"], ["HEAD", "E6"]], to_m
        assert all(set(se[2]) >= {o for o in se[0].split("-")} for se in sess), sess     # both ends erased by the end
    if case in ("a", "e"):
        assert heads["M"] == "E6", heads
        applied = [l for l in lines if l[1] == "M" and l[2].startswith("applies E6")]
        assert applied and applied[0][0] == 0.001, lines
        assert not str([f for f in frames(x, to="M") if f[0] == 0.0 and f[3] == "ENTRY"][0][-1]).startswith("dropped"), x
        assert not frames(x, frm="M"), x                      # M sends nothing
    if case == "b":
        # draft 141: it keeps the first copy of E6 and asks H1, which sent it, for E5 by name; the other two copies are
        # of an entry it holds
        assert [l[0] for l in lines if l[1] == "M" and "is not held: kept; it asks H1 for E5 by name" in l[2]] == [0.001]
        assert len([l for l in lines if l[1] == "M" and l[2].startswith("E6 (a copy on") and "it holds" in l[2]]) == 2
        asks = [f for f in frames(x, frm="M") if f[3].startswith("GET_ENTRIES")]
        # then §8.2: at the first HEAD (H1's) it asks H1 and every hub; at H2's, no one; at Q's, Q
        assert [f[:5] for f in asks if f[0] < 1.0] == [[0.001, "M", "H1", "GET_ENTRIES by name", "E5"],
                                                       [0.001, "M", "H1", "GET_ENTRIES", "E4"],
                                                       [0.001, "M", "H2", "GET_ENTRIES", "E4"],
                                                       [0.001, "M", "Q", "GET_ENTRIES", "E4"]], asks
        # §8: those three again at 1, 3 and 7 s after them, and then abandoned; the ask by name is not sent again
        assert [(f[0], f[2], f[3]) for f in asks if f[0] >= 1.0] == [(t, p, "GET_ENTRIES") for t in (1.001, 3.001, 7.001)
                                                                     for p in ("H1", "H2", "Q")], asks
        assert len(frames(x, frm="M")) == 13, x
        # given the file: E5, then the E6 it kept; the file's E6 is one it holds
        at8 = [l[2] for l in lines if l[1] == "M" and l[0] == 8.0]
        assert at8[0].startswith("applies E5 (from a file)") and at8[1].startswith("applies E6 (kept by the walk"), at8
        assert [a for a in at8 if a.startswith("E6 (from a file): an entry it holds")], at8
        assert all(f[-1].startswith("dropped") for f in frames(x, frm="M")), x            # nothing answers
        assert heads["M"] == "E6" and [l for l in lines if l[1] == "M" and l[0] == 8.0 and "rule 6" in l[2]], lines
    if case == "c":
        assert sorted({f[1] for f in frames(x, to="G") if f[3] == "ENTRY"}) == ["H1", "Q", "S"], x
        assert heads["G"] == "E6" and [l for l in lines if l[1] == "G" and "rule 6" in l[2]], lines
    if case == "d":
        assert x["peer_ids at the end"]["M"] == "P(D')" and heads["M"] == "E6", x
    if case == "f":
        assert [f[1:5] for f in frames(x, frm="S")] == [["S", "H", "ENTRY", "E6"], ["S", "H", "HEAD", "E6"]], x
        h = frames(x, frm="H")
        assert sorted({f[2] for f in h if f[3] == "ENTRY"}) == ["M", "Q", "S"], h          # H sends on every session
        assert x["peer_ids at the end"]["H"] == "P(H')" and heads["M"] == heads["Q"] == "E6", x
        for m in ("M", "Q"):                                   # each sends to H's old peer_id: no session there
            sent = frames(x, frm=m, to="H")
            assert [f[3] for f in sent] == ["ENTRY", "HEAD"] and all(f[-1].startswith("dropped") for f in sent), sent


# ------------------------------------------------------------------------------------------------------- K5P, (e)

def door_run(sends_first=True):
    """K5P draft 102 (§2): a hub (B) and its suspended member (A) on the door; at 3 s B accepts the entry that removes A:
    it sends that ENTRY and one HEAD after it on the door, then erases it. V1, V8, V2 from 0 s; the suspension in force at
    both at 1 s; A's handshake at 2 s makes the door."""
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    CK.start_v1(sim)
    sim.at(1.0, "B", lambda t: B.peer_suspended(t))
    sim.at(1.0, "A", lambda t: A.learns_suspended(t))
    sim.at(2.0, "A", lambda t: A.start_hs(t, "by hand: the door"))
    if not sends_first:
        B.sends_before_erase = lambda: False
    sim.at(3.0, "B", lambda t: B.peer_taken_out(t, [(ENTRY_CT, b""), (HEAD_CT, b"")]))
    sim.run(4.0)
    sent = [[round(e["t"], 3), e["from"], e["what"]] + (["dropped: " + e["dropped at the receiver"]]
                                                         if "dropped at the receiver" in e else [])
            for e in sim.trace if e["t"] >= 2.5]
    got = [x for x in A.events if " got control frame" in x or "got ENTRY" in x or "0x12" in x or "0x10" in x]
    door = [[s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased]
            for s in B.sessions.values() if getattr(s, "established_at", None) is not None and s.established_at >= 2.0]
    return OrderedDict([("packets from 2.5 s (t, from, what)", sent),
                        ("what A took (its log)", got),
                        ("B's door session (index, kind, Established at, erased by the end)", door)])


def check_door(x):
    s = x["packets from 2.5 s (t, from, what)"]
    assert [p[1:3] for p in s if p[0] == 3.0] == [["B", "0x12"], ["B", "0x10"]], s      # the ENTRY, then the HEAD
    assert not [p for p in s if len(p) > 3], s                      # both taken at A's end of the door
    assert x["B's door session (index, kind, Established at, erased by the end)"][0][3] is True, x


REQUIRED = ("the row's own text (control §2.4, §7; K5P §2, draft 102), case by case: each machine that accepts an entry "
            "taking another machine's peer_id out of the roster sends it that ENTRY and then a HEAD naming it on every "
            "session it holds with it, after the save, and then erases them; a machine whose own peer_id a 0x04 replaces "
            "does the same on every session before its own erase; the removed machine applies the first copy that "
            "extends its head and is under §6.3 rule 6 from that step")

READINGS = [
    "names, not bytes: entries, heads and sessions are named; an ENTRY frame names its entry and the entry's prev; a "
    "machine that is given an entry 'accepts' it in that instant; every frame is 1 ms on its way and a frame to an end "
    "that is erased, or to a machine under rule 6, finds no session and is dropped",
    "a hub's M path ids and the pair keys go with the session (§2.4); they are not drawn here",
    "(b): control draft 141: M keeps the first copy of E6 (its prev E5 is not held) and asks H1, which sent it, for E5 "
    "by name, once (§4.1 step 3, §8.2); the other two copies are of an entry it holds, and dropped. Then §8.2's rows: "
    "Synced, at the first HEAD showing a higher epoch, M asks that sender and every hub; "
    "Behind, at a HEAD from a sender it has not asked since it became Behind, it asks that sender; so H1, H2 and Q once "
    "each. Each ask is sent again by §8, 1, 2 and 4 s apart (at 1, 3 and 7 s after it), then abandoned; each finds no "
    "session at the other end; the ask by name is not sent again. The file comes at 8 s, after the last of them; M "
    "applies E5 from it, then the E6 it kept, and the file's E6 is one it holds",
    "an answer to a catch-up GET_ENTRIES is the entries above the head it names, each an ENTRY; an answer to one by "
    "name is that entry; a machine that applies an entry passes it on, if Synced, to every session but the one it came "
    "on, and if Behind to none (§8.2); a machine Synced again sends its HEAD to every session",
    "(e)'s K5P run: the frames the hub sends are the ENTRY (0x12) and a HEAD (0x10) with empty bodies, which K5P carries "
    "and does not read; the member's end of the door takes both (K5P §2's door, control §7)",
]


def cn199():
    cases = OrderedDict()
    for k in "abcdef":
        x = run(k)
        check(x, k)
        cases["(%s)" % k] = x
    door = door_run()
    check_door(door)
    cases["(e) on the K5P clock: the hub and its suspended member's door"] = door
    return OrderedDict([("record", "node-removed-is-sent-it-first"),
                        ("rows", "CN199 (control draft 140, §2.4, §7; K5P draft 102, §2)"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS),
                        (HG.KEY, [HG.given(3.0, "B", ENTRY_CT, b"", "its door session with A"),
                                  HG.given(3.0, "B", HEAD_CT, b"", "its door session with A")]),
                        ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn199()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
