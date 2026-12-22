"""Paths draft 32, row PN63: a member behind a NAT, suspended at its hub and not told (paths §7.1; K5P §2, draft 109;
control §7, drafts 146 and 147), on a clock of whole milliseconds, from the spec alone.

M is behind a NAT that shows it at X:p1 (198.18.0.10:40001); its own address behind the NAT is 198.19.0.5:51820, which
leads H nowhere. H is its one hub (198.18.1.1:51820). Every packet is 1 ms on its way; a handshake's INIT, RESP, CONF and
ACK each take one, so H, the responder, holds the session from the CONF (3 ms after the INIT) and M from the ACK (4
ms). Before 0 s M and H hold a pair key and a normal session S0, and H's path to X:p1 is Validated in its pair table; M's
path to H's roster address is Validated, its last request went at 0 s and is answered. M's list for H on S0 is its host
record and X:p1, reflexive. At 1 s a notice against M comes into force at H, and H erases that session; nobody tells M.
At 5 s M sends H a HEAD on S0. On each new session M's first request on its path to H goes in the instant the session is
Established at M. At 60 s H applies a reinstate that lifts the notice (its entry is E1; both held E0 before). Nothing is
carried to M by hand. The run goes to 61 s."""

import heapq
from collections import OrderedDict

from . import pathsm as PM
from . import scenarios as SC

X = ("198.18.0.10", 40001)
M_HOST = ("198.19.0.5", 51820)
H_ADDR = ("198.18.1.1", 51820)
NAMES = {X: "X:p1", M_HOST: "198.19.0.5:51820"}
LAT = 1
DEAD_AFTER = 15000          # K5P §5
HUB_REQ_EVERY = 25000       # paths §6 (draft 29)
RESENDS = (1000, 3000, 7000)  # control §8; paths §7.1's CAND resends are the same 1, 3 and 7 s
SPACING = 20                # paths §7.1: the paths of a list, 20 ms apart
END = 61000
HOST, REFL = 1, 2
CT = {"HEAD": 0x10, "GET_ENTRIES": 0x11, "ENTRY": 0x12, "SUSPENSION": 0x15, "GET_HELD": 0x25, "HELD_END": 0x2B,
      "CAND": 0x30, "CAND_ACK": 0x31}


def nm(a):
    return NAMES.get(a, "%s:%d" % a)


def s_(t):
    return round(t / 1000.0, 3)


# ------------------------------------------------------------------------------------------------------------ the hub
class Hub:
    """H's rules, each a method of its own so a test can put a mutation in its place."""

    def __init__(self, W):
        self.W = W
        self.suspended, self.lifted = False, False
        self.head = "E0"
        self.sess = OrderedDict()               # sid -> {"kind", "est", "erased", "door"}
        self.paths = OrderedDict()              # table -> [path dicts]
        self.queue = OrderedDict()              # sid -> frames waiting for a Validated path in its table
        self.pm = PM.Machine("H", [H_ADDR[0]])  # §7.1's list rules (verdict, gen, trim, order)
        self.n = 0
        self.door_drops = 0

    def line(self, *w):
        self.W.line("H", *w)

    def table(self, sid):
        return "door:" + sid if self.sess[sid]["door"] else "pair"

    def live(self, sid):
        return sid in self.sess and not self.sess[sid]["erased"]

    # ---- K5P
    def on_init(self, sid, src):
        self.line("INIT", sid, "from", nm(src), ": RESP to its source")
        self.W.h_send(src, ("RESP", sid))

    def on_conf(self, sid, src):
        door = self.suspended                          # K5P §2: a suspended member is answered with the door
        self.sess[sid] = {"kind": "control-only" if door else "normal", "est": self.W.t, "erased": False, "door": door}
        self.queue[sid] = []
        self.line("Established", sid, "(%s)" % ("the door: control-only, limited to control §7's frames" if door
                                                 else "a normal session"))
        self.W.h_send(src, ("ACK", sid))
        self.new_session(sid)

    def new_session(self, sid):
        """§8.2: its HEAD to each new session; control §7: the notice in force against that machine, on the door."""
        self.send(sid, "HEAD", self.head)
        if self.sess[sid]["door"]:
            self.send(sid, "SUSPENSION", "the notice against M")

    # ---- what it sends
    def send(self, sid, what, arg=None):
        if not self.live(sid):
            return
        if self.validated(self.table(sid)) is None:
            self.queue[sid].append((what, arg, self.W.t))
            self.line("has", what, "to send on", sid, "(no Validated path to M in its %s table: it waits)" % self.table(sid))
            return
        self.out(sid, what, arg, self.W.t)

    def out(self, sid, what, arg, made):
        p = self.validated(self.table(sid))
        self.W.sent_by_h.append([s_(self.W.t), sid, what, s_(made)])
        self.line("sends", what, "on", sid, "to", nm(p["remote"]), "(made at %g s)" % s_(made) if made != self.W.t else "")
        self.W.h_send(p["remote"], ("CTRL", sid, what, arg))

    def validated(self, table):
        return next((p for p in self.paths.get(table, []) if p["state"] == "Validated"), None)

    def flush(self, table):
        for sid, q in self.queue.items():
            if self.live(sid) and self.table(sid) == table:
                while q:
                    what, arg, made = q.pop(0)
                    self.out(sid, what, arg, made)

    # ---- probes
    def on_request(self, sid, src, tok):
        """§2: every request that authenticates is answered, to the address it came from, with that address as observed."""
        if not self.live(sid):
            self.line("a request on", sid, ": no session there (it cannot be opened): dropped")
            return
        self.W.h_send(src, ("PRESP", sid, tok, src))

    def probe(self, p):
        self.n += 1
        p["out"].add(self.n)
        p["sent"].append(s_(self.W.t))
        sid = self.seals(p)
        self.line("REQUEST on its", p["table"], "path to", nm(p["remote"]), "sealed under", sid)
        self.W.h_send(p["remote"], ("HREQ", sid, self.n, p["table"]))

    def seals(self, p):
        """A door's path is that session's own (paths §1); a path of the pair table is the pair's, and its requests go
        under H's current session with M (K5P §5: the newest normal one)."""
        if p["table"] != "pair":
            return p["sid"]
        xs = [s for s, v in self.sess.items() if self.live(s) and not v["door"]]
        return max(xs, key=lambda s: self.sess[s]["est"]) if xs else p["sid"]

    def on_probe_response(self, sid, tok):
        for table, ps in self.paths.items():
            for p in ps:
                if tok in p["out"]:
                    p["out"].discard(tok)
                    if p["state"] != "Validated":
                        p["state"], p["validated"] = "Validated", s_(self.W.t)
                        self.line("path to", nm(p["remote"]), "in its", table, "table Validated (its own token round trip)")
                        self.flush(table)
                    return

    # ---- control frames
    def door_takes(self, what):
        return SC.door_in_takes(CT[what], b"")

    def on_frame(self, sid, what, arg):
        if not self.live(sid):
            self.line(what, "on", sid, ": no session there: dropped")
            return
        if self.sess[sid]["door"] and not self.door_takes(what):
            self.door_drops += 1
            self.line("drops", what, "on the door", sid, "(not a frame the door takes; counted: %d)" % self.door_drops)
            return
        self.W.h_took.append([s_(self.W.t), sid, what])
        if what == "CAND":
            self.on_cand(sid, arg)
        elif what == "GET_HELD":
            self.line("GET_HELD on", sid, ": nothing is on hold; HEAD and HELD_END")
            self.send(sid, "HEAD", self.head)
            self.send(sid, "HELD_END", arg)
        elif what == "GET_ENTRIES":
            if arg != self.head:
                self.send(sid, "ENTRY", self.head)
        elif what == "SUSPENSION":
            if self.suspended:
                self.line("the notice against M: a repeat, dropped")
            elif self.lifted:
                self.line("the notice against M: lifted here (control §3.6): refused")
            self.W.notices_at_h.append([s_(self.W.t), sid, "a repeat" if self.suspended else "refused: lifted"])

    def on_cand(self, sid, lst):
        gen, records = lst
        door = self.sess[sid]["door"]
        table = self.table(sid)
        before = self.pm.lists.get(("M", table))
        res = self.pm.on_cand(self.W.t, "M", sid, True, table, gen, records, 2, limited=door, door=door)
        self.W.lists_at_h.append([s_(self.W.t), sid, gen, [nm(a) for _k, _l, a in records], res])
        self.line("CAND gen", gen, "on", sid, ":", res)
        if res in ("applied", "waiting", "acknowledged and ignored"):
            self.send(sid, "CAND_ACK", gen)
        if res == "applied" and self.pm.lists.get(("M", table)) is not before:
            kept = self.pm.lists[("M", table)]["records"]
            # §7.1: host candidates first, then the others; at a hub's end of the door the trimmed list's own order
            order = kept if ("M", table) in self.pm.as_listed else sorted(kept, key=lambda r: r[0])
            have = {p["remote"] for p in self.paths.get(table, [])}
            k = 0
            for r in order:
                if r[2] not in have:
                    self.W.at(self.W.t + SPACING * k, (lambda r=r: self.make_path(sid, table, r)))
                    k += 1

    def make_path(self, sid, table, r):
        if table != "pair" and not self.live(sid):
            return
        p = {"table": table, "sid": sid, "remote": r[2], "kind": "host" if r[0] == HOST else "reflexive",
             "state": "Probing", "created": s_(self.W.t), "out": set(), "sent": [], "validated": None, "i": 0,
             "next": self.W.t}
        self.paths.setdefault(table, []).append(p)
        self.W.paths_made.append([s_(self.W.t), table, nm(r[2])])
        self.line("PATH in its", table, "table to", nm(r[2]), "(Probing)")
        self.probe(p)
        p["next"] = self.W.t + PM.GAPS_MS[0]

    def tick(self):
        for table, ps in self.paths.items():
            for p in ps:
                if p["state"] == "Probing" and self.W.t >= p["next"]:
                    self.probe(p)
                    p["i"] += 1
                    p["next"] = self.W.t + (PM.GAPS_MS[p["i"]] if p["i"] < len(PM.GAPS_MS) else PM.EVERY_MS)

    # ---- the control plane
    def notice_in_force(self):
        """Control §7: it treats M as removed at once: every session erased (the pair key kept, K5P §2), admit no on every
        path, so every path to M is erased (paths §4)."""
        self.suspended = True
        for sid in self.sess:
            if self.live(sid):
                self.sess[sid]["erased"] = True
                self.line("erases", sid, "(the notice against M is in force here)")
        self.paths.clear()
        self.line("admit no for M: every path to M erased; the pair key kept")

    def reinstate(self):
        """Control §7 rule 3: its HEAD (naming the entry that ended the suspension) on each session with M, then the
        session erased; admit yes again: a member's paths come with its next list (paths §4)."""
        self.suspended, self.lifted, self.head = False, True, "E1"
        for sid in list(self.sess):
            if self.live(sid):
                self.send(sid, "HEAD", self.head)
                self.sess[sid]["erased"] = True
                self.paths.pop(self.table(sid), None) if self.sess[sid]["door"] else None
                self.line("erases", sid, "(the suspension has ended here)")


# ------------------------------------------------------------------------------------------------------------ M
class Member:
    """M's rules, each a method of its own so a test can put a mutation in its place."""

    def __init__(self, W):
        self.W = W
        self.head = "E0"
        self.suspended = False                     # a notice in force against itself
        self.sess = OrderedDict()                  # sid -> {"kind", "est", "erased"}
        self.hs = None                             # (sid, started) a handshake under way
        self.last_req = 0
        self.first_nonempty = None
        self.lists = {}                            # sid -> {"gen", "records", "sent", "acked"}
        self.asks = {}                             # sid -> {"nonce", "sent", "done", "repeats"} control §7, draft 147
        self.nonce = 0
        self.sent_own_notice = False               # control §7: the first time it sends the notice against itself
        self.remembered = None                     # control §7 rule 2: (head, at)
        self.asked_entries = set()
        self.door_drops = 0
        self.erased_drops = 0
        self.validated = set()                     # sessions whose own (limited) table at M holds a Validated path
        self.waiting = {}                          # sid -> frames waiting for one

    def line(self, *w):
        self.W.line("M", *w)

    def live(self, sid):
        return sid in self.sess and not self.sess[sid]["erased"]

    def current(self):
        """K5P §5: its current session with H: the newest normal one (a control-only session is never current)."""
        xs = [s for s, v in self.sess.items() if self.live(s) and v["kind"] == "normal"]
        return max(xs, key=lambda s: self.sess[s]["est"]) if xs else None

    def control(self):
        """K5P §5: what it sends goes on the session Established last."""
        xs = [s for s in self.sess if self.live(s)]
        return max(xs, key=lambda s: self.sess[s]["est"]) if xs else None

    # ---- sending
    def nonempty(self):
        if self.first_nonempty is None:
            self.first_nonempty = self.W.t

    def authenticated(self):
        self.first_nonempty = None

    def frame(self, sid, what, arg=None):
        if sid is None:
            return
        if self.suspended and not SC.door_member_sends(CT[what], b""):
            self.line("refuses to send", what, "(its end of the door does not send it)")
            return
        if not self.has_path(sid):
            self.waiting.setdefault(sid, []).append((what, arg, self.W.t))
            self.line("has", what, "to send on", sid, "(no Validated path in that session's table yet: it waits)")
            return
        self.out(sid, what, arg, self.W.t)

    def out(self, sid, what, arg, made):
        self.nonempty()
        self.W.sent_by_m.append([s_(self.W.t), sid, what] + ([s_(made)] if made != self.W.t else []))
        self.line("sends", what, "on", sid, "(made at %g s)" % s_(made) if made != self.W.t else "")
        self.W.m_send(("CTRL", sid, what, arg))

    def has_path(self, sid):
        """Paths §1, §3, §7.1 (draft 32): a limited session's table is its own and starts empty, and a control frame goes
        only on a Validated path; M's path to H's roster address in that table is Validated by the first response there.
        A normal session at M uses the pair table, whose path to H is Validated throughout."""
        v = self.sess.get(sid)
        return v is None or v["kind"] == "normal" or sid in self.validated

    def request(self, sid, why):
        self.last_req = self.W.t
        self.W.m_requests.append([s_(self.W.t), sid, why])
        self.line("REQUEST to H on", sid, why)
        self.W.m_send(("REQ", sid, self.W.t))

    # ---- handshakes
    def start_hs(self, why):
        if self.hs is not None:
            self.line("no handshake: one with H is under way")
            return
        sid = "s%g" % s_(self.W.t)
        self.hs = (sid, self.W.t)
        self.W.handshakes.append([s_(self.W.t), why])
        self.line("starts a handshake with H (INIT,", sid + "):", why)
        cur = self.current()
        self.W.m_send(("INIT", sid))
        if cur is not None and self.request_with_init():
            self.request(cur, "(with the first INIT of a handshake with a hub it holds a session with, paths §6)")

    def replace_in_slot(self, sid):
        """K5P §5 (draft 109): a newer session replaces an older one in its own slot, and the one it replaces is erased at
        that instant, never kept as a previous session (one control-only slot)."""
        for o, v in self.sess.items():
            if v["kind"] == "control-only" and self.live(o):
                v["erased"] = True
                self.line("erases", o, "(K5P §5: the control-only session", sid, "takes its place in the slot)")

    def request_with_init(self):
        return True

    def on_resp(self, sid):
        self.authenticated()
        self.W.m_send(("CONF", sid))

    def on_ack(self, sid):
        self.authenticated()
        self.hs = None
        kind = "control-only" if self.suspended else "normal"
        if kind == "control-only":
            self.replace_in_slot(sid)
        self.sess[sid] = {"kind": kind, "est": self.W.t, "erased": False}
        self.line("Established", sid, "(%s%s)" % (kind, ", its end the door's" if self.suspended else ""))
        self.W.established.append([s_(self.W.t), "M", sid, kind])
        self.request(sid, "(its first request on its path to H on this session: the row's input)")
        if self.suspended:
            self.ask_held(sid)                                 # control §7 (draft 147): once on each later session
            self.give_notice(sid)                              # ... before it gives the notice against itself

    # ---- control §7 (draft 147): GET_HELD from behind the door
    def asks_from_behind(self):
        return True

    def ask_held(self, sid):
        if not self.asks_from_behind():
            return
        for other in self.asks.values():
            other["repeats"] = []                              # a new session's ask ends the older one's repeats
        self.nonce += 1
        self.asks[sid] = {"nonce": self.nonce, "done": False, "repeats": [self.W.t + d for d in RESENDS]}
        self.W.asks.append([s_(self.W.t), sid, self.nonce])
        self.frame(sid, "GET_HELD", self.nonce)

    def give_notice(self, sid):
        """Control §7: every notice it holds in force it gives to each new session, the one against itself last; the
        first time it sends that one to a hub it starts a new handshake with that hub at once."""
        self.frame(sid, "SUSPENSION", "the notice against M")
        if not self.sent_own_notice:
            self.sent_own_notice = True
            self.start_hs("the first time it sends the notice against itself to H (control §7)")

    # ---- what H sends
    def on_frame(self, sid, what, arg):
        if not self.live(sid):
            self.erased_drops += 1
            self.W.dropped_at_m.append([s_(self.W.t), sid, what])
            self.line(what, "on", sid, ": no session here (erased): dropped and counted (K5P §6)")
            return
        self.authenticated()
        if self.suspended and not SC.door_from_hub_takes(CT[what], b""):
            self.door_drops += 1
            self.line("drops", what, "on", sid, "(its end of the door does not take it; counted)")
            return
        self.W.m_took.append([s_(self.W.t), sid, what])
        if what == "HEAD":
            self.on_head(sid, arg)
        elif what == "SUSPENSION":
            if not self.suspended:
                self.in_force(sid)
        elif what == "HELD_END":
            a = self.asks.get(sid)
            if a is not None and a["nonce"] == arg:
                a["done"], a["repeats"] = True, []
                self.line("the answer to its GET_HELD on", sid, "is whole: nothing is on hold")
        elif what == "CAND_ACK":
            lst = self.lists.get(sid)
            if lst is not None and lst["gen"] == arg:
                lst["acked"] = True
        elif what == "ENTRY":
            if arg != self.head:
                self.apply(arg)

    def on_head(self, sid, head):
        if head == self.head or not self.suspended:
            return
        if self.remembered is None or self.remembered[0] != head:
            self.remembered = (head, self.W.t)
            self.line("a HEAD names", head, ", which it does not hold: remembered; a handshake at once (control §7 rule 2)")
            self.start_hs("a HEAD names a head it does not hold (control §7, rule 2)")
            return
        if self.sess[sid]["est"] > self.remembered[1] and sid not in self.asked_entries:
            self.asked_entries.add(sid)
            self.W.entry_asks.append([s_(self.W.t), sid])
            self.frame(sid, "GET_ENTRIES", self.head)

    def in_force(self, came_on):
        """Control §7: the notice in force at M: its end of every session with H is the door's (K5P §2); it asks H
        GET_HELD on the session it holds with H (draft 147); it passes the notice on to every session but the one it came
        on (none here: H's session is that one). Paths §7.1 (draft 32): its list for H is now a limited session's."""
        self.suspended = True
        self.W.in_force_at_m.append(s_(self.W.t))
        self.line("the notice against itself is in force here: its end of every session with H is the door's")
        self.ask_held(self.control())
        if self.control() != came_on:
            self.give_notice(self.control())
        self.consider_list(self.control())

    def apply(self, head):
        """Control §7 rule 1: the entry ends the notice; it erases every session it holds with H and starts a handshake
        with H at once (K5P §2)."""
        self.head, self.suspended = head, False
        self.W.applied_at_m.append([s_(self.W.t), head])
        for sid in self.sess:
            if self.live(sid):
                self.sess[sid]["erased"] = True
        self.asks.clear()
        self.line("applies", head, ": the suspension has ended here; every session with H erased")
        self.start_hs("the suspension has ended here (K5P §2)")

    # ---- probes and its list
    def on_probe_response(self, sid, observed):
        self.authenticated()
        self.line("RESPONSE from H on", sid, "observed", nm(observed))
        if sid not in self.validated:
            self.validated.add(sid)
            for what, arg, made in self.waiting.pop(sid, []):
                self.out(sid, what, arg, made)
        self.consider_list(sid, observed)

    def full_list(self):
        return [(HOST, 0, M_HOST), (REFL, 0, X)]

    def list_now(self, observed):
        if self.suspended:
            return PM.Machine.door_list(None, self.full_list(), observed)
        return self.full_list()

    def consider_list(self, sid, observed=X):
        """§7.1: its first list on a session goes once H's observed for it is known; again when it changes (the same
        records in another order are no new list); while suspended, on the control session alone."""
        if sid is None or not self.live(sid):
            return
        if self.suspended and sid != self.control():
            return
        if sid not in self.lists and observed is None:
            return
        lst = self.list_now(observed)
        last = self.lists.get(sid)
        if last is not None and PM.Machine.same_list(lst, last["records"]):
            self.line("its list for H would hold the same records: no new list")
            return
        gen = 1 if last is None else last["gen"] + 1
        self.lists[sid] = {"gen": gen, "records": lst, "acked": False, "resends": [self.W.t + d for d in RESENDS]}
        self.send_list(sid, gen, lst, "")

    def send_list(self, sid, gen, lst, why):
        self.W.lists_by_m.append([s_(self.W.t), sid, gen, [nm(a) for _k, _l, a in lst], why or "sent"])
        self.frame(sid, "CAND", (gen, lst))

    # ---- each millisecond
    def tick(self):
        t = self.W.t
        cur = self.current()
        if self.first_nonempty is not None and t - self.first_nonempty >= DEAD_AFTER and self.hs is None:
            self.first_nonempty = None
            self.start_hs("DEAD_AFTER (K5P §5)")
        if cur is not None and t - self.last_req >= HUB_REQ_EVERY:
            self.request(self.control(), "(none on this path for 25 s, paths §6)")
        for sid, a in self.asks.items():
            if a["repeats"] and t >= a["repeats"][0] and self.live(sid):
                a["repeats"].pop(0)
                self.W.asks.append([s_(t), sid, self.nonce + 1])
                self.nonce += 1
                a["nonce"] = self.nonce
                self.frame(sid, "GET_HELD", self.nonce)
        for sid, lst in self.lists.items():
            if not lst["acked"] and lst["resends"] and t >= lst["resends"][0] and self.live(sid):
                lst["resends"].pop(0)
                self.send_list(sid, lst["gen"], lst["records"], "resent (no CAND_ACK)")


# ------------------------------------------------------------------------------------------------------------ the world
class World:
    def __init__(self, hub=Hub, member=Member):
        self.t, self.q, self.seq = 0, [], 0
        self.lines = []
        self.handshakes, self.established, self.m_requests, self.lists_by_m, self.lists_at_h = [], [], [], [], []
        self.sent_by_h, self.sent_by_m, self.h_took, self.m_took, self.paths_made = [], [], [], [], []
        self.asks, self.entry_asks, self.in_force_at_m, self.applied_at_m, self.notices_at_h = [], [], [], [], []
        self.dropped_at_m = []
        self.H, self.M = hub(self), member(self)
        # before 0 s: S0 normal at both ends; H's pair table path to X:p1 Validated; M's list on S0 sent and acknowledged
        for end in (self.H.sess, self.M.sess):
            end["s0"] = {"kind": "normal", "est": -1000, "erased": False, "door": False}     # one dict for each end
        self.H.queue["s0"] = []
        self.H.paths["pair"] = [{"table": "pair", "sid": "s0", "remote": X, "kind": "reflexive", "state": "Validated",
                                 "created": None, "out": set(), "sent": [], "validated": None, "i": 0, "next": None}]
        self.M.lists["s0"] = {"gen": 1, "records": self.M.full_list(), "acked": True, "resends": []}

    def at(self, t, fn):
        heapq.heappush(self.q, (t, self.seq, fn))
        self.seq += 1

    def line(self, who, *w):
        self.lines.append([s_(self.t), who] + [str(x) for x in w if str(x)])

    def m_send(self, p):
        self.at(self.t + LAT, lambda: self.h_receive(p, X))

    def h_send(self, dst, p):
        if dst != X:
            return                                             # 198.19.0.5:51820 leads nowhere
        self.at(self.t + LAT, lambda: self.m_receive(p))

    def h_receive(self, p, src):
        H, kind = self.H, p[0]
        if kind == "INIT":
            H.on_init(p[1], src)
        elif kind == "CONF":
            H.on_conf(p[1], src)
        elif kind == "REQ":
            H.on_request(p[1], src, p[2])
        elif kind == "HRESP":
            if H.live(p[1]) or p[3] == "pair":
                H.on_probe_response(p[1], p[2])
        elif kind == "CTRL":
            H.on_frame(p[1], p[2], p[3])

    def m_receive(self, p):
        M, kind = self.M, p[0]
        if kind == "RESP":
            M.on_resp(p[1])
        elif kind == "ACK":
            M.on_ack(p[1])
            if self.H.live(p[1]):
                self.established.append([s_(self.H.sess[p[1]]["est"]), "H", p[1], self.H.sess[p[1]]["kind"]])
        elif kind == "PRESP":
            if M.live(p[1]):
                M.on_probe_response(p[1], p[3])
        elif kind == "HREQ":
            if M.live(p[1]):
                M.authenticated()
                self.at(self.t + LAT, lambda: self.h_receive(("HRESP", p[1], p[2], p[3]), X))
            else:
                self.line("M", "a request from H on", p[1], ": erased here: dropped")
        elif kind == "CTRL":
            M.on_frame(p[1], p[2], p[3])

    def run(self):
        self.at(0, lambda: self.M.request("s0", "(its last request before the notice: the row's input)"))
        self.at(1000, self.H.notice_in_force)
        self.at(5000, lambda: self.M.frame("s0", "HEAD", "E0"))
        self.at(60000, self.H.reinstate)
        for t in range(0, END + 1):
            self.t = t
            while self.q and self.q[0][0] <= t:
                _t, _s, fn = heapq.heappop(self.q)
                fn()
            self.M.tick()
            self.H.tick()
        return self.record()

    def record(self):
        H, M = self.H, self.M
        return OrderedDict([
            ("handshakes M started (s, why)", self.handshakes),
            ("sessions Established (s, at, session, kind)", sorted(self.established)),
            ("M's requests on its path to H (s, session, why)", self.m_requests),
            ("lists M sent (s, session, gen, records, why)", self.lists_by_m),
            ("lists at H (s, session, gen, records, what H did)", self.lists_at_h),
            ("paths H made (s, table, address)", self.paths_made),
            ("H's paths at the end (table, address, made at, Validated at, requests sent at)", [
                [tb, nm(p["remote"]), p["created"], p["validated"], p["sent"]] for tb, ps in H.paths.items() for p in ps]),
            ("frames H sent (s, session, frame, made at)", self.sent_by_h),
            ("frames H took (s, session, frame)", self.h_took),
            ("frames M sent (s, session, frame, made at if earlier)", self.sent_by_m),
            ("frames M took (s, session, frame)", self.m_took),
            ("the notice in force at M at (s)", self.in_force_at_m),
            ("M's GET_HELD asks (s made, session, nonce)", self.asks),
            ("M's GET_ENTRIES from behind the door (s, session)", self.entry_asks),
            ("M applied (s, head)", self.applied_at_m),
            ("the notice against M at H, given by M (s, session, verdict)", self.notices_at_h),
            ("dropped and counted on the door: at H, at M", [H.door_drops, M.door_drops]),
            ("frames for a session M no longer holds, dropped and counted at M (s, session, frame)", self.dropped_at_m),
            ("lines (s, who, what)", self.lines),
        ])


def pn63_run(hub=Hub, member=Member):
    return World(hub, member).run()


def check(x):
    lists_h = x["lists at H (s, session, gen, records, what H did)"]
    assert lists_h and lists_h[0][:4] == [20.007, "s20", 1, ["198.19.0.5:51820", "X:p1"]] and lists_h[0][4] == "applied", \
        lists_h
    made = x["paths H made (s, table, address)"]
    assert made[:2] == [[20.007, "door:s20", "X:p1"], [20.027, "door:s20", "198.19.0.5:51820"]], made
    door = [p for p in x["H's paths at the end (table, address, made at, Validated at, requests sent at)"]
            if p[0] == "pair" and p[1] == "X:p1"]
    sent = x["frames H sent (s, session, frame, made at)"]
    at_20009 = [f[2] for f in sent if f[0] == 20.009]
    assert at_20009 == ["HEAD", "SUSPENSION", "CAND_ACK"], sent
    assert x["the notice in force at M at (s)"] == [20.01], x["the notice in force at M at (s)"]
    m_lists = x["lists M sent (s, session, gen, records, why)"]
    assert [l[:3] for l in m_lists if l[1] == "s20"] == [[20.006, "s20", 1]], m_lists
    hs = x["handshakes M started (s, why)"]
    assert [h[0] for h in hs if 20.0 <= h[0] < 60.0] == [20.0], hs           # none from 20.010 s until the reinstate
    assert len(hs) > 1 and hs[1][0] == 60.001, hs
    est = x["sessions Established (s, at, session, kind)"]
    assert [20.003, "H", "s20", "control-only"] in est and [20.004, "M", "s20", "normal"] in est, est
    assert [60.004, "H", "s60.001", "normal"] in est and [60.005, "M", "s60.001", "control-only"] in est, est
    assert [l for l in lists_h if l[0] == 60.008 and l[1] == "s60.001"], lists_h
    assert [[60.008, "pair", "198.19.0.5:51820"], [60.028, "pair", "X:p1"]] == [m for m in made if m[0] >= 60.0][:2], made
    assert door and door[0][3] == 60.03, door
    assert [f for f in sent if f[0] == 60.03 and f[1] == "s60.001" and f[2] == "HEAD" and f[3] == 60.004], sent
    assert x["M's GET_ENTRIES from behind the door (s, session)"] == [[60.031, "s60.005"]], x       # once
    assert [60.008, "H", "s60.005", "normal"] in est and [60.009, "M", "s60.005", "control-only"] in est, est
    gone = x["frames for a session M no longer holds, dropped and counted at M (s, session, frame)"]
    assert [g[2] for g in gone if g[:2] == [60.031, "s60.001"]] == ["HEAD", "HEAD", "HELD_END", "CAND_ACK"], gone
    assert [h[0] for h in hs] == [20.0, 60.001, 60.005, 60.033], hs
    assert [a[:2] for a in x["M's GET_HELD asks (s made, session, nonce)"]] == [[20.01, "s20"], [60.005, "s60.001"],
                                                                            [60.009, "s60.005"]], x
    assert x["the notice against M at H, given by M (s, session, verdict)"] == [[60.008, "s60.001", "refused: lifted"],
                                                                              [60.012, "s60.005", "refused: lifted"]], x
    sent = x["frames M sent (s, session, frame, made at if earlier)"]
    assert [f for f in sent if f[0] in (60.007, 60.011)] == [
        [60.007, "s60.001", "GET_HELD", 60.005], [60.007, "s60.001", "SUSPENSION", 60.005], [60.007, "s60.001", "CAND"],
        [60.011, "s60.005", "GET_HELD", 60.009], [60.011, "s60.005", "SUSPENSION", 60.009], [60.011, "s60.005", "CAND"]], sent
    assert x["M applied (s, head)"] == [[60.033, "E1"]], x
    assert [h for h in hs if h[0] == 60.033], hs
    assert [60.036, "H", "s60.033", "normal"] in est and [60.037, "M", "s60.033", "normal"] in est, est
    # control draft 147: an ask when the notice comes into force at M
    assert x["M's GET_HELD asks (s made, session, nonce)"][:1] == [[20.01, "s20", 1]], x


REQUIRED = ("M's list, both records, reaches H at 20.007 s. H probes X:p1 at once and it is Validated at 20.009 s; in "
            "that instant H sends the HEAD, the notice and the CAND_ACK. At 20.010 s the notice is in force at M, and M "
            "asks GET_HELD on that session (Control §7, draft 147); H's answer, a HEAD and the HELD_END, reaches M at "
            "20.012 s. M sends no new list for it: it would hold the same two records. No handshake starts from then "
            "until the reinstate. At 60 s H sends its new HEAD on the door and erases its end; at 60.001 s M, which "
            "does not hold that head, starts a handshake (Control §7, \"Back through the door\"): normal at H at 60.004 "
            "s, control-only at M at 60.005 s. On it M asks GET_HELD and gives the notice against itself, and as it "
            "gives that notice to H a first time, it starts a handshake with H at once (Control §7, draft 104): normal "
            "at H at 60.008 s, control-only at M at 60.009 s, where it takes the first one's place (K5P §5: one slot); "
            "on it M asks and gives the notice again, and starts no other handshake. H refuses the notice each time: it "
            "holds it lifted (Control §3.6). M's list on the first reaches H at 60.008 s, H's path to X:p1 is Validated "
            "at 60.030 s (the host record's path is made first, on a normal session, and this one 20 ms after it), and "
            "what H made on its two sessions goes then: on the first, the HEAD of 60.004 s, the answer to the ask of "
            "60.005 s and the CAND_ACK, which M drops, its end of that session being gone; on the second, the HEAD of "
            "60.008 s, the answer to the ask of 60.009 s and the CAND_ACK. M asks for the entry once, at 60.031 s, has "
            "it at 60.033 s and is no longer suspended. It starts a new handshake at that instant, and the session is "
            "normal at both ends at 60.037 s")

READINGS = [
    "the handshake's packets are carried one way each, 1 ms apart, with nothing lost and no INIT resent; a RESP and an "
    "ACK go to the source of the packet they answer (K5P); a session is named by M's INIT time",
    "M's first list on a session goes when H's observed for that session is known, at the response to M's first request "
    "there: on a limited session with a hub paths §7.1 'Sending' says so (60.007 and 60.011 s); on the normal session of "
    "20.004 s (M not told) it is a reading, and the row's time (20.007 s at H) is that",
    "H sends its HEAD to each new session (control §8.2) and, on the door, the notice in force against M, in that order, "
    "and every frame it has for a session waits for a Validated path in that session's table (paths §3: nothing but "
    "probes before its own token round trip); the CAND_ACK, 'at once', waits the same way",
    "M's notice is given on each session it makes while the notice is in force at it, after its GET_HELD (control §7: "
    "'every notice it holds in force it gives to each new session', 'it asks before it gives the hub the notice against "
    "itself'); the first time it sends the notice against itself to H it starts a handshake with H at once (control "
    "§7, draft 147: whatever the session). In this run that first time is at 60.005 s (the notice came to M on H's own "
    "session at 20.010 s, so it was passed on to no session then): M's second handshake of 60.005 s, as the row has it",
    "K5P §5 (draft 109): M's control-only session of 60.009 s takes the place of the one of 60.005 s in its slot, which "
    "is erased at M at that instant; what H sealed on its end of the older one reaches M at 60.031 s and is dropped and "
    "counted (K5P §6), so M asks for the entry once, on the newer session. H's two ends are normal sessions, and the "
    "older stays H's previous one",
    "control draft 147: M asks H GET_HELD when the notice comes into force at it (20.010 "
    "s) and on each later session while it is in force (60.005 s and 60.009 s); nothing is on hold, so each answer is "
    "whole at once; H's answer is its HEAD and HELD_END (control §8.1)",
    "'every session it holds but the one the notice came on' is read per peer: the session K5P §5 sends on (M's older "
    "session S0, a previous one at M, is not sent the notice at 20.010 s)",
    "H takes no keepalive, no measurement request (paths §6) and no 60-second HEAD into the run (the row names none); "
    "M's requests are the row's, paths §6's "
    "25 seconds, and paths §6's request with the first INIT of a handshake with a hub it holds a session with (sealed "
    "under its current session, which H has erased each time: lost)",
    "M's control-only sessions (60.005 and 60.009 s) have their own table at M, empty at first: its GET_HELD and the "
    "notice wait there for the response to M's first request, which validates its path to H's roster address, and go "
    "in that instant before its list (60.007 and 60.011 s); on its normal session of 20.004 s M uses the pair table, "
    "whose path to H is Validated throughout",
    "on the door H's table is the door's own (paths §1): it is erased with the door; H's pair table is empty from 1 s "
    "(admit no) until M's list on the normal session of 60.004 s; a request on a pair-table path goes under H's current "
    "session with M (from 60.008 s the one of 60.008 s), and M answers it on that session",
]


def pn63():
    x = pn63_run()
    check(x)
    doc = " ".join(__doc__.split("\n\n", 1)[1].split())
    return OrderedDict([("record", "pn63-the-door"),
                        ("spec rows", ["PN63 (paths draft 32, §7.1; K5P draft 109, §2; control drafts 146 and 147, §7)"]),
                        ("what", doc), ("required (§11)", REQUIRED), ("readings", READINGS), ("the run", x)])


RECORDS = (pn63,)
