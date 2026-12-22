"""Paths drafts 29 and 30, rows PN57 to PN61: a member's NAT gives it another address in the middle of a session (§6, the
25 seconds of a path to a hub and the request with a handshake's first INIT; §7.1, a hub's changed report and the
candidate for one peer; §9, "The machine's address changes outside it"), on a clock of whole milliseconds.

M is a member behind a NAT, its interface 198.19.0.5:51820. Its hubs have public addresses: H (or H1) 198.18.1.1:51820
and H2 198.18.1.2:51820. M's normal session with each hub is Established, and its path to each hub's roster address is
Validated, each with observed X1:p1 (198.18.0.10:40001), which is M's hub-reported address and each hub's path in use to
M. Every packet is 1 ms on its way. The NAT begins to send M's packets from its new address at a given second; from then
what a hub sends to X1:p1 is lost. The new address is X1:p2 (198.18.0.10:40002, the same IP) or X2:p2 (198.18.0.20:40002,
another IP).
PN57: H only. M's last request went at 0 s and was answered; M's list was last sent before 0 s. M sends H a control
frame that is not a CAND at 5, 10, 15 and 20 s; H answers each 1 ms after it arrives, to its path in use. At 11 s the
NAT moves M to X1:p2.
PN58: as PN57, but M sends H no control frame at those times. At 1 s the NAT moves M to X1:p2. At 2 s M sends H a
non-empty packet, the first since a packet from H last authenticated at M (the response of 0.002 s); H sends nothing
in answer.
PN59: as PN57 with its request at 0 s, but M sends H nothing non-empty before 25 s, and the NAT moves M to X1:p2 at 2 s.
M has a normal session with a member P, with traffic, and one path to P: the relayed path through H. Its requests after
2 s went unanswered and it went to Probing at 4.5 s, so its schedule has requests due at 5.5, 7.5, 11.5, 19.5 and 35.5
s. P answers each request that reaches it.
PN60: as PN57, but the NAT moves M to X2:p2 at 11 s.
PN61: H1 and H2. M's last request to H1 went at 0 s and its last to H2 at 10 s, both answered; M's list was last sent
before 0 s; M sends the hubs nothing non-empty. At 11 s the NAT moves M to X2:p2."""

import heapq
from collections import OrderedDict

from . import pathsm as PM
from .pathsclock import PROBING_RESTART, rto_ms

X1P1, X1P2, X2P2 = ("198.18.0.10", 40001), ("198.18.0.10", 40002), ("198.18.0.20", 40002)
NAMES = {X1P1: "X1:p1", X1P2: "X1:p2", X2P2: "X2:p2"}
HUB_ADDR = {"H": ("198.18.1.1", 51820), "H1": ("198.18.1.1", 51820), "H2": ("198.18.1.2", 51820)}
M_HOST = ("198.19.0.5", 51820)
LAT = 1
HUB_REQ_EVERY = 25000          # §6 (draft 29): on a path to a hub, a request when none has gone for 25 s
DEAD_AFTER = 15000             # K5P §5
ASK_WAIT = 3000                # §2: a request is outstanding for 3 s
H_SRTT_US, H_RTTVAR_US = 2000, 1000     # each hub's measurement of its path to M before 0 s (a reading)


def nm(a):
    return NAMES.get(a, "%s:%d" % a)


# ------------------------------------------------------------------------------------------------------------- M

class Member:
    """M's rules, each a method of its own so a test can put a mutation in its place."""

    def __init__(self, W, hubs, last_req):
        self.W = W
        self.pm = PM.Machine("M", [M_HOST[0]], hubs=[(h, HUB_ADDR[h]) for h in hubs])
        for h in hubs:
            self.pm.hub_reports[h] = X1P1
        self.pm.hub_reported = X1P1
        self.hubs = list(hubs)
        self.paths = OrderedDict((h, {"state": "Validated", "last_req": last_req[h], "last_sent": last_req[h],
                                      "out": {}, "latest": ("accepted", X1P1), "last_accepted": X1P1}) for h in hubs)
        self.asked = OrderedDict()                # token -> (hub, sent): asks of draft 30's rule, waited for
        self.list_due = False
        self.gen = 1
        self.sent_lists = {h: self.build_list(h) for h in hubs}       # the list in force at each hub before 0 s
        self.lists = []                           # [t, to, gen, records]
        self.requests, self.responses, self.drops = [], [], []
        self.first_nonempty = None                # K5P: the first non-empty packet sent since one authenticated here
        self.handshakes = []
        self.awaiting_hub_request = set()         # hubs sent a new list whose first request has not come
        self.relayed = None
        self.n = 0

    def line(self, *w):
        self.W.line("M", *w)

    # ---- the rules
    def request_due(self, p):
        """§6 (draft 29): the 25 seconds count from the last probe request on that path, whatever else was sent."""
        return self.W.t - p["last_req"] >= HUB_REQ_EVERY

    def request_with_init(self):
        """§6 (draft 29): a handshake with a hub it holds a session with sends a request with the first INIT."""
        return True

    def asks_on_report_change(self):
        """§7.1 (draft 30): a hub's changed report asks the other hubs at once; the list waits for their answers."""
        return True

    def restarts_relayed(self):
        """§9 (draft 29): the first request from a hub after a new list was sent it restarts the relayed paths' schedule."""
        return True

    def address_check(self, observed):
        """§2: the check is made against the hub-reported address as it stood when the response came; the response is
        that hub's report whether or not it passes (§7.1)."""
        return self.pm.address_ok(observed[0], True)

    def peer_candidate(self, h):
        """§7.1 (draft 30): the observed of the latest response on that path, if it was accepted."""
        kind, obs = self.paths[h]["latest"]
        return obs if kind == "accepted" else None

    # ---- probing hubs
    def request(self, h, why):
        self.n += 1
        tok = self.n
        p = self.paths[h]
        p["out"][tok] = self.W.t
        p["last_req"] = p["last_sent"] = self.W.t
        self.requests.append([self.W.t / 1000.0, h, why])
        self.line("REQUEST to", h, why, "(80 bytes)")
        self.W.m_send(h, ("REQ", tok))
        return tok

    def on_response(self, h, tok, observed):
        p = self.paths[h]
        sent = p["out"].pop(tok, None)
        if sent is None or self.W.t - sent > ASK_WAIT:
            self.line("DROP a response from", h, "(no request outstanding)")
            return
        self.authenticated()
        before = self.pm.hub_reports.get(h)
        reported_before = self.pm.hub_reported
        ok = self.address_check(observed)         # against the hub-reported address before this response
        self.pm.hub_report(self.W.t, h, observed)
        self.responses.append([self.W.t / 1000.0, h, nm(observed), "accepted" if ok else "fails the address check"])
        if ok:
            p["latest"] = ("accepted", observed)
            p["last_accepted"] = observed
            self.line("RESPONSE from", h, "observed", nm(observed), ": accepted")
        else:
            p["latest"] = ("failed", observed)
            self.drops.append([self.W.t / 1000.0, h, nm(observed)])
            self.line("RESPONSE from", h, "observed", nm(observed), ": fails the address check: dropped and counted, "
                      "validates nothing; it is", h + "'s report")
        if self.pm.hub_reported != reported_before:
            self.line("hub-reported address:", nm(self.pm.hub_reported) if self.pm.hub_reported else "none")
        self.asked.pop(tok, None)
        changed = before is not None and before != observed
        self.on_reports(h, changed, self.pm.hub_reported != reported_before)
        self.maybe_list()

    def on_reports(self, h, report_changed, reported_changed):
        if self.asks_on_report_change():
            if not report_changed:
                return
            self.line(h + "'s report has changed")
            for o in self.hubs:
                if o != h and self.paths[o]["state"] in ("Validated", "Suspect"):
                    tok = self.request(o, "(asked at once: %s's report changed, paths draft 30)" % h)
                    self.asked[tok] = (o, self.W.t)
            self.list_due = True
        elif reported_changed:
            self.list_due = True

    def maybe_list(self):
        if not self.list_due or self.asked:
            return
        self.list_due = False
        self.gen += 1
        sent = False
        for h in self.hubs:
            lst = self.build_list(h)
            if lst != self.sent_lists[h]:
                self.sent_lists[h] = lst
                self.lists.append([self.W.t / 1000.0, h, self.gen, [nm(a) for _r, a in lst]])
                self.line("LIST gen", self.gen, "to", h, ":", ", ".join("%s %s" % (r, nm(a)) for r, a in lst))
                self.W.m_send(h, ("CAND", self.gen, lst))
                self.awaiting_hub_request.add(h)
                sent = True
        if not sent:
            self.gen -= 1
            self.line("the list is rebuilt and has not changed: not sent")

    def build_list(self, h):
        out = [("host", M_HOST)]
        if self.pm.hub_reported is not None:
            out.append(("reflexive", self.pm.hub_reported))
        c = self.peer_candidate(h)
        if c is not None and all(a != c for _r, a in out):
            out.append(("for %s only" % h, c))
        return out

    # ---- what M sends besides
    def nonempty(self, h, what):
        if self.first_nonempty is None:
            self.first_nonempty = self.W.t
        self.paths[h]["last_sent"] = self.W.t
        self.line("sends", h, what)
        self.W.m_send(h, ("CTRL", what))

    def authenticated(self):
        self.first_nonempty = None

    def handshake(self, h):
        """K5P's DEAD_AFTER has fired: a handshake with H; with its first INIT, a request on each path to H."""
        self.handshakes.append(self.W.t / 1000.0)
        self.line("DEAD_AFTER: starts a handshake with", h, "(INIT)")
        self.W.m_send(h, ("INIT",))
        if self.request_with_init():
            p = self.paths[h]
            if p["state"] in ("Validated", "Suspect"):
                self.request(h, "(with the first INIT of a handshake with a hub it holds a session with, paths draft 29)")

    # ---- what a hub sends M
    def from_hub(self, h, f):
        kind = f[0]
        if kind == "RESP":
            self.on_response(h, f[1], f[2])
        elif kind == "HREQ":
            self.authenticated()
            self.line("REQUEST from", h, ": answered")
            self.W.m_send(h, ("HRESP", f[1]))
            if h in self.awaiting_hub_request:
                self.awaiting_hub_request.discard(h)
                if self.restarts_relayed():
                    self.restart_relayed(h)
        elif kind == "ANSWER":
            self.authenticated()
            self.line("an answer from", h)
        elif kind == "RESPONSE-HS":
            self.authenticated()
            self.line("RESP from", h, ": the handshake goes on")
        elif kind == "RELAYED-RESP":
            r = self.relayed
            if r is not None and r["state"] != "Validated":
                r["state"] = "Validated"
                r["validated_at"] = self.W.t / 1000.0
                self.line("the relayed path to P through", h, "is Validated (a response through H)")

    # ---- the relayed path to P (PN59)
    def relayed_request(self, why):
        r = self.relayed
        r["sent"].append(self.W.t / 1000.0)
        self.line("REQUEST on the relayed path to P", why)
        self.W.m_relay(r["hub"])

    def restart_relayed(self, h):
        r = self.relayed
        if r is None or r["hub"] != h:
            return
        if r["state"] == "Probing":
            self.line("the first request from", h, "since its new list: the relayed path's schedule starts again")
            r["gaps"], r["i"] = list(PM.GAPS_MS), 0
            self.relayed_request("(the schedule, from its first request)")
            r["next"] = self.W.t + r["gaps"][0]
        elif r["state"] in ("Validated", "Suspect"):
            self.relayed_request("(at once: the first request from %s since its new list)" % h)

    # ---- each millisecond
    def tick(self):
        t = self.W.t
        for h, p in self.paths.items():
            if p["state"] in ("Validated", "Suspect") and self.request_due(p):
                self.request(h, "(none on this path for 25 s, paths draft 29)")
        for tok, (o, sent) in list(self.asked.items()):
            if t - sent >= ASK_WAIT:
                del self.asked[tok]
                self.line("the ask of", o, "is over (3 s)")
                self.maybe_list()
        if self.first_nonempty is not None and t - self.first_nonempty >= DEAD_AFTER and not self.handshakes:
            self.handshake(self.hubs[0])
        r = self.relayed
        if r is not None and r["state"] == "Probing" and t >= r["next"]:
            self.relayed_request("(the schedule)")
            r["i"] = min(r["i"] + 1, len(r["gaps"]) - 1)
            r["next"] = t + r["gaps"][r["i"]]


# ------------------------------------------------------------------------------------------------------------- a hub

class Hub:
    """A hub's end, so far as these rows need: it answers requests to their source and control frames on its path in
    use; it applies M's list (a new address validated by its own token round trip, the path in use probed, §6); a request
    unanswered at its rto makes a Validated path Suspect, and the path in use moves to a Validated one (§4, §5); a path
    that M's list no longer names is erased when it fails; it forwards M's relayed datagrams from a validated address."""

    def __init__(self, W, name):
        self.W, self.name = W, name
        self.paths = OrderedDict([(X1P1, self.new_path("Validated", True))])
        self.in_use = X1P1
        self.n = 0

    @staticmethod
    def new_path(state, listed):
        return {"state": state, "listed": listed, "out": {}, "suspect_at": None, "next_req": None, "next_probe": None,
                "i": 0, "rto": rto_ms(H_SRTT_US, H_RTTVAR_US)}

    def line(self, *w):
        self.W.line(self.name, *w)

    def request(self, addr, why):
        self.n += 1
        p = self.paths[addr]
        p["out"][self.n] = self.W.t
        self.line("REQUEST to", nm(addr), why)
        self.W.h_send(self.name, addr, ("HREQ", self.n))

    def receive(self, src, f):
        kind = f[0]
        if kind == "REQ":
            self.W.h_send(self.name, src, ("RESP", f[1], src))
        elif kind == "CTRL":
            self.W.at(self.W.t + 1, lambda: self.W.h_send(self.name, self.in_use, ("ANSWER",)))
        elif kind == "INIT":
            self.W.h_send(self.name, src, ("RESPONSE-HS",))
        elif kind == "CAND":
            self.apply_list(f[1], f[2])
        elif kind == "HRESP":
            for addr, p in self.paths.items():
                if f[1] in p["out"]:
                    del p["out"][f[1]]
                    if p["state"] != "Validated":
                        p["state"] = "Validated"
                        self.line("path to", nm(addr), "Validated (its own token round trip)")
                        if self.in_use not in self.paths:
                            self.in_use = addr
                            self.line("its path in use to M is now", nm(addr))
                    break
        elif kind == "RELAY":
            p = self.paths.get(src)
            if p is None or p["state"] not in ("Validated", "Suspect"):
                self.line("drops a relayed datagram from", nm(src), "(not a validated address of M's)")
                return
            self.W.at(self.W.t + 1, lambda: self.W.at(self.W.t + 1, self.relay_back))   # to P, and P's response back

    def relay_back(self):
        self.W.h_send(self.name, self.in_use, ("RELAYED-RESP",))

    def apply_list(self, gen, records):
        listed = {a for r, a in records if r != "host"}
        self.line("applies M's list gen", gen, ":", ", ".join(nm(a) for a in sorted(listed)))
        for addr, p in self.paths.items():
            p["listed"] = addr in listed
        for addr in sorted(listed):
            if addr not in self.paths:
                self.paths[addr] = self.new_path("Probing", True)
                self.paths[addr]["next_probe"] = self.W.t
        if self.in_use in self.paths:
            self.request(self.in_use, "(its path in use, M's list having changed, §6)")

    def tick(self):
        t = self.W.t
        for addr, p in list(self.paths.items()):
            if p["state"] == "Probing" and p["next_probe"] is not None and t >= p["next_probe"]:
                self.request(addr, "(a listed address, validated by its own token round trip)")
                p["i"] = min(p["i"] + 1, len(PM.GAPS_MS) - 1)
                p["next_probe"] = t + PM.GAPS_MS[p["i"] - 1]
            if p["state"] == "Validated":
                for n, sent in list(p["out"].items()):
                    if sent + p["rto"] <= t:
                        del p["out"][n]
                        p["state"], p["suspect_at"], p["next_req"] = "Suspect", t, t + max(p["rto"] // 2, 50)
                        self.line("path to", nm(addr), "Suspect (a request unanswered at its rto, %d ms)" % p["rto"])
                        if addr == self.in_use:
                            self.failover()
                        break
            elif p["state"] == "Suspect":
                if t - p["suspect_at"] >= max(3 * p["rto"], 1000):
                    if not p["listed"]:
                        del self.paths[addr]
                        self.line("path to", nm(addr), "fails; M's list no longer names it: erased")
                        if addr == self.in_use:
                            self.in_use = None            # no path in use until one is Validated
                        continue
                    p["state"], p["next_probe"], p["i"] = "Probing", t + PROBING_RESTART[0], 0
                    self.line("path to", nm(addr), "Probing")
                elif t >= p["next_req"]:
                    self.request(addr, "(Suspect)")
                    p["next_req"] = t + max(p["rto"] // 2, 50)

    def failover(self):
        for addr, p in self.paths.items():
            if p["state"] == "Validated" and addr != self.in_use:
                self.in_use = addr
                self.line("its path in use to M is now", nm(addr))
                return


# ------------------------------------------------------------------------------------------------------------- the world

class World:
    def __init__(self, hubs, last_req, nat_at, new_addr, member_cls=Member):
        self.t, self.q, self.seq = 0, [], 0
        self.lines = []
        self.nat_at, self.new_addr = nat_at, new_addr
        self.hubs = OrderedDict((h, Hub(self, h)) for h in hubs)
        self.M = member_cls(self, hubs, last_req)
        self.sent_to_old = []                     # [t, hub] what a hub sent to X1:p1 after the NAT moved

    def at(self, t, fn):
        heapq.heappush(self.q, (t, self.seq, fn))
        self.seq += 1

    def line(self, who, *w):
        self.lines.append([self.t / 1000.0, who] + [str(x) for x in w])

    def m_addr(self):
        return self.new_addr if self.t >= self.nat_at else X1P1

    def m_send(self, h, f):
        src = self.m_addr()
        self.at(self.t + LAT, lambda: self.hubs[h].receive(src, f))

    def m_relay(self, h):
        src = self.m_addr()
        self.at(self.t + LAT, lambda: self.hubs[h].receive(src, ("RELAY",)))

    def h_send(self, h, dst, f):
        if dst != self.m_addr():
            if dst == X1P1 and self.t >= self.nat_at:
                self.sent_to_old.append([self.t / 1000.0, h, f[0]])
            return                                # lost: the NAT no longer maps it to M
        self.at(self.t + LAT, lambda: self.M.from_hub(h, f))

    def run(self, until_ms, script=()):
        for t, fn in script:
            self.at(t, fn)
        for t in range(0, until_ms + 1):
            self.t = t
            while self.q and self.q[0][0] <= t:
                _t, _s, fn = heapq.heappop(self.q)
                fn()
            self.M.tick()
            for h in self.hubs.values():
                h.tick()

    def record(self):
        M = self.M
        out = OrderedDict([
            ("M's requests to hubs (t, hub, why)", M.requests),
            ("responses at M (t, hub, observed, verdict)", M.responses),
            ("responses dropped and counted (t, hub, observed)", M.drops),
            ("lists M sent (t, to, gen, records)", M.lists),
            ("handshakes M started (t)", M.handshakes),
            ("what a hub sent to X1:p1 after the NAT moved (t, hub, frame)", self.sent_to_old),
            ("M's hub-reported address at the end", nm(M.pm.hub_reported) if M.pm.hub_reported else None),
            ("each hub's paths to M at the end (address, state)", OrderedDict(
                (h, [[nm(a), p["state"]] for a, p in hub.paths.items()]) for h, hub in self.hubs.items())),
            ("each hub's path in use to M at the end", OrderedDict(
                (h, nm(hub.in_use) if hub.in_use else None) for h, hub in self.hubs.items())),
        ])
        if M.relayed is not None:
            out["the relayed path to P: requests (t)"] = M.relayed["sent"]
            out["the relayed path to P: Validated at"] = M.relayed.get("validated_at")
        out["lines (t, who, what)"] = self.lines
        return out


# ------------------------------------------------------------------------------------------------------------- the rows

def pn57_run(cls=Member):
    W = World(["H"], {"H": 0}, 11000, X1P2, cls)
    W.run(30000, [(t, (lambda: W.M.nonempty("H", "a control frame (not a CAND)"))) for t in (5000, 10000, 15000, 20000)])
    return W.record()


def check_57(x):
    reqs = x["M's requests to hubs (t, hub, why)"]
    assert [r[:2] for r in reqs] == [[25.0, "H"]], reqs                  # though a control frame went at 20 s
    assert x["responses at M (t, hub, observed, verdict)"] == [[25.002, "H", "X1:p2", "accepted"]], x
    assert x["lists M sent (t, to, gen, records)"] == [[25.002, "H", 2, ["198.19.0.5:51820", "X1:p2"]]], x
    assert x["M's hub-reported address at the end"] == "X1:p2", x
    assert x["handshakes M started (t)"] == [], x


def pn58_run(cls=Member):
    W = World(["H"], {"H": 0}, 1000, X1P2, cls)
    W.run(26000, [(2000, lambda: W.M.nonempty("H", "a non-empty packet"))])
    return W.record()


def check_58(x):
    assert x["handshakes M started (t)"] == [17.0], x
    reqs = x["M's requests to hubs (t, hub, why)"]
    assert [r[:2] for r in reqs] == [[17.0, "H"]], reqs                  # none at 25 s: the 25 s count from 17 s
    assert x["responses at M (t, hub, observed, verdict)"] == [[17.002, "H", "X1:p2", "accepted"]], x
    assert x["lists M sent (t, to, gen, records)"] == [[17.002, "H", 2, ["198.19.0.5:51820", "X1:p2"]]], x


def pn59_run(cls=Member):
    W = World(["H"], {"H": 0}, 2000, X1P2, cls)

    def probing():
        W.M.relayed = {"hub": "H", "state": "Probing", "sent": [], "gaps": list(PROBING_RESTART), "i": 0,
                       "next": 5500}
        W.line("M", "the relayed path to P through H goes to Probing (its requests since 2 s unanswered)")
    W.run(37000, [(4500, probing)])
    return W.record()


def check_59(x):
    reqs = x["M's requests to hubs (t, hub, why)"]
    assert [r[:2] for r in reqs] == [[25.0, "H"]], reqs
    assert x["responses at M (t, hub, observed, verdict)"] == [[25.002, "H", "X1:p2", "accepted"]], x
    assert x["lists M sent (t, to, gen, records)"][0][:2] == [25.002, "H"], x
    sent = x["the relayed path to P: requests (t)"]
    assert sent[:4] == [5.5, 7.5, 11.5, 19.5], sent
    assert sent[4:] == [25.004, 25.304], sent                            # the schedule starts again at H's request
    assert x["the relayed path to P: Validated at"] == 25.308, x


def pn60_run(cls=Member):
    W = World(["H"], {"H": 0}, 11000, X2P2, cls)
    W.run(51000, [(t, (lambda: W.M.nonempty("H", "a control frame (not a CAND)"))) for t in (5000, 10000, 15000, 20000)])
    return W.record()


def check_60(x):
    assert x["responses at M (t, hub, observed, verdict)"][:2] == [
        [25.002, "H", "X2:p2", "fails the address check"], [50.002, "H", "X2:p2", "accepted"]], x
    assert x["responses dropped and counted (t, hub, observed)"] == [[25.002, "H", "X2:p2"]], x
    assert x["lists M sent (t, to, gen, records)"] == [[25.002, "H", 2, ["198.19.0.5:51820", "X2:p2"]]], x
    assert [r[:2] for r in x["M's requests to hubs (t, hub, why)"]] == [[25.0, "H"], [50.0, "H"]], x
    erased = [l for l in x["lines (t, who, what)"] if l[1] == "H" and "erased" in l[-1]]
    assert len(erased) == 1, erased
    assert all(s[0] <= erased[0][0] for s in x["what a hub sent to X1:p1 after the NAT moved (t, hub, frame)"]), x
    assert x["each hub's paths to M at the end (address, state)"]["H"] == [["X2:p2", "Validated"]], x


def pn61_run(cls=Member):
    W = World(["H1", "H2"], {"H1": 0, "H2": 10000}, 11000, X2P2, cls)
    W.run(36000)
    return W.record()


def check_61(x):
    reqs = [r[:2] for r in x["M's requests to hubs (t, hub, why)"]]
    assert reqs == [[25.0, "H1"], [25.002, "H2"], [25.004, "H1"]], reqs   # none to H2 at 35 s
    assert x["responses at M (t, hub, observed, verdict)"] == [
        [25.002, "H1", "X2:p2", "fails the address check"], [25.004, "H2", "X2:p2", "accepted"],
        [25.006, "H1", "X2:p2", "accepted"]], x
    assert x["lists M sent (t, to, gen, records)"] == [
        [25.006, "H1", 2, ["198.19.0.5:51820", "X2:p2"]], [25.006, "H2", 2, ["198.19.0.5:51820", "X2:p2"]]], x


ROWS = OrderedDict([
    ("PN57", ("pn57-busy-member-learns-its-address", pn57_run, check_57,
              "paths draft 29, §6: on a path to a hub the 25 seconds count from the last probe request",
              "at 25 s M sends a request of the smallest size on that path, though it sent a control frame there at 20 "
              "s. H's response reaches M at 25.002 s with observed X:p2: it passes the address check (its IP is M's "
              "hub-reported one) and is accepted; H's report and M's hub-reported address are now X:p2, and M's list is "
              "rebuilt and sent to H at once, with X:p2 as its reflexive record")),
    ("PN58", ("pn58-request-with-the-handshake", pn58_run, check_58,
              "paths draft 29, §6: a request with the first INIT of a handshake with a hub it holds a session with",
              "K5P's DEAD_AFTER fires at M at 17 s and M starts a handshake with H. With the first INIT, at 17 s, M sends "
              "a request of the smallest size on its path to H, sealed under the session it holds. H's response reaches "
              "M at 17.002 s with observed X:p2, and M's list is rebuilt and sent as in PN57. No request falls due at 25 "
              "s: the 25 seconds count from 17 s")),
    ("PN59", ("pn59-relaying-starts-again", pn59_run, check_59,
              "paths draft 29, §9: the first request from a hub after a new list restarts the relayed paths' schedule",
              "M's request to H at 25 s is answered at 25.002 s; M sends H its new list, which reaches H at 25.003 s. H "
              "applies it and probes X:p2; that request reaches M at 25.004 s and M answers it. It is the first request "
              "from H since M sent the list: the relayed path's schedule starts again, with requests at 25.004, 25.304 "
              "and 25.604 s, then at gaps of 1, 2, 4 ... seconds, until one is answered. The path is Validated by the "
              "first of them whose response H sends to X:p2, which is every one from the moment H's path to X:p1 is "
              "Suspect or gone")),
    ("PN60", ("pn60-another-ip", pn60_run, check_60,
              "paths draft 30, §7.1: the candidate for one peer follows its latest response",
              "M's request goes at 25 s. H's response reaches M at 25.002 s with observed X2:p2 and fails the address "
              "check: it is dropped and counted and validates nothing, and M's path to H stays Validated. It is H's "
              "report all the same, and with one hub M's hub-reported address is now X2:p2; the list is rebuilt and sent "
              "at once, and its one reflexive record is X2:p2. X1:p1 is not in it. H applies the list and probes X2:p2 "
              "and its path in use; its path to X1:p1 is no longer listed, goes unanswered and is erased when it fails, "
              "and H sends nothing to X1:p1 after that. M's next request to H is answered with X2:p2 and accepted (at 50 "
              "s)")),
    ("PN61", ("pn61-two-hubs-another-ip", pn61_run, check_61,
              "paths draft 30, §7.1: a hub's changed report asks the other hubs, and the list waits for their answers",
              "at 25 s M's request to H1 goes; at 25.002 s H1's response comes with X2:p2 and fails the address check; "
              "M has no hub-reported address; M sends a request to H2 at 25.002 s, and no list yet. At 25.004 s H2's "
              "response comes with X2:p2 and is accepted; M's hub-reported address is X2:p2; M sends a request to H1 at "
              "25.004 s. At 25.006 s H1's response is accepted, and nobody is asked: the list is rebuilt and sent at "
              "25.006 s, to both hubs, with X2:p2 as its one reflexive record. M's request to H2 due at 35 s does not "
              "go")),
])

READINGS = [
    "Addresses: the row's X:p1 is X1:p1 (198.18.0.10:40001) and X:p2 is X1:p2 (198.18.0.10:40002), the same IP; PN60 and "
    "PN61's X1:p1 and X2:p2 are 198.18.0.10:40001 and 198.18.0.20:40002. M's host record (198.19.0.5:51820, behind the "
    "NAT) is in each list; what a hub does with it is not run, and no row rests on it",
    "Every packet is 1 ms on its way; a relayed datagram is 1 ms from M to H, from H to P, from P to H and from H to M. "
    "Each hub's measurement of its path to M before 0 s is srtt 2 ms, rttvar 1 ms (§6), so its rto there is 25 ms",
    "A hub answers a request to its source (§2), a control frame and a relayed datagram on its path in use (§5); it "
    "takes no address from where a packet came from (§7.1). It applies M's list at once: a listed address it holds no "
    "path to is validated by its own token round trip (§3's schedule), and its path in use is probed (§6, draft 29). A "
    "request unanswered at its rto makes a Validated path Suspect (§4), and the path in use moves to a Validated path "
    "(§5); a path M's list no longer names is erased when it fails, at max(3 x rto, 1 s) in Suspect",
    "K5P's DEAD_AFTER is taken as 15 s after the first non-empty packet M sends since one authenticated from that hub "
    "(K5P §5); a probe response, a hub's request, an answer and a RESP each count as authenticated there. The "
    "handshake's other packets are not carried; its RESP comes back to the INIT's source",
    "PN59: the relayed path's history before 4.5 s is the row's; from 4.5 s its schedule is §4's restart at its 1-second "
    "gap (5.5, 7.5, 11.5, 19.5, 35.5 s); a restart by §9's rule is §3's schedule from its first request (0, 0.3, 0.6 s, "
    "then gaps of 1, 2, 4 ... s). M's list goes to its hubs; its copy to P is not followed",
    "No list is held back by §7.1's 5 seconds: M's last list went before 0 s",
]


ROW_READINGS = {
    "PN59": ["§8's sizes are outside the run: no size is modelled on any path here, and the row gives no hub's figure "
             "(Relay §5). The relayed path to P has the size of the hub's figure, at least 1232; what M sends on it by §8 "
             "once it is Validated again at 25.308 s (a measurement, or a probe of another size) is not run, and the "
             "record lists only the probing schedule's requests"],
}


def _record(row):
    name, run, check, rule, required = ROWS[row]
    x = run()
    check(x)
    doc = __doc__.split("\n\n", 1)[1]
    head = doc.split("PN57:")[0]
    part = doc.split(row + ":")[1]
    for other in ROWS:
        if other != row and other + ":" in part:
            part = part.split(other + ":")[0]
    return OrderedDict([("record", name), ("spec rows", ["%s (%s)" % (row, rule)]),
                        ("what", " ".join((head + row + ":" + part).split())), ("required (§11)", required),
                        ("readings", READINGS + ROW_READINGS.get(row, [])), ("the run", x)])


def pn57():
    return _record("PN57")


def pn58():
    return _record("PN58")


def pn59():
    return _record("PN59")


def pn60():
    return _record("PN60")


def pn61():
    return _record("PN61")


RECORDS = (pn57, pn58, pn59, pn60, pn61)
