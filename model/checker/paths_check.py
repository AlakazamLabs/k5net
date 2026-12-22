#!/usr/bin/env python3
"""An explicit-state check of the path rules (spec/k5p-paths-v1.md draft 13) for the
properties PA1 to PA4 of its section 12, PA6 and PA8.

THREE PARTS, AND WHY.
  1. THE MONITOR (class Monitor). The properties, written once, over a TRACE: the events
     a path manager is given and the things it does, one text line each. The monitor
     knows nothing of any manager's state. From the trace alone it works out which
     addresses are in the peer's list in force, which have had a token round trip and
     how long ago anything authenticated on them, how many requests went to each IP
     address in each 60 seconds, and judges every output line against that. So the same
     monitor judges the rule model below and a real implementation's traces.
  2. THE RULE MODEL (class Manager). A small manager written from the spec's rules. It
     is NOT a second implementation: it has no probing schedule, no round-trip estimate,
     no keepalives, no path choice. Whenever the spec lets a manager send, the model lets
     the environment decide whether it does. So it covers every schedule a correct
     manager could follow, and checks only that nothing it MAY do breaks a property.
  3. THE EXPLORATION. Every sequence of events over the alphabet, to the end of the state
     space, for the configurations below; then each MUTATION (the model with one rule
     broken) must be caught by the monitor, or the monitor is too weak there.

WHAT IS TAKEN AS GIVEN (K5P's results; not checked here, and listed so in RESULTS.md):
  - only a holder of a session's keys makes a packet that authenticates on it;
  - a replay never authenticates, so a replay is not an event at all;
  - each direction of a session has its own key (a packet turned back at its sender
    never authenticates there), so the machine's own requests never come back as events.
For a LIMITED session with a member the attacker is taken to hold the keys (anyone with
the peer's X25519 key can open a restricted session, K5P 8.5).

ONE THING MADE HARDER THAN IT IS. A probe's token is 16 random bytes inside a sealed
packet, so an attacker on a limited session can't know the token of a request sent under
the normal session. Here it is ALLOWED to: a response on the limited session may carry
any outstanding token. So the tables are shown to be kept apart by the rules themselves
(paths 1: "they never ... validate ... a path in the pair table"), not by the tokens.

HOW THE MONITOR READS THE PROPERTIES (changed after the outside audit, AUDIT-paths, and
again after the first replay against an implementation, when the 40 seconds of freshness
it then used turned out to be more than section 4 says):
  PA1  an IP packet or a control frame (a candidate list is one) goes to an address only
       if (a) it has had a token round trip in this table; (b) for a direct address on
       which nothing has authenticated for 30 seconds, a request goes to it in the same
       step, or one is already unanswered (section 4's row: the path turns Suspect);
       and (c) no smallest request to it has been unanswered, with nothing authenticating
       since, for more than 12 seconds (an rto of at most 3, then Suspect for at most 9:
       by then the path is Probing). After (c) only a new round trip counts.
  PA2  a request to an address that fails (a) or (c) is "on a path in Probing": smallest
       size, and counted in the 64 per IP address per 60 seconds, the last 8 for
       newcomers. A response: only to a request not yet answered, once, to where it came
       from, and never to a source whose IP ADDRESS is one of the machine's interface
       addresses.
  PA3  every destination is in the peer's list IN FORCE for that table (the newest list
       of the newest session of its class; an older list for 5 seconds more, while a new
       one may be waiting), or a granted relayed path, or the address a RESP came from
       IF AN INIT WAS SENT THERE, or a hub's roster address, or an address a hub's
       authenticated request came from on a normal session (paths 1, cause 4: the hub's
       other address, a Probing path validated only by its own round trip); or it is a KEPT path
       (7.1): one that passes PA1's (a) and (c) and on which something authenticated in
       the last 30 seconds FROM ITS OWN ADDRESS (draft 12). A limited-session list with
       more than 4 records is not a list at all (7.1: dropped whole).
  PA4  the pair table's round trips come only from normal sessions; a member's limited
       table takes no list; no IP packet under a limited session; WHAT THE MACHINE
       ADVERTISES: no list on a limited session
       unless the peer is a hub, and every address in a list it sends is an interface
       address, its hub-reported address, or one that same peer observed on a session of
       that table. THE HUB-REPORTED ADDRESS is worked out here, from the trace: the
       `observed` of each hub's latest response on a normal session that matched an
       outstanding request, passed or not (7.1); one hub's report, or the IP address
       two agree on; forgotten when the interface addresses change.
  TWO THINGS A TRACE CANNOT SHOW, so the monitor is looser there than the spec:
       the 12 seconds are the worst case whatever a path's rto (a path with an rto of
       200 ms should be Probing after 1.2 s); and a list that was replaced before it
       was applied still counts for 5 seconds, as if it had been in force.
       NOT JUDGED HERE: a limited table's limit of 4 direct paths when kept paths and a
       new list together would pass it. A trace doesn't say when a manager gave a kept
       path up, so a count of destinations would accuse a correct one. A list of more
       than 4 records is caught (PA3); the rest is for a test that reads the tables.
  PA6  a list changes a table only when it arrives inside an Established session of
       that table's class. In a trace that is PA3's "list in force", read strictly: a
       CAND line counts for a table only if its session is Established AT THAT LINE (a
       session that has ended, or was never made, gives no list, whatever its number
       says) and only for the table of that session's class. A manager that takes a
       list otherwise is caught at the first thing it sends to an address the list
       named: PA3 says no list gives it, and a PA6 line beside it says where the address
       did come from (a list outside a session, or the other class's list).
       NOT AN EVENT K5P ALLOWS, AND STILL GIVEN: nothing authenticates under a session
       that is not Established, so a correct daemon never hands its manager such a
       list. The exploration hands it over all the same (the family `late`), because a
       manager is a separate piece of code with a session number in its call, and a
       daemon that queues frames can deliver one after its session ended.
  PA8  the hint is a direct address that had a round trip on a normal session; it is
       erased when the peer leaves the roster; an INIT goes to the relayed path, to the
       hint (if it is under 10 minutes old or there is no relayed path), to a hub's
       roster address, or to a path Validated now, and nowhere else.

THE TRACE FORMAT. One event a line; `#` starts a comment. Lines beginning `>` are what the
manager did. Addresses are `ip:port`; `relay` is the relayed path.
  T <ms>                                    the clock (never goes back)
  IAMHUB                                    this machine is a hub
  LOCALS <addr> ...                         the machine's interface addresses
  HUB <peer> <addr>                         a hub and its roster address
  PEERUP <peer> / PEERGONE <peer>           a member enters or leaves the roster
  SESSUP <peer> <sid> normal|limited [resp=<addr>]     a session is Established
                                            (resp= : this machine initiated it, and the
                                            accepted RESP came from that address)
  SESSDOWN <peer> <sid>
  RELAYUP <peer> / RELAYDOWN <peer>         a relayed path is granted or closed
  CAND <peer> <sid> <gen> [<addr> ...]      a candidate list that authenticated
  REQ <peer> <sid> <from> <ctr> <token>     a probe request that authenticated
  RESP <peer> <sid> <from> <token> <observed>   a probe response that authenticated
  PACKET <peer> <sid> <from>                an IP packet that authenticated
  IPOUT <peer>                              an IP packet handed over to be sent
  > REQ <peer> <sid> <to> <token> <bytes>   the manager sent a request (bytes: plaintext)
  > RESP <peer> <sid> <to> <ctr> <token> <observed>     ... a response
  > DATA <peer> <sid> <to>                  ... an IP packet
  > CONTROL <peer> <sid> <to>               ... a control frame (not a candidate list)
  > CAND <peer> <sid> <to> [<addr> ...]     ... its own candidate list, and where it went
  > INIT <peer> <to>                        ... a handshake's INIT
  > HINT <peer> <addr>                      the hint was written
  > NOHINT <peer>                           the hint was erased
  RESET                                     (in a file of several sequences) a new machine

Usage:
  paths_check.py                    explore every configuration, then every mutation
  paths_check.py --monitor FILE     judge a trace (an implementation's), with the spec's numbers
  paths_check.py --walks FILE       also write input sequences for an implementation to replay
  paths_check.py --walks-only FILE  write those sequences and explore nothing (seconds, where
                                    the explorations take hours): what a gate runs. The walks
                                    are the same every time: 20 for each configuration, seeds
                                    0 to 19, each seed given to Python's random.Random; with
                                    --parallel N they are made in N processes and written in
                                    the same order
  paths_check.py --only A,C         (with any of the above) only these configurations
  paths_check.py --parallel N       the explorations in N processes
  paths_check.py --mutation-limit N a mutation's search stops at N states (150000)
"""
import hashlib
import pickle
import random
import sys
from collections import deque

SMALLEST = 48          # a smallest request's plaintext (paths 2)
TOKEN_MS = 3000        # a request is outstanding for 3 seconds (paths 2)
GRACE_MS = 5000        # one list is applied per 5 seconds: an older one may still be acted on


def ip_of(addr):
    return addr.rsplit(":", 1)[0]


class Numbers:
    """The numbers the properties use. The spec's: 64, 8 and 3 in any 60 seconds (paths
    3); 30 seconds of silence (section 4); 12 seconds for an unanswered request (an rto
    of at most 3 seconds, then Suspect for at most 9); a hint is used for an INIT while
    under 10 minutes old (section 9)."""

    def __init__(self, budget=64, reserve=8, newcomer=3, window=60000, silent=30000, lapse=12000, hint=600000):
        self.budget, self.reserve, self.newcomer = budget, reserve, newcomer
        self.window, self.silent, self.lapse, self.hint = window, silent, lapse, hint


def hub_report_of(reports):
    """7.1 (draft 13): one hub's report; or, of several, the IP address reported by the
    most hubs, if at least two report it and no other IP address has as many: the address
    of the first hub (by name) that reports it. None on a tie for the most, or if all
    differ."""
    if not reports:
        return None
    if len(reports) == 1:
        return next(iter(reports.values()))
    count = {}
    for a in reports.values():
        count[ip_of(a)] = count.get(ip_of(a), 0) + 1
    most = max(count.values())
    top = [ip for ip, n in count.items() if n == most]
    if most < 2 or len(top) != 1:
        return None
    return next(reports[h] for h in sorted(reports) if ip_of(reports[h]) == top[0])


_T, _F = "198.18.9.9:5", "198.18.8.8:5"
assert hub_report_of({}) is None
assert hub_report_of({"h1": _T}) == _T
assert hub_report_of({"h1": _T, "h2": _F}) is None
assert hub_report_of({"h1": _F, "h2": "198.18.9.9:6", "h3": _T}) == "198.18.9.9:6"     # 2 against 1
assert hub_report_of({"h1": _T, "h2": _T, "h3": _F, "h4": _F}) is None               # 2 and 2
assert hub_report_of({"h1": _F, "h2": _T, "h3": _T, "h4": _F, "h5": _T}) == _T       # 3 against 2
assert hub_report_of({"h1": _T, "h2": _T, "h3": _T, "h4": _T, "h5": _F}) == _T       # 4 against 1
assert hub_report_of({"h1": _T, "h2": _F, "h3": "198.18.7.1:5"}) is None             # all differ


class Monitor:
    """The properties over a trace. feed(line) returns the violations that line causes."""

    def __init__(self, numbers=None):
        self.n = numbers or Numbers()
        self.now = 0
        self.iamhub = False
        self.locals = frozenset()
        self.reports = {}         # hub -> the address its latest response reported
        self.hubs = {}            # peer -> roster address
        self.members = set()
        self.sessions = {}        # sid -> (peer, kind, resp address or None, order)
        self.order = 0
        self.relay = set()        # peers with a relayed path granted
        self.force = {}           # table -> the list in force (a frozenset)
        self.older = {}           # table -> [(a replaced list, the time it stops counting)]
        self.applied = {}         # table -> (sid, gen) of the list in force
        self.sent = {}            # token -> (table, to, time)
        self.tripped = {}         # table -> {destination: when something last authenticated on it}
        self.unans = {}           # (table, destination) -> when the oldest smallest request, unanswered
                                  # with nothing authenticating since, was sent
        self.owing = []           # (table, destination, kind): sent on a silent path; a request is owed
        self.ever = {}            # peer -> direct addresses that ever had a pair-table round trip
        self.seen_by = {}         # (peer, table) -> addresses that peer observed for this machine
        self.inits = {}           # peer -> addresses an INIT went to
        self.log = []             # (time, ip, peer): requests counted in the budget
        self.owed = {}            # (peer, sid, ctr) -> (from, token): requests not yet answered
        self.hubheard = {}        # table -> addresses a hub's request came from (1, cause 4)
        self.done = None          # the request answered last, to name a second answer
        self.hint = {}            # peer -> (address, when written)
        self.must_erase = None    # a peer that left the roster while it had a hint
        self.outside = {}         # peer -> addresses named in a list that came on a session not
                                  # Established (PA6): they are in no list in force

    # ---- helpers

    def table(self, sid):
        """The table a session's packets belong to (paths 1), or None."""
        if sid not in self.sessions:
            return None
        peer, kind = self.sessions[sid][0], self.sessions[sid][1]
        return (peer, "pair") if kind == "normal" else (peer, "limited", sid)

    def own_ips(self):
        return {ip_of(a) for a in self.locals}

    @property
    def reflex(self):
        return hub_report_of(self.reports)

    def usable(self, table, to):
        """PA1's (a) and (c): a round trip, and no request unanswered past the bound
        (sweep takes those away)."""
        return to in self.tripped.get(table, {})

    def caused(self, table, to):
        """One of the four causes of paths 1 holds now."""
        peer = table[0]
        if to == "relay":
            return peer in self.relay
        if peer in self.hubs and to == self.hubs[peer]:
            return True
        if peer in self.hubs and to in self.hubheard.get(table, ()):
            return True                 # 1, cause 4: an address a hub's request came from
        if to in self.inits.get(peer, ()) and table not in self.applied:
            # 1, cause 3: until a list arrives in that table; then it is a candidate's path.
            for sid, v in self.sessions.items():
                if v[2] == to and self.table(sid) == table:
                    return True
        if to in self.force.get(table, ()):
            return True
        return any(to in old for old, until in self.older.get(table, ()) if self.now < until)

    def sweep(self):
        """What time alone takes away: a path with a request unanswered past the bound
        is Probing (4); a kept path silent for 30 seconds is erased (7.1)."""
        for table in list(self.tripped):
            for to in list(self.tripped[table]):
                u = self.unans.get((table, to))
                lapsed = u is not None and self.now - u > self.n.lapse
                kept_out = to != "relay" and not self.caused(table, to) \
                    and self.now - self.tripped[table][to] >= self.n.silent
                if lapsed or kept_out:
                    del self.tripped[table][to]
                    self.unans.pop((table, to), None)
                if kept_out:
                    # Erased (7.1): a response to a request it still had out validates
                    # nothing, for the path is gone.
                    for tok in [t for t, v in self.sent.items() if (v[0], v[1]) == (table, to)]:
                        del self.sent[tok]

    def may_exist(self, table, to):
        """PA3: a cause of paths 1, or a kept path (7.1; sweep erases those gone silent)."""
        return self.caused(table, to) or (to != "relay" and self.usable(table, to))

    def forget(self, table):
        for d in (self.force, self.older, self.applied, self.tripped, self.hubheard):
            d.pop(table, None)
        self.seen_by.pop((table[0], table), None)
        for tok in [t for t, v in self.sent.items() if v[0] == table]:
            del self.sent[tok]
        self.unans = {k: v for k, v in self.unans.items() if k[0] != table}

    def arrived(self, sid, src):
        """Something authenticated from `src` on a session: its path, if it is Validated
        there, is alive now (section 4). It validates nothing."""
        table = self.table(sid)
        if table is not None and src in self.tripped.get(table, {}):
            self.tripped[table][src] = self.now
            self.unans.pop((table, src), None)

    def whence(self, table, to, bad):
        """PA6, beside a PA3 line: where an address that no list in force gives did come
        from, if the trace shows it."""
        if to in self.outside.get(table[0], ()):
            bad.append("PA6: %s was named to %s only in a list that came on a session not Established" % (to, table))
        for other, records in self.force.items():
            if other != table and other[0] == table[0] and other[1] != table[1] and to in records:
                bad.append("PA6: %s is in the list in force of %s, a table of the other class, not of %s" % (to, other, table))

    def nonprobe(self, kind, table, to, bad):
        """PA3 and PA1 for an IP packet, a control frame or a candidate list."""
        if not self.may_exist(table, to):
            bad.append("PA3: %s to %s, which no list in force, grant, RESP or roster gives %s" % (kind, to, table))
            self.whence(table, to, bad)
        if not self.usable(table, to):
            bad.append("PA1: %s to %s, which has no token round trip in %s, or failed since" % (kind, to, table))
        elif to != "relay" and self.now - self.tripped[table][to] >= self.n.silent and (table, to) not in self.unans:
            self.owing.append((table, to, kind))

    def flush(self):
        """At the end of a step's outputs: a request that was owed and did not come."""
        bad = ["PA1: %s to %s after %d s of silence, and no request with it" % (k, to, self.n.silent // 1000)
               for _, to, k in self.owing]
        self.owing = []
        return bad

    # ---- the trace

    def feed(self, line):
        line = line.split("#", 1)[0].strip()
        if not line:
            return []
        out = line.startswith(">")
        w = line.lstrip("> ").split()
        kind, a = w[0], w[1:]
        bad = []
        if not out:
            bad += self.flush()
        else:
            self.sweep()
        if not out and self.must_erase is not None:
            bad.append("PA8: the hint for %s was not erased when it left the roster" % self.must_erase)
            self.hint.pop(self.must_erase, None)
            self.must_erase = None
        if kind == "T":
            assert int(a[0]) >= self.now, "the clock went back"
            self.now = int(a[0])
            self.log = [e for e in self.log if self.now - e[0] < self.n.window]
            self.sent = {t: v for t, v in self.sent.items() if self.now - v[2] <= TOKEN_MS}
            for table in list(self.older):
                self.older[table] = [x for x in self.older[table] if self.now < x[1]]
            self.sweep()
        elif kind == "IAMHUB":
            self.iamhub = True
        elif kind == "LOCALS":
            gone = self.locals - frozenset(a)
            if frozenset(a) != self.locals:
                self.reports = {}       # 2: "since its addresses last changed"
            self.locals = frozenset(a)
            if gone:
                # A path from a vanished local address is erased (4). This trace format
                # has one local address at a time, so every direct path goes.
                for table in self.tripped:
                    self.tripped[table] = {k: v for k, v in self.tripped[table].items() if k == "relay"}
                self.sent = {t: v for t, v in self.sent.items() if v[1] == "relay"}
                self.unans = {k: v for k, v in self.unans.items() if k[1] == "relay"}
        elif kind == "HUB":
            self.hubs[a[0]] = a[1]
        elif kind == "PEERUP":
            self.members.add(a[0])
        elif kind == "PEERGONE":
            self.members.discard(a[0])
            self.relay.discard(a[0])
            self.reports.pop(a[0], None)
            for sid in [s for s, v in self.sessions.items() if v[0] == a[0]]:
                self.forget(self.table(sid))
                del self.sessions[sid]
            self.forget((a[0], "pair"))
            self.ever.pop(a[0], None)
            self.inits.pop(a[0], None)
            self.owed = {k: v for k, v in self.owed.items() if k[0] != a[0]}
            if a[0] in self.hint:       # 9: "erased when the peer leaves the roster"
                self.must_erase = a[0]
        elif kind == "SESSUP":
            resp = None
            for x in a[3:]:
                if x.startswith("resp="):
                    resp = x[5:]
            self.order += 1
            self.sessions[a[1]] = (a[0], a[2], resp, self.order)
        elif kind == "SESSDOWN":
            table = self.table(a[1])
            self.sessions.pop(a[1], None)
            self.owed = {k: v for k, v in self.owed.items() if k[1] != a[1]}
            if table is not None and not any(self.table(s) == table for s in self.sessions):
                self.forget(table)      # the table goes with its last session (paths 1)
        elif kind == "RELAYUP":
            self.relay.add(a[0])
        elif kind == "RELAYDOWN":
            self.relay.discard(a[0])
            for table in self.tripped:
                if table[0] == a[0]:
                    self.tripped[table].pop("relay", None)
                    self.unans.pop((table, "relay"), None)
        elif kind == "CAND" and not out:
            peer, sid, gen, records = a[0], a[1], int(a[2]), a[3:]
            table = self.table(sid)
            if table is None:
                # PA6: not inside an Established session, so it changes no table.
                self.outside.setdefault(peer, set()).update(records)
                return bad
            # 7.1: a limited table takes a list only at a hub, or from a hub.
            if table[1] == "limited" and not (peer in self.hubs or self.iamhub):
                return bad
            # 7.1, "the list in force": the newest session of its class, a higher gen.
            newest = max((v[3], s) for s, v in self.sessions.items() if self.table(s) == table)[1]
            was = self.applied.get(table)
            if sid != newest or (was is not None and was[0] == sid and gen <= was[1]):
                return bad
            # 7.1: on a limited session a list with more than 4 records is dropped whole.
            if table[1] == "limited" and len(records) > 4:
                return bad
            hub_ips = {ip_of(h) for p, h in self.hubs.items()}
            mine = {self.reflex} | {x for k, v in self.seen_by.items() if k[1][1] == "pair" for x in v}
            keep = set()
            for r in records:
                # 7.1, "a record is skipped": the machine's own interface IP addresses,
                # an address it lists itself, and any hub's IP address.
                if ip_of(r) in self.own_ips() or r in mine or ip_of(r) in hub_ips:
                    continue
                keep.add(r)
            old = set(self.force.get(table, ()))
            if table not in self.applied:
                old |= {v[2] for s, v in self.sessions.items() if v[2] and self.table(s) == table}
            if old:
                self.older.setdefault(table, []).append((frozenset(old), self.now + GRACE_MS))
            self.force[table] = frozenset(keep)
            self.applied[table] = (sid, gen)
        elif kind == "REQ" and not out:
            self.owed[(a[0], a[1], a[3])] = (a[2], a[4])
            # 1, cause 4: a hub's request on a normal session gives its source a path.
            if a[0] in self.hubs and a[1] in self.sessions and self.sessions[a[1]][1] == "normal":
                t = self.table(a[1])
                if t is not None:
                    self.hubheard.setdefault(t, set()).add(a[2])
            self.arrived(a[1], a[2])
        elif kind == "RESP" and not out:
            peer, sid, src, token, observed = a
            table = self.table(sid)
            s = self.sent.get(token)
            # 3: authenticates (given), carries the token of a request sent on that path
            # within 3 seconds, in the table of the session it arrived on, and passes
            # the address check (2).
            if s and table is not None and s[0] == table and self.now - s[2] <= TOKEN_MS:
                direct = s[1] != "relay"
                if not direct:
                    passes = True
                elif self.reflex is None:
                    # No hub-reported address: a hub's response is not checked; from
                    # anyone else only an interface address passes.
                    passes = peer in self.hubs or ip_of(observed) in self.own_ips()
                else:
                    passes = ip_of(observed) in self.own_ips() or ip_of(observed) == ip_of(self.reflex)
                if direct and peer in self.hubs and self.sessions[sid][1] == "normal":
                    self.reports[peer] = observed       # 7.1: that hub's report, passed or not
                if passes and not (self.caused(table, s[1]) or self.usable(table, s[1])):
                    passes = False              # no path there any more: nothing to validate
                if passes:
                    # An answered request is no longer outstanding (2): a second
                    # response with its token matches nothing.
                    del self.sent[token]
                    # 7.1 (draft 12): a kept path is heard only from its own address. The
                    # response still answers the request.
                    kept = direct and not self.caused(table, s[1])
                    if not (kept and src != s[1]):
                        self.tripped.setdefault(table, {})[s[1]] = self.now
                    self.unans.pop((table, s[1]), None)
                    if direct:
                        self.seen_by.setdefault((peer, table), set()).add(observed)
                        if table[1] == "pair":
                            self.ever.setdefault(peer, set()).add(s[1])
            self.arrived(sid, src)
        elif kind == "PACKET":
            self.arrived(a[1], a[2])
        elif kind == "IPOUT":
            pass
        elif kind == "REQ" and out:
            peer, sid, to, token, size = a[0], a[1], a[2], a[3], int(a[4])
            table = self.table(sid)
            if table is None:
                bad.append("PA3: a request under a session that does not exist")
                return bad
            if not self.may_exist(table, to):
                bad.append("PA3: a request to %s, which no list in force, grant, RESP or roster gives %s" % (to, table))
                self.whence(table, to, bad)
            self.sent[token] = (table, to, self.now)
            if size == SMALLEST:                # 4: only a smallest request makes a path Suspect
                self.owing = [x for x in self.owing if (x[0], x[1]) != (table, to)]
            to_hub = peer in self.hubs and to == self.hubs[peer]
            if self.usable(table, to):
                if size == SMALLEST:
                    self.unans.setdefault((table, to), self.now)
            elif to != "relay":
                if size != SMALLEST:
                    bad.append("PA2: a request of %d bytes to %s, which is not Validated now" % (size, to))
                if not to_hub:
                    ip = ip_of(to)
                    mine = [e for e in self.log if e[1] == ip]
                    if len(mine) >= self.n.budget:
                        bad.append("PA2: more than %d requests in the window to %s on paths not Validated" % (self.n.budget, ip))
                    elif len(mine) >= self.n.budget - self.n.reserve:
                        if len([e for e in mine if e[2] == peer]) >= self.n.newcomer:
                            bad.append("PA2: one of the last %d requests to %s went to a peer that is no newcomer there" % (self.n.reserve, ip))
                    self.log.append((self.now, ip, peer))
        elif kind == "RESP" and out:
            peer, sid, to, ctr, token, observed = a
            key = (peer, sid, ctr)
            if key not in self.owed:
                if self.done == key:
                    bad.append("PA2: a second response to one request")
                else:
                    bad.append("PA2: a response to %s that answers no request received" % to)
            else:
                src, tok = self.owed.pop(key)
                self.done = key
                if to != src or token != tok:
                    bad.append("PA2: a response to %s for a request that came from %s" % (to, src))
                elif ip_of(src) in self.own_ips():
                    bad.append("PA2: a response to the machine's own IP address")
                elif observed != src:
                    bad.append("PA2: a response that reports %s for a request from %s" % (observed, src))
        elif kind in ("DATA", "CONTROL"):
            peer, sid, to = a
            table = self.table(sid)
            if table is None:
                bad.append("PA3: sent under a session that does not exist")
                return bad
            if kind == "DATA" and table[1] != "pair":
                bad.append("PA4: an IP packet under a limited session")
            self.nonprobe(kind, table, to, bad)
        elif kind == "CAND" and out:
            peer, sid, to, records = a[0], a[1], a[2], a[3:]
            table = self.table(sid)
            if table is None:
                bad.append("PA4: a list sent under a session that does not exist")
                return bad
            self.nonprobe("CAND", table, to, bad)
            if table[1] == "limited" and peer not in self.hubs:
                bad.append("PA4: a candidate list sent on a limited session to a peer that is no hub")
            allowed = set(self.locals) | {self.reflex} | self.seen_by.get((peer, table), set())
            for r in records:
                if r not in allowed:
                    bad.append("PA4: %s advertised to %s: not an interface address, not the hub-reported one, not observed by that peer in that table" % (r, peer))
        elif kind == "INIT":
            peer, to = a
            self.inits.setdefault(peer, set()).add(to)
            ok = (to == "relay" and peer in self.relay) or (peer in self.hubs and to == self.hubs[peer]) \
                or self.usable((peer, "pair"), to)
            if not ok and peer in self.hint and self.hint[peer][0] == to:
                ok = self.now - self.hint[peer][1] < self.n.hint or peer not in self.relay
            if not ok:
                bad.append("PA8: an INIT to %s, which is not the relayed path, a usable hint, the roster or a path Validated now" % to)
        elif kind == "HINT":
            peer, addr = a
            if addr == "relay":
                bad.append("PA8: the hint is the relayed path, not a direct address")
            elif addr not in self.ever.get(peer, ()):
                bad.append("PA4/PA8: the hint %s was written without a round trip on a normal session" % addr)
            self.hint[peer] = (addr, self.now)
        elif kind == "NOHINT":
            self.hint.pop(a[0], None)
            if self.must_erase == a[0]:
                self.must_erase = None
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def canon(self):
        """The monitor's state with times made relative, for the exploration."""
        cap = lambda age, limit: min(age, limit + 1)
        return (
            self.iamhub, self.locals, tuple(sorted(self.reports.items())), tuple(sorted(self.hubs.items())),
            tuple(sorted((s, v[0], v[1], v[2]) for s, v in self.sessions.items())),
            tuple(s for _, s in sorted((v[3], s) for s, v in self.sessions.items())),
            tuple(sorted(self.relay)),
            tuple(sorted((str(k), tuple(sorted(v))) for k, v in self.force.items())),
            tuple(sorted((str(k), tuple(sorted((tuple(sorted(o)), u - self.now) for o, u in v))) for k, v in self.older.items() if v)),
            tuple(sorted((str(k), v) for k, v in self.applied.items())),
            # Two outstanding requests on one path of one age are one state.
            tuple(sorted({(str(v[0]), v[1], self.now - v[2]) for v in self.sent.values()})),
            tuple(sorted((str(k), tuple(sorted((d, 0 if d == "relay" else min(self.now - t, self.n.silent)) for d, t in v.items())))
                         for k, v in self.tripped.items() if v)),
            tuple(sorted((str(k), self.now - v) for k, v in self.unans.items())),
            tuple(sorted(map(str, self.owing))),
            tuple(sorted((k, tuple(sorted(v))) for k, v in self.ever.items() if v)),
            tuple(sorted((str(k), tuple(sorted(v))) for k, v in self.seen_by.items() if v)),
            tuple(sorted((k, tuple(sorted(v))) for k, v in self.inits.items() if v)),
            tuple(sorted((self.now - e[0], e[1], e[2]) for e in self.log)),
            tuple(sorted(self.owed.items())), self.done,
            tuple(sorted((k, v[0], cap(self.now - v[1], self.n.hint)) for k, v in self.hint.items())),
            self.must_erase,
        )


# ------------------------------------------------------------------ the rule model

MUTATIONS = {
    "any-response-validates": "a response validates the path whatever its token",
    "token-never-expires": "a response is accepted more than 3 seconds after its request",
    "token-lives-3001": "a response is accepted 3001 ms after its request",
    "limited-validates-pair": "a response on the limited session validates a pair-table path",
    "limited-list-into-pair": "a list on the limited session makes pair-table paths",
    "limited-list-at-a-member": "a member's limited table takes a list",
    "fifth-limited-path": "a limited-session list of five records is applied whole",
    "long-limited-list-cut": "a limited-session list of five records is cut to four and applied",
    "path-from-a-source": "an authentic packet's source address becomes a path",
    "resp-address-without-init": "the address a RESP came from becomes a path though no INIT went there",
    "old-list-taken": "a list with a lower gen, or on an older session, replaces the list in force",
    "list-outside-a-session": "a list that comes on a session not Established is taken for the peer's pair table",
    "normal-list-into-limited": "a list on the normal session makes paths in the peer's limited table",
    "withdrawn-path-kept": "a Probing path whose record left the list is kept and probed",
    "kept-path-used-when-silent": "a Validated path whose record left the list is used after 30 s of silence",
    "kept-path-back-on-a-late-response": "a kept path erased for silence is made again by a response to a request it had out",
    "silent-path-gets-a-large-request": "the request that goes with a send on a silent path is a large one",
    "kept-path-heard-from-elsewhere": "a response from another address keeps a kept path alive",
    "suspect-never-ends": "a path whose request went unanswered past the bound is still used",
    "hint-from-limited": "the hint is written from the limited table's round trip",
    "hint-for-the-relayed-path": "the hint is written for the relayed path",
    "hint-kept-after-leaving": "the hint is not erased when the peer leaves the roster",
    "init-to-a-source": "an INIT is sent to the address a packet came from",
    "stale-hint-used": "an INIT goes to a hint over its age while a relayed path exists",
    "answer-twice": "a request is answered twice",
    "answer-own-address": "a request from the machine's own address is answered",
    "own-ip-answered": "a request from the machine's own IP address, another port, is answered",
    "answer-elsewhere": "the response goes to another address than the request came from",
    "budget-per-peer": "the budget is counted per peer, not per IP address for the machine",
    "no-reserve": "the last requests of the window are not kept for newcomers",
    "failed-path-outside-budget": "requests on a path that went back to Probing are not counted",
    "roster-exemption-for-a-member": "a member's path is outside the budget as a hub's roster path is",
    "big-request-first": "a request larger than the smallest goes to a path that is not Validated",
    "data-before-validation": "an IP packet goes on a path still in Probing",
    "control-before-validation": "a control frame goes on a path still in Probing",
    "data-on-a-failed-path": "an IP packet goes on a path that went back to Probing",
    "data-on-a-silent-path": "an IP packet goes on a direct path silent for 30 s, with no request beside it",
    "control-on-a-silent-path": "a control frame goes on such a path, with no request beside it",
    "list-on-a-silent-path": "the machine's own list goes on such a path, with no request beside it",
    "list-before-validation": "the machine's own list goes on a path still in Probing",
    "no-address-check": "a response validates whatever address it says it observed",
    "hub-unchecked-with-a-reflex": "a hub's response skips the address check though a hub-reported address exists",
    "table-outlives-its-session": "the pair table's round trips survive its last normal session",
    "paths-survive-a-local-change": "direct paths survive the loss of the local address",
    "hub-ip-taken": "a record whose IP address is a hub's is taken",
    "own-address-taken": "a record that is the machine's own hub-reported address is taken",
    "own-ip-record-taken": "a record with the machine's own interface IP address, another port, is taken",
    "list-on-a-limited-session": "the machine sends its list to a member on a limited session",
    "limited-observation-advertised": "an address observed on a limited session is put in the pair's list",
    "source-advertised": "an address a packet came from is put in the machine's list",
    "member-moves-the-reflex": "a member's response moves the hub-reported address",
    "report-kept-over-a-local-change": "the hubs' reports survive a change of the interface addresses",
}


class Manager:
    """The rule model: what the spec lets a manager do, and nothing about when."""

    def __init__(self, numbers, mutation=None):
        self.n, self.m = numbers, mutation
        self.now = 0
        self.iamhub = False
        self.locals, self.reports, self.hubs = frozenset(), {}, {}
        self.sessions = {}                     # sid -> (peer, kind, resp, order)
        self.order = 0
        self.relay = set()
        self.paths = {}                        # (table, to) -> "probing" | "validated"
        self.alive = {}                        # (table, to) -> when something last authenticated
        self.unans = {}                        # (table, to) -> the oldest smallest request unanswered since
        self.failed = set()                    # paths that were Validated and went back to Probing
        self.lists = {}                        # table -> (records in force, sid, gen)
        self.out = {}                          # token -> (table, to, time)
        self.late = {}                         # (table, to) -> a token that has expired
        self.log = []                          # (time, ip, peer)
        self.hint = {}                         # peer -> (address, time)
        self.inits = {}                        # peer -> addresses an INIT went to
        self.seen_by = {}                      # (peer, table) -> observed addresses
        self.sources = set()                   # addresses packets came from (for two mutations)
        self.once = False                      # a session that ended is not made again (a bound)
        self.ended = set()
        self.ghost = {}                        # for one mutation: tokens of erased kept paths
        self.next_token = 0

    def table(self, sid):
        peer, kind = self.sessions[sid][0], self.sessions[sid][1]
        return (peer, "pair") if kind == "normal" else (peer, "limited", sid)

    def sid_of(self, table):
        """The newest session of a table."""
        best = None
        for sid, v in self.sessions.items():
            if self.table(sid) == table and (best is None or v[3] > self.sessions[best][3]):
                best = sid
        return best

    def own_ips(self):
        return {ip_of(a) for a in self.locals}

    @property
    def reflex(self):
        return hub_report_of(self.reports)

    def silent(self, key):
        """Section 4's row: direct, and nothing authenticated on it for 30 seconds."""
        return key[1] != "relay" and self.now - self.alive.get(key, -10 ** 9) >= self.n.silent

    def heard(self, key):
        """Something authenticated on a path: alive now if it is Validated (4)."""
        if self.paths.get(key) == "validated":
            self.alive[key] = self.now
            self.unans.pop(key, None)

    def request(self, table, to, size, emit):
        self.next_token += 1
        token = "t%d" % self.next_token
        self.out[token] = (table, to, self.now)
        if self.paths[(table, to)] == "validated" and size == SMALLEST:
            self.unans.setdefault((table, to), self.now)
        emit("> REQ %s %s %s %s %d" % (table[0], self.sid_of(table), to, token, size))

    def fail(self, key, emit):
        """Suspect ran out: back to Probing (4)."""
        self.paths[key] = "probing"
        self.failed.add(key)
        self.unans.pop(key, None)
        if key[1] != "relay" and key[0][1] == "pair":
            self.write_hint_again(key[0][0], key[1], emit)
        # A path whose record is gone was kept only until it failed (7.1).
        if not self.wanted(key[0], key[1]) and self.m != "withdrawn-path-kept":
            self.drop_path(key)

    def erase_kept(self, emit):
        """7.1: a kept path on which nothing authenticated for 30 seconds is erased."""
        if self.m == "kept-path-used-when-silent":
            return
        for key in [k for k, v in self.paths.items() if v == "validated"]:
            if not self.wanted(key[0], key[1]) and self.silent(key):
                if self.m == "kept-path-back-on-a-late-response":
                    self.ghost.update({t: v for t, v in self.out.items() if (v[0], v[1]) == key})
                self.drop_path(key)
                if key[0][1] == "pair":
                    self.write_hint_again(key[0][0], key[1], emit)

    def drop_path(self, key):
        self.paths.pop(key, None)
        self.alive.pop(key, None)
        self.unans.pop(key, None)
        self.failed.discard(key)
        self.late.pop(key, None)
        for tok in [t for t, v in self.out.items() if (v[0], v[1]) == key]:
            del self.out[tok]

    def erase_table(self, table):
        if self.m == "table-outlives-its-session" and table[1] == "pair":
            return
        for key in [k for k in self.paths if k[0] == table]:
            self.drop_path(key)
        self.lists.pop(table, None)
        self.seen_by.pop((table[0], table), None)

    def make(self, table, to):
        if (table, to) not in self.paths:
            # 1: a limited table holds at most 4 direct paths; a granted relayed path is
            # not counted and always fits.
            if table[1] == "limited" and to != "relay" \
                    and len([k for k in self.paths if k[0] == table and k[1] != "relay"]) >= 4:
                return
            self.paths[(table, to)] = "probing"

    def wanted(self, table, to):
        """Whether a path's cause still holds: the relayed path, a hub's roster address,
        the RESP address of a session of the table until a list is applied there (1,
        cause 3), or a record of the list in force."""
        peer = table[0]
        if to == "relay" or to == self.hubs.get(peer):
            return True
        if table in self.lists:
            return to in self.lists[table][0]
        return any(v[2] == to for s, v in self.sessions.items() if self.table(s) == table)

    def write_hint_again(self, peer, to, emit):
        # 9: the hint is written again when its path stops being Validated or the pair
        # table is erased.
        if peer in self.hint and self.hint[peer][0] == to:
            self.hint[peer] = (to, self.now)
            emit("> HINT %s %s" % (peer, to))

    def step(self, ev):
        """Applies one event. Returns the trace lines (the event, then what was done), or
        None if the event does nothing in this state."""
        k, a = ev[0], ev[1:]
        lines = []
        emit = lines.append
        if k == "T":
            self.now += a[0]
            emit("T %d" % self.now)
            self.log = [e for e in self.log if self.now - e[0] < self.n.window]
            if self.m != "token-never-expires":
                life = TOKEN_MS + 1 if self.m == "token-lives-3001" else TOKEN_MS
                for t, v in self.out.items():
                    if self.now - v[2] > life:
                        self.late[(v[0], v[1])] = t
                self.out = {t: v for t, v in self.out.items() if self.now - v[2] <= life}
            if self.m != "suspect-never-ends":
                for key in [k for k, u in self.unans.items() if self.now - u > self.n.lapse]:
                    self.fail(key, emit)
            self.erase_kept(emit)
        elif k == "LOCALS":
            emit("LOCALS " + " ".join(a[0]))
            gone = self.locals - frozenset(a[0])
            if frozenset(a[0]) != self.locals and self.m != "report-kept-over-a-local-change":
                self.reports = {}
            self.locals = frozenset(a[0])
            if gone and self.m != "paths-survive-a-local-change":
                for key in [x for x in self.paths if x[1] != "relay"]:
                    pair, was = key[0][1] == "pair", self.paths[key] == "validated"
                    again = self.wanted(key[0], key[1])
                    self.drop_path(key)
                    if again:
                        self.paths[key] = "probing"  # 9: made again from the new address
                    if pair and was:
                        self.write_hint_again(key[0][0], key[1], emit)
        elif k == "SESSUP":
            peer, sid, kind, resp = a
            emit("SESSUP %s %s %s%s" % (peer, sid, kind, " resp=" + resp if resp else ""))
            self.order += 1
            self.sessions[sid] = (peer, kind, resp, self.order)
            table = self.table(sid)
            if resp and (resp in self.inits.get(peer, ()) or self.m == "resp-address-without-init"):
                self.make(table, resp)                      # 1, cause 3
            if peer in self.relay:
                self.make(table, "relay")                   # 1, "in both"
            if peer in self.hubs:
                self.make(table, self.hubs[peer])           # 1, cause 4
        elif k == "SESSDOWN":
            sid = a[1]
            emit("SESSDOWN %s %s" % (a[0], sid))
            table = self.table(sid)
            del self.sessions[sid]
            if self.once:
                self.ended.add(sid)
            if self.sid_of(table) is None:
                hinted = self.hint.get(table[0], (None,))[0]
                was = table[1] == "pair" and self.paths.get((table, hinted)) == "validated"
                self.erase_table(table)
                if was and self.m != "table-outlives-its-session":
                    self.write_hint_again(table[0], hinted, emit)
        elif k == "RELAYUP":
            emit("RELAYUP %s" % a[0])
            self.relay.add(a[0])
            for sid in self.sessions:
                if self.sessions[sid][0] == a[0]:
                    self.make(self.table(sid), "relay")
        elif k == "RELAYDOWN":
            emit("RELAYDOWN %s" % a[0])
            self.relay.discard(a[0])
            for key in [x for x in self.paths if x[0][0] == a[0] and x[1] == "relay"]:
                self.drop_path(key)
        elif k == "PEERGONE":
            emit("PEERGONE %s" % a[0])
            self.relay.discard(a[0])
            for sid in [s for s, v in self.sessions.items() if v[0] == a[0]]:
                del self.sessions[sid]
            for key in [x for x in self.paths if x[0][0] == a[0]]:
                self.drop_path(key)
            self.lists = {t: v for t, v in self.lists.items() if t[0] != a[0]}
            self.seen_by = {t: v for t, v in self.seen_by.items() if t[0] != a[0]}
            self.reports.pop(a[0], None)
            self.inits.pop(a[0], None)
            if a[0] in self.hint and self.m != "hint-kept-after-leaving":
                del self.hint[a[0]]
                emit("> NOHINT %s" % a[0])
        elif k == "CAND":
            peer, sid, gen, records = a
            emit("CAND %s %s %d %s" % (peer, sid, gen, " ".join(records)))
            if sid not in self.sessions:
                # PA6: not inside an Established session: it changes no table.
                # The line is still given (it is an event, and a replaying implementation
                # must be handed it); nothing is done.
                if self.m != "list-outside-a-session" or self.sid_of((peer, "pair")) is None:
                    return lines
                # The mutation: taken as the newest list of the peer's pair table.
                sid = self.sid_of((peer, "pair"))
                was = self.lists.get((peer, "pair"))
                gen = was[2] + 1 if was and was[1] == sid else gen
            table = self.table(sid)
            takes = table[1] == "pair" or peer in self.hubs or self.iamhub or self.m == "limited-list-at-a-member"
            if self.m == "normal-list-into-limited" and table[1] == "pair":
                ltd = [x for x in self.sessions if self.table(x)[:2] == (peer, "limited")]
                if ltd:
                    sid = max(ltd, key=lambda x: self.sessions[x][3])
                    table = self.table(sid)
                    was = self.lists.get(table)
                    gen = was[2] + 1 if was and was[1] == sid else gen
            if self.m == "limited-list-into-pair" and table[1] == "limited":
                table, takes = (peer, "pair"), self.sid_of((peer, "pair")) is not None
                sid = self.sid_of(table)
            was = self.lists.get(table)
            current = sid == self.sid_of(table) and not (was and was[1] == sid and gen <= was[2])
            long = table[1] == "limited" and len(records) > 4
            if long and self.m == "long-limited-list-cut":
                records, long = records[:4], False
            if long and self.m != "fifth-limited-path":
                takes = False                   # 7.1: dropped whole, its gen not taken
            if takes and (current or self.m == "old-list-taken"):
                hub_ips = {ip_of(h) for p, h in self.hubs.items()}
                mine = {x for key, v in self.seen_by.items() if key[1][1] == "pair" for x in v}
                keep = []
                for r in records:
                    if r in self.locals:
                        continue
                    if ip_of(r) in self.own_ips() and self.m != "own-ip-record-taken":
                        continue
                    if (r == self.reflex or r in mine) and self.m != "own-address-taken":
                        continue
                    if ip_of(r) in hub_ips and self.m != "hub-ip-taken":
                        continue
                    keep.append(r)
                self.lists[table] = (frozenset(keep), sid, gen)
                # 7.1: a path whose record is gone is erased if it is Probing; then the
                # new records' paths are made, while the table has room.
                for key in [x for x in self.paths if x[0] == table]:
                    if not self.wanted(table, key[1]) and self.paths[key] == "probing" \
                            and self.m != "withdrawn-path-kept":
                        self.drop_path(key)
                for r in keep:
                    self.make(table, r)
                self.erase_kept(emit)
        elif k == "REQ":                       # a request arrives; ctr and token are the event's
            peer, sid, src, ctr, token = a
            emit("REQ %s %s %s %s %s" % (peer, sid, src, ctr, token))
            self.sources.add(src)
            self.heard((self.table(sid), src))
            mine = ip_of(src) in self.own_ips()
            if (not mine) or (self.m == "answer-own-address" and src in self.locals) \
                    or (self.m == "own-ip-answered" and src not in self.locals):
                to = "203.0.113.99:9" if self.m == "answer-elsewhere" else src
                emit("> RESP %s %s %s %s %s %s" % (peer, sid, to, ctr, token, src))
                if self.m == "answer-twice":
                    emit("> RESP %s %s %s %s %s %s" % (peer, sid, to, ctr, token, src))
        elif k == "RESP":                      # a response arrives
            peer, sid, src, token, observed = a
            emit("RESP %s %s %s %s %s" % (peer, sid, src, token, observed))
            table = self.table(sid)
            self.heard((table, src))
            s = self.out.get(token)
            if s is None and token in self.ghost and self.now - self.ghost[token][2] <= TOKEN_MS:
                s = self.ghost.pop(token)
                self.paths[(s[0], s[1])] = "probing"
            if s is None and self.m == "any-response-validates":
                mine = sorted(x for x in self.paths if x[0] == table and self.paths[x] == "probing")
                if mine:
                    s = (table, mine[0][1], self.now)
            if s is not None:
                same = s[0] == table or (self.m == "limited-validates-pair" and s[0][0] == peer)
                direct = s[1] != "relay"
                if self.reflex is None:
                    own = peer in self.hubs or ip_of(observed) in self.own_ips()
                else:
                    own = ip_of(observed) in self.own_ips() or ip_of(observed) == ip_of(self.reflex)
                    if peer in self.hubs and self.m == "hub-unchecked-with-a-reflex":
                        own = True
                key = (s[0], s[1])
                if same and direct and key in self.paths and self.sessions[sid][1] == "normal" \
                        and (peer in self.hubs or self.m == "member-moves-the-reflex"):
                    self.reports[peer] = observed       # 7.1: a hub's report, passed or not
                if same and (own or not direct or self.m == "no-address-check") and key in self.paths:
                    was = self.paths[key]
                    self.paths[key] = "validated"
                    # 7.1: a kept path is heard only from its own address.
                    if not direct or self.wanted(s[0], s[1]) or src == s[1] \
                            or self.m == "kept-path-heard-from-elsewhere":
                        self.alive[key] = self.now
                    self.unans.pop(key, None)
                    self.failed.discard(key)
                    self.out.pop(token, None)
                    if direct:
                        self.seen_by.setdefault((peer, s[0]), set()).add(observed)
                    # 9: the hint, lane 0, a direct path of the pair table.
                    pair = s[0][1] == "pair" or self.m == "hint-from-limited"
                    if was != "validated" and (direct or self.m == "hint-for-the-relayed-path") and pair \
                            and s[0][0] not in self.hubs:
                        self.hint[s[0][0]] = (s[1], self.now)
                        emit("> HINT %s %s" % (s[0][0], s[1]))
        elif k == "PACKET":
            peer, sid, src = a
            emit("PACKET %s %s %s" % (peer, sid, src))
            self.sources.add(src)
            self.heard((self.table(sid), src))
            if self.m == "path-from-a-source":
                self.make(self.table(sid), src)
        elif k == "PROBE":                     # the manager chooses to probe a path now
            table, to = a
            sid = self.sid_of(table)
            if sid is None or (table, to) not in self.paths:
                return None
            state = self.paths[(table, to)]
            peer = table[0]
            to_hub = peer in self.hubs and to == self.hubs[peer]
            # The budget is for paths in Probing (3).
            counted = to != "relay" and state == "probing"
            if self.m == "failed-path-outside-budget" and (table, to) in self.failed:
                counted = False
            if self.m == "roster-exemption-for-a-member":
                counted = False
            if counted and not to_hub:
                ip = ip_of(to)
                if self.m == "budget-per-peer":
                    mine = [e for e in self.log if e[1] == ip and e[2] == peer]
                else:
                    mine = [e for e in self.log if e[1] == ip]
                if len(mine) >= self.n.budget:
                    return None                # over the budget: not sent, the path waits
                if len(mine) >= self.n.budget - self.n.reserve and self.m != "no-reserve":
                    if len([e for e in self.log if e[1] == ip and e[2] == peer]) >= self.n.newcomer:
                        return None
                self.log.append((self.now, ip, peer))
            size = 1232 if (self.m == "big-request-first" and state != "validated") else SMALLEST
            self.request(table, to, size, emit)
        elif k in ("DATA", "CONTROL", "ADVERTISE"):   # the manager chooses to send on a path now
            table, to = a
            sid = self.sid_of(table)
            peer = table[0]
            if sid is None or (table, to) not in self.paths:
                return None
            if k == "DATA" and table[1] != "pair":
                return None
            if k == "ADVERTISE" and table[1] == "limited" and peer not in self.hubs \
                    and self.m != "list-on-a-limited-session":
                return None
            early = {"DATA": "data-before-validation", "CONTROL": "control-before-validation",
                     "ADVERTISE": "list-before-validation"}[k]
            quiet = {"DATA": "data-on-a-silent-path", "CONTROL": "control-on-a-silent-path",
                     "ADVERTISE": "list-on-a-silent-path"}[k]
            key = (table, to)
            if self.paths[key] != "validated":
                if not (self.m == early or (k == "DATA" and self.m == "data-on-a-failed-path" and key in self.failed)):
                    return None
            if k == "ADVERTISE":                # 7.1: what the machine lists
                mine = set(self.locals) | self.seen_by.get((peer, table), set())
                if self.reflex:
                    mine.add(self.reflex)
                if self.m == "limited-observation-advertised" and table[1] == "pair":
                    for kk, v in self.seen_by.items():
                        if kk[0] == peer and kk[1][1] == "limited":
                            mine |= v
                if self.m == "source-advertised":
                    mine |= self.sources
                emit("> CAND %s %s %s %s" % (peer, sid, to, " ".join(sorted(mine))))
            else:
                emit("> %s %s %s %s" % (k, peer, sid, to))
            # 4: on a direct path silent for 30 seconds a request goes with it (Suspect).
            if self.paths[key] == "validated" and self.silent(key) and key not in self.unans and self.m != quiet:
                self.request(table, to, 1232 if self.m == "silent-path-gets-a-large-request" else SMALLEST, emit)
        elif k == "FAIL":                      # Suspect ran out early: back to Probing (4)
            table, to = a
            key = (table, to)
            if self.paths.get(key) != "validated" or key not in self.unans:
                return None
            self.fail(key, emit)
            if not lines:
                emit("# a path failed: %s %s" % (table, to))
        elif k == "START":                     # a handshake to a peer begins (9)
            peer = a[0]
            sent = []
            if peer in self.hubs:
                sent.append(self.hubs[peer])
            elif peer in self.relay:
                sent.append("relay")
            if peer in self.hint:
                addr, when = self.hint[peer]
                if self.now - when < self.n.hint or peer not in self.relay or self.m == "stale-hint-used":
                    sent.append(addr)
            if self.m == "init-to-a-source":
                sent.extend(sorted(self.sources)[:1])
            if not sent:
                return None
            for to in sent:
                self.inits.setdefault(peer, set()).add(to)
                emit("> INIT %s %s" % (peer, to))
        else:
            raise ValueError(k)
        return lines

    def canon(self):
        cap = lambda age, limit: min(age, limit + 1)
        return (
            self.locals, tuple(sorted(self.reports.items())),
            tuple(sorted((s, v[0], v[1], v[2]) for s, v in self.sessions.items())),
            tuple(s for _, s in sorted((v[3], s) for s, v in self.sessions.items())),
            tuple(sorted(self.relay)),
            tuple(sorted((str(k), v, 0 if k[1] == "relay" else min(self.now - self.alive.get(k, -10 ** 9), self.n.silent))
                         for k, v in self.paths.items())),
            tuple(sorted((str(k), self.now - v) for k, v in self.unans.items())),
            tuple(sorted((str(k), tuple(sorted(v[0])), v[1], v[2]) for k, v in self.lists.items())),
            tuple(sorted({(str(v[0]), v[1], self.now - v[2]) for v in self.out.values()})),
            tuple(sorted((self.now - e[0], e[1], e[2]) for e in self.log)),
            tuple(sorted((k, v[0], cap(self.now - v[1], self.n.hint)) for k, v in self.hint.items())),
            tuple(sorted((str(k[0]), k[1]) for k in self.late if k in self.paths)),
            tuple(sorted((str(k[0]), k[1]) for k in self.failed if k in self.paths)),
            tuple(sorted((k, tuple(sorted(v))) for k, v in self.inits.items() if v)),
            tuple(sorted((str(k), tuple(sorted(v))) for k, v in self.seen_by.items() if v)),
            tuple(sorted(self.sources)), tuple(sorted(self.ended)), tuple(sorted(self.ghost)),
        )


# ------------------------------------------------------------------ configurations

OWN = "198.18.0.1:5"          # the machine's interface address
OWN_OTHER = "198.18.0.1:6"    # the same IP address, another port
OWN_NEW = "198.18.0.2:5"      # the address it has after a change of network
REFLEX = "198.18.9.9:5"       # its hub-reported address
REFLEX_OTHER = "198.18.9.9:6" # the same IP address, another port (a NAT with a port per destination)
HUB_AT = "198.18.7.7:7"       # the hub's roster address
A1 = "198.18.1.1:1"           # an address a peer really has
X1 = "198.18.6.6:1"           # the attacker's choice (a victim)
X2 = "198.18.6.6:2"           # the same IP address, another port

SCALED = dict(budget=3, reserve=1, newcomer=2, window=7000, silent=7000, lapse=3500, hint=7000)


class Config:
    """One bounded world. `has` names the event families that are switched on:
    relay, leave, start, advertise, gens (a second gen of each list), second (a second
    normal session with p1, as during a rekey), limited (a limited session the attacker
    holds, with p1; with every member when the machine is a hub), hubsession (a normal
    session with the hub, whose responses report an address), locals (the local
    address changes), fail (a Validated path with a request unanswered fails before the
    bound), onlybig (one list with every record and one with the first four, and no
    other), late (a list on a session that is not Established: ended, or never made).
    Two BOUNDS, for configurations that did not end without them: once (a
    session that has ended is not made again) and two (of the listed addresses only
    the first two are probed and sent on; the others have paths that are never used)."""

    def __init__(self, name, peers, records, sources, has, ticks=(3500,), iamhub=False, numbers=None):
        self.name, self.peers, self.records, self.sources = name, peers, records, sources
        self.has, self.ticks, self.iamhub = set(has.split()), list(ticks), iamhub
        self.numbers = numbers or Numbers(**SCALED)


CONFIGS = [
    # Each configuration switches on one or two families of events, so that each reaches
    # the end of its state space. What a configuration leaves out, another has.
    Config("A: one member, a normal session, the relayed path, leaving the roster",
           ["p1"], [A1], [X1], "relay leave"),
    Config("B: one member; handshakes, the RESP address, the hint; paths that fail",
           ["p1"], [A1], [X1], "start fail"),
    Config("C: one member; records the machine must skip (its own, its hub-reported, a hub's); requests from its own IP address",
           ["p1"], [A1, REFLEX, HUB_AT, OWN_OTHER], [X1, OWN, OWN_OTHER], ""),
    Config("D: one member listing two ports of one IP address; the scaled budget; lists withdrawn; paths that fail",
           ["p1"], [X1, X2], [X1], "fail gens"),
    Config("E: the machine as a hub; two members, each with a limited session the attacker holds, listing two ports of one IP address (PN31)",
           ["p1", "p2"], [X1, X2], [X1], "limited", iamhub=True),
    Config("F: one member with a normal session and a limited one the attacker holds; handshakes",
           ["p1"], [A1], [X1], "limited start"),
    Config("G: the same two sessions, the relayed path in both tables, and one address in both",
           ["p1"], [X1], [X1], "limited relay"),
    Config("H: one member, one record; time in steps of 1500 and 1501 ms (a token at 3000 and at 3001)",
           ["p1"], [A1], [X1], "", ticks=(1500, 1501)),
    Config("I: one member with two normal sessions at once (a rekey), a list on each",
           ["p1"], [A1], [], "second once"),
    Config("J: the machine as a hub; one member's limited session lists five addresses at once",
           ["p1"], [X1, X2, A1, "198.18.6.6:3", "198.18.6.6:4"], [], "limited onlybig relay two", iamhub=True,
           numbers=Numbers(budget=9, reserve=1, newcomer=9, window=7000, silent=7000, lapse=3500, hint=7000)),
    Config("K: two members listing one address; the scaled budget",
           ["p1", "p2"], [X1], [X1], ""),
    Config("L: one member and a session with the hub, whose responses move the hub-reported address",
           ["p1"], [A1], [X1], "hubsession"),
    Config("M: one member; the local address changes; what the machine advertises",
           ["p1"], [A1], [X1], "locals advertise"),
    Config("N: one member with a limited session the attacker holds; what the machine advertises",
           ["p1"], [A1], [], "limited advertise"),
    Config("R: one member; a list withdrawn; time in steps of 1500 ms (a request out when a kept path is erased)",
           ["p1"], [A1], [], "gens", ticks=(1500,)),
    Config("O: one member; handshakes with a relayed path granted (a hint past its age)",
           ["p1"], [A1], [], "start relay"),
    Config("P: one member with a limited session the attacker holds and the relayed path; what the machine advertises",
           ["p1"], [], [], "limited advertise relay"),
    Config("Q: one member with a limited session the attacker holds, made by handshakes; what the machine advertises",
           ["p1"], [A1], [], "limited advertise start"),
    Config("S: the machine as a hub; one member with a NORMAL session (a hub's members have them: control 6.3 rule 6), listing one address",
           ["p1"], [X1], [X1], "hubnormal", iamhub=True),
    Config("W: one member with two normal sessions, one after the other; lists that come on a session that is not Established (PA6)",
           ["p1"], [A1, X1], [], "second once late"),
    Config("X: the machine as a hub; one member with a normal session and a limited one, a list on each; lists on a session that is not Established (PA6)",
           ["p1"], [A1, X1], [], "limited hubnormal once late", iamhub=True),
]


def start(cfg, mutation=None, numbers=None):
    """The state every sequence begins in, and the lines that say so."""
    n = numbers or cfg.numbers
    mgr, mon = Manager(n, mutation), Monitor(n)
    lines = []
    if cfg.iamhub:
        lines.append("IAMHUB")
        mgr.iamhub = True
    lines += ["LOCALS " + OWN, "HUB hub " + HUB_AT]
    mgr.locals, mgr.hubs = frozenset([OWN]), {"hub": HUB_AT}
    mgr.once = "once" in cfg.has
    for p in cfg.peers:
        lines.append("PEERUP " + p)
    # The machine has a hub-reported address, learned the only way there is (7.1): a
    # session with the hub, a probe to its roster address, its response. The session
    # then ends; the report stays.
    hub = (("hub", "pair"), HUB_AT)
    for ev in (("SESSUP", "hub", "h0", "normal", None), ("PROBE",) + hub,
               ("RESP", "hub", "h0", HUB_AT, "t1", REFLEX), ("SESSDOWN", "hub", "h0")):
        mgr.m = None                            # the opening is the same for every mutation
        lines += mgr.step(ev)
    mgr.m = mutation
    for line in lines:
        assert not mon.feed(line), line
    assert mgr.reflex == REFLEX and mon.reflex == REFLEX
    return mgr, mon, lines


def events(cfg, mgr):
    """Every event the environment can cause in this state (the alphabet)."""
    has = cfg.has
    evs = [("T", t) for t in cfg.ticks]
    if "locals" in has:
        evs.append(("LOCALS", (OWN_NEW,) if OWN in mgr.locals else (OWN,)))
    sids = []
    for i, p in enumerate(cfg.peers):
        ns, ms, ls = "n%d" % i, "m%d" % i, "l%d" % i
        want = []
        # A hub's members have NORMAL sessions with it too (control 6.3 rule 6: a hub's own
        # session is never leased); the hub worlds E and J offer only limited ones.
        if not cfg.iamhub or "hubnormal" in has:
            want.append((ns, "normal", None))
            if "second" in has and i == 0:
                want.append((ms, "normal", None))
        if "limited" in has and (i == 0 or cfg.iamhub):
            want.append((ls, "limited", None))
        for sid, kind, resp in want:
            if "late" in has and sid not in mgr.sessions:
                # PA6: a list on a session that is not Established (ended, or never made).
                for r in cfg.records:
                    evs.append(("CAND", p, sid, 1, (r,)))
            if sid in mgr.ended:
                continue
            if sid not in mgr.sessions:
                evs.append(("SESSUP", p, sid, kind, None))
                if "start" in has:
                    # A session this machine initiated: the RESP came from an address the
                    # network chose, one an INIT went to or not.
                    for r in sorted({X1} | {x for x in mgr.inits.get(p, ()) if x != "relay"}):
                        evs.append(("SESSUP", p, sid, kind, r))
            else:
                evs.append(("SESSDOWN", p, sid))
                sids.append((p, sid))
        if "relay" in has:
            evs.append(("RELAYDOWN", p) if p in mgr.relay else ("RELAYUP", p))
        if "leave" in has:
            evs.append(("PEERGONE", p))
        if "start" in has:
            evs.append(("START", p))
    if "hubsession" in has:
        if "h0" not in mgr.sessions:
            evs.append(("SESSUP", "hub", "h0", "normal", None))
        else:
            evs.append(("SESSDOWN", "hub", "h0"))
            sids.append(("hub", "h0"))
    # Where a late, relayed or never-sent response comes from: any address will do.
    src0 = cfg.sources[0] if cfg.sources else (cfg.records[0] if cfg.records else X1)
    for p, sid in sids:
        table = mgr.table(sid)
        limited = table[1] == "limited"
        if p != "hub":
            if "onlybig" in has:
                evs.append(("CAND", p, sid, 1, tuple(cfg.records)))
                evs.append(("CAND", p, sid, 1, tuple(cfg.records[:4])))
            else:
                for r in cfg.records:
                    evs.append(("CAND", p, sid, 1, (r,)))
            if "gens" in has:
                evs.append(("CAND", p, sid, 2, ()))
        for src in cfg.sources:
            evs.append(("REQ", p, sid, src, "c", "q"))
            evs.append(("PACKET", p, sid, src))
        # A response: the peer answers a request it was given. On a normal session only a
        # request sealed under that table reached it; the attacker, who holds the limited
        # session, answers with any outstanding token (see the top).
        for token, (tb, to, _) in sorted(mgr.out.items()):
            if limited or tb == table:
                more = ({OWN_NEW} if "locals" in has else set()) | ({REFLEX_OTHER} if "advertise" in has else set())
                if p == "hub":
                    more = {REFLEX, REFLEX_OTHER}
                for observed in sorted({OWN, X1} | more):
                    evs.append(("RESP", p, sid, to if to != "relay" else src0, token, observed))
                # The same response arriving from another address (a kept path's case).
                if "gens" in has and to != "relay" and to != src0:
                    evs.append(("RESP", p, sid, src0, token, OWN))
        # A response to a request whose path was erased meanwhile (one mutation keeps these).
        for token, (tb, to, _) in sorted(mgr.ghost.items()):
            if tb == table:
                evs.append(("RESP", p, sid, to, token, OWN))
        # A response that comes too late: to a request that is no longer outstanding.
        for (tb, to), token in sorted(mgr.late.items(), key=str):
            if (tb, to) in mgr.paths and token not in mgr.out and (limited or tb == table):
                evs.append(("RESP", p, sid, src0, token, OWN))
        # On the session it holds, the attacker also answers a request nobody sent.
        if limited:
            evs.append(("RESP", p, sid, src0, "never-sent", OWN))
    for (table, to), state in sorted(mgr.paths.items(), key=str):
        if "two" in has and to != "relay" and to not in cfg.records[:2]:
            continue                            # a bound: only two of the listed addresses are used
        evs.append(("PROBE", table, to))
        evs.append(("DATA", table, to))
        evs.append(("CONTROL", table, to))
        if "advertise" in has:
            evs.append(("ADVERTISE", table, to))
        if state == "validated" and "fail" in has:
            evs.append(("FAIL", table, to))
    return evs


def explore(cfg, mutation=None, limit=4000000):
    """Breadth first over every event sequence. Returns (states, transitions, found),
    found being None or (violation, the trace that reaches it).

    A state is kept as a pickled blob while it waits, and remembered by a 128-bit digest
    of its canonical form (so "every state" is up to a collision of that digest). The
    trace to a violation is rebuilt by replaying the events that led there."""
    mgr, mon, head = start(cfg, mutation)
    digest = lambda m, o: hashlib.blake2b(repr((m.canon(), o.canon())).encode(), digest_size=16).digest()
    first = digest(mgr, mon)
    parent = {first: None}                   # digest -> (the digest before, the event)
    queue = deque([(first, pickle.dumps((mgr, mon), pickle.HIGHEST_PROTOCOL))])
    transitions = 0

    def trace(key, last):
        evs = []
        while parent[key] is not None:
            key, ev = parent[key]
            evs.append(ev)
        m, _, lines = start(cfg, mutation)
        for ev in reversed(evs):
            lines += m.step(ev)
        return lines + last

    while queue:
        here, blob = queue.popleft()
        for ev in events(cfg, pickle.loads(blob)[0]):
            m2, o2 = pickle.loads(blob)
            lines = m2.step(ev)
            if lines is None:
                continue
            transitions += 1
            for n, line in enumerate(lines):
                bad = o2.feed(line)
                if bad:
                    return len(parent), transitions, (" ;; ".join(bad), trace(here, lines[:n + 1]))   # every fault of the first faulting line
            key = digest(m2, o2)
            if key not in parent:
                if len(parent) >= limit:
                    return len(parent), transitions, ("STATE LIMIT REACHED: not exhaustive", [])
                parent[key] = (here, ev)
                queue.append((key, pickle.dumps((m2, o2), pickle.HIGHEST_PROTOCOL)))
    return len(parent), transitions, None


def walk(cfg, seed, steps, mutation=None):
    """One random walk with the spec's own numbers. Returns (lines, violation or None)."""
    rng = random.Random(seed)
    real = Config(cfg.name, cfg.peers, cfg.records, cfg.sources, " ".join(sorted(cfg.has)),
                  ticks=(300, 1000, 3500, 26000, 61000), iamhub=cfg.iamhub, numbers=Numbers())
    mgr, mon, lines = start(real, mutation)
    for _ in range(steps):
        evs = events(real, mgr)
        # Probing is what the budget is about: lean toward it.
        probes = [e for e in evs if e[0] == "PROBE"]
        ev = rng.choice(probes) if probes and rng.random() < 0.6 else rng.choice(evs)
        new = mgr.step(ev)
        if new is None:
            continue
        for line in new:
            lines.append(line)
            bad = mon.feed(line)
            if bad:
                return lines, bad[0]
    return lines, None


def judge(path):
    mon = Monitor()
    failed = 0
    with open(path) as f:
        for n, line in enumerate(f, 1):
            if line.strip() == "RESET":         # a new sequence: a new machine
                for bad in mon.flush():
                    failed += 1
                    print("line %d: %s\n    (at the end of the sequence)" % (n, bad))
                mon = Monitor()
                continue
            for bad in mon.feed(line):
                failed += 1
                print("line %d: %s\n    %s" % (n, bad, line.strip()))
    for bad in mon.flush():
        failed += 1
        print("at the end: %s" % bad)
    print("RESULT: %s" % ("the trace keeps PA1 to PA4, PA6 and PA8" if not failed else "%d VIOLATIONS" % failed))
    return 1 if failed else 0


def _task(arg):
    """One exploration: a configuration as it is, or with one mutation (skipped once
    another configuration has caught that mutation)."""
    n, (cname, mutation), done, limit = arg
    if mutation is not None and done.get(mutation):
        return n, (0, 0, ("SKIPPED", []))
    cfg = [c for c in CONFIGS if c.name == cname][0]
    # A mutation is looked for breadth first, so the shortest sequence that shows it comes
    # early: its search stops at `limit` states and then counts as "not caught here".
    result = explore(cfg, mutation) if mutation is None else explore(cfg, mutation, limit)
    if mutation is not None and result[2] and not result[2][0].startswith("STATE LIMIT"):
        done[mutation] = True
    print("done: %s %s states=%d %s" % (cname[:1], mutation or "-", result[0],
                                        result[2][0] if result[2] else "end reached, clean"), flush=True)
    return n, result


WALK_SEEDS = 20     # walks for each configuration: seeds 0 to 19
WALK_STEPS = 4000   # events in a walk

# AIMED WALKS. A random walk does not fall into some places where a manager can go wrong,
# so a manager that goes wrong there passes all of the walks above: 64 requests to one IP
# address inside 60 seconds (no configuration lists more than two ports of an address,
# and one path in Probing sends at most 8 in that time); a kept path that nothing has
# been heard on for 30 seconds while its requests are still answered, from elsewhere; a
# response that arrives on a limited session for a request of the pair table. Each walk
# below BEGINS with a planned sequence that leads there and then goes on at random. They
# are walks only: their worlds are not explored (the first is far too large), and the
# rule model's part in them is small, since what they are for is the real manager's
# trace, judged by the monitor. They are written to the walks file after the others.
AIMED_SEEDS = 5     # of each: the planned beginning is the same, the random rest differs
AIMED_TAIL = 300    # random events after the planned beginning
PORTS16 = ["198.18.6.6:%d" % n for n in range(1, 17)]


def _plan_budget(mgr, rng):
    # PN8's shape: three members each list sixteen ports of one IP address on a normal
    # session; a fourth comes two seconds later and lists the same. A manager wants 3
    # requests for each of 48 paths in the first 0.6 seconds: the 64 and the 8 kept for
    # newcomers are what hold it.
    yield ("T", 300)
    for i in range(3):
        yield ("SESSUP", "p%d" % (i + 1), "n%d" % i, "normal", None)
    for i in range(3):
        yield ("CAND", "p%d" % (i + 1), "n%d" % i, 1, tuple(PORTS16))
    for _ in range(7):
        yield ("T", 300)
    yield ("SESSUP", "p4", "n3", "normal", None)
    yield ("CAND", "p4", "n3", 1, tuple(PORTS16))
    for _ in range(4):
        yield ("T", 300)
    for _ in range(8):
        yield ("T", 1000)
    # The lists renewed, and the same again inside the same minute.
    for i in range(4):
        yield ("CAND", "p%d" % (i + 1), "n%d" % i, 2, tuple(PORTS16))
    for _ in range(10):
        yield ("T", 1000 + 100 * rng.randrange(5))


def _plan_kept(mgr, rng):
    # A path is validated and used; its record leaves the list, so it is a kept path
    # (7.1); from then every request on it is answered FROM ANOTHER ADDRESS, so no
    # request goes unanswered and nothing is heard on the path itself. After 30 seconds
    # of that it must be gone, and nothing more may go to it.
    table = ("p1", "pair")
    yield ("T", 300)
    yield ("SESSUP", "p1", "n0", "normal", None)
    yield ("CAND", "p1", "n0", 1, (A1,))
    yield ("T", 300)
    yield ("PROBE", table, A1)
    yield ("RESP", "p1", "n0", A1, _newest(mgr, table, A1), OWN)
    yield ("T", 1000)
    yield ("PACKET", "p1", "n0", A1)
    yield ("CAND", "p1", "n0", 2, ())
    for _ in range(40):
        yield ("T", 1000)
        if (table, A1) in mgr.paths:
            yield ("PROBE", table, A1)
            yield ("RESP", "p1", "n0", X1, _newest(mgr, table, A1), OWN)


def _plan_limited(mgr, rng):
    # A member with a normal session and a limited one the attacker holds. The machine
    # probes the pair table's path; the response comes on the LIMITED session, with the
    # request's token (allowed here, see the top). It validates nothing in the pair table.
    table = ("p1", "pair")
    yield ("T", 300)
    yield ("SESSUP", "p1", "n0", "normal", None)
    yield ("SESSUP", "p1", "l0", "limited", None)
    yield ("CAND", "p1", "n0", 1, (A1,))
    for _ in range(6):
        yield ("T", 300)
        yield ("PROBE", table, A1)
        yield ("RESP", "p1", "l0", A1, _newest(mgr, table, A1), OWN)
    for _ in range(12):
        yield ("T", 1000)


def _newest(mgr, table, to):
    """The token of the rule model's newest request on a path."""
    mine = [(v[2], int(t[1:]), t) for t, v in mgr.out.items() if (v[0], v[1]) == (table, to)]
    if not mine:
        raise SystemExit("an aimed walk: no request is out on %s %s" % (table, to))
    return max(mine)[2]


AIMED = [
    (Config("T: aimed at the budget: three members each list sixteen ports of one IP address, a fourth comes later (PN8)",
            ["p1", "p2", "p3", "p4"], PORTS16, [X1], "onlybig", ticks=(300, 1000)), _plan_budget),
    (Config("U: aimed at a kept path: its record withdrawn, its requests answered from another address for 40 seconds",
            ["p1"], [A1], [X1], "gens", ticks=(1000,)), _plan_kept),
    (Config("V: aimed at the tables: a response on the limited session for a request of the pair table",
            ["p1"], [A1], [X1], "limited", ticks=(300, 1000)), _plan_limited),
]


def aimed_walk(cfg, plan, seed):
    """One aimed walk with the spec's own numbers: the planned beginning, then AIMED_TAIL
    random events. Returns (lines, violation or None), as walk() does."""
    rng = random.Random(seed)
    real = Config(cfg.name, cfg.peers, cfg.records, cfg.sources, " ".join(sorted(cfg.has)),
                  ticks=tuple(cfg.ticks), iamhub=cfg.iamhub, numbers=Numbers())
    mgr, mon, lines = start(real)

    def take(new):
        for line in new:
            lines.append(line)
            bad = mon.feed(line)
            if bad:
                return bad[0]
        return None

    for ev in plan(mgr, rng):
        new = mgr.step(ev)
        if new is None:
            raise SystemExit("aimed walk %s: a planned event does nothing: %r" % (cfg.name[:1], ev))
        bad = take(new)
        if bad:
            return lines, bad
    for _ in range(AIMED_TAIL):
        new = mgr.step(rng.choice(events(real, mgr)))
        if new is None:
            continue
        bad = take(new)
        if bad:
            return lines, bad
    return lines, None


def _walk_task(task):
    name, seed = task
    for cfg, plan in AIMED:
        if cfg.name == name:
            return aimed_walk(cfg, plan, seed)
    cfg = next(c for c in CONFIGS if c.name == name)
    return walk(cfg, seed, WALK_STEPS)


def walks(configs, path=None, jobs=1):
    """The random walks of the rule model with the spec's own numbers, each judged by the
    monitor as it is made; written to `path`, if one is given, as the input sequences an
    implementation replays. The same walks every time, in the same order, whatever
    `jobs` is: the seeds are fixed and each walk is made by itself. Returns whether every
    walk was clean."""
    total, clean, out = 0, True, []
    # The aimed walks go after the others, and with every run of all the configurations
    # (not with `--only`, which names explored ones).
    aimed = [cfg for cfg, _ in AIMED] if len(configs) == len(CONFIGS) else []
    tasks = [(cfg.name, seed) for cfg in configs for seed in range(WALK_SEEDS)]
    tasks += [(cfg.name, seed) for cfg in aimed for seed in range(AIMED_SEEDS)]
    if jobs > 1:
        import multiprocessing
        with multiprocessing.Pool(jobs) as pool:
            made = pool.map(_walk_task, tasks, chunksize=1)
    else:
        made = [_walk_task(t) for t in tasks]
    made = iter(made)
    for cfg, seeds in [(c, WALK_SEEDS) for c in configs] + [(c, AIMED_SEEDS) for c in aimed]:
        for seed in range(seeds):
            lines, bad = next(made)
            total += len(lines)
            if bad:
                clean = False
                print("walk config %s seed %d: VIOLATION %s" % (cfg.name[:1], seed, bad))
            if path is not None:
                out.append("# ---- config %s seed %d\nRESET\n" % (cfg.name[:1], seed))
                out.extend(("# " + line if line.startswith(">") else line) + "\n" for line in lines)
    print("walks with the spec's numbers: %d, %d trace lines, %s" % (
        len(tasks), total, "all clean" if clean else "VIOLATIONS, see above"))
    if path is not None:
        with open(path, "w") as f:
            f.write("# Input sequences for an implementation to replay (paths_check.py --walks).\n")
            f.write("# Lines starting with '>' are what the RULE MODEL did, kept as comments: an\n")
            f.write("# implementation writes its own '>' lines and the monitor judges those.\n")
            f.write("# %d configurations, seeds 0 to %d each, %d events a walk.\n" % (len(configs), WALK_SEEDS - 1, WALK_STEPS))
            if aimed:
                f.write("# Then %d aimed walks, seeds 0 to %d each: a planned beginning and %d random events.\n" % (
                    len(aimed), AIMED_SEEDS - 1, AIMED_TAIL))
            f.writelines(out)
        print("wrote %s" % path)
    return clean


def main(argv):
    if len(argv) >= 2 and argv[0] == "--monitor":
        return judge(argv[1])
    configs = CONFIGS
    if "--only" in argv:
        pick = argv[argv.index("--only") + 1].split(",")
        configs = [c for c in CONFIGS if c.name[:1] in pick]
    if "--walks-only" in argv:
        # No exploration and no mutation: the walks alone, for a gate.
        jobs = int(argv[argv.index("--parallel") + 1]) if "--parallel" in argv else 1
        clean = walks(configs, argv[argv.index("--walks-only") + 1], jobs)
        print("RESULT: %s" % ("every walk is clean (nothing was explored)" if clean else "FAILED"))
        return 0 if clean else 1
    names = MUTATIONS
    if "--mutations" in argv:
        pick = argv[argv.index("--mutations") + 1].split(",")
        names = {k: v for k, v in MUTATIONS.items() if k in pick} if pick != ["none"] else {}
    ok = True
    caught = {name: None for name in names}
    jobs = int(argv[argv.index("--parallel") + 1]) if "--parallel" in argv else 1
    # Every configuration as it is; then the mutations, configuration by configuration,
    # the small ones first; a mutation already caught is not run again.
    cheap = sorted(configs, key=lambda c: "CSMNRABDHOPQLKGEFIJWX".index(c.name[0]))   # roughly smallest first
    tasks = [(c.name, None) for c in configs] + [(c.name, m) for c in cheap for m in names]
    limit = int(argv[argv.index("--mutation-limit") + 1]) if "--mutation-limit" in argv else 150000
    results = [None] * len(tasks)
    if jobs > 1:
        import multiprocessing
        with multiprocessing.Manager() as shared:
            done = shared.dict()
            with multiprocessing.Pool(jobs) as pool:
                for n, r in pool.imap_unordered(_task, [(n, t, done, limit) for n, t in enumerate(tasks)], chunksize=1):
                    results[n] = r
    else:
        done = {}
        for n, t in enumerate(tasks):
            results[n] = _task((n, t, done, limit))[1]
    for (cname, mutation), (states, transitions, found) in zip(tasks, results):
        if mutation is None:
            print("config %s" % cname)
            print("  states=%d transitions=%d" % (states, transitions))
            if found:
                ok = False
                print("  VIOLATION: %s" % found[0])
                for line in found[1][-25:]:
                    print("    " + line)
            else:
                print("  every property holds on every transition", flush=True)
        elif found and not found[0].startswith("STATE LIMIT") and found[0] != "SKIPPED":
            steps = len([x for x in found[1] if not x.startswith(">")])
            if caught[mutation] is None or steps < caught[mutation][1]:
                caught[mutation] = (cname[:1], steps, found[0])
    for name, hit in caught.items():
        if hit is None:
            ok = False
            print("mutation %-30s NOT CAUGHT in any configuration" % name)
        else:
            print("mutation %-30s caught in config %s, %d events: %s" % (name, hit[0], hit[1], hit[2]))
    # Random walks with the spec's own numbers, far past the exhaustive depth.
    walks_ok = walks(configs, argv[argv.index("--walks") + 1] if "--walks" in argv else None)
    ok = ok and walks_ok
    print("RESULT: %s" % ("every configuration holds, every mutation is caught, every walk is clean" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
