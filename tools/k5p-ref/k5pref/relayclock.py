"""Relay vectors (k5p-relay-v1.md draft 11, §9), the rows where time matters (3b), on a clock.

Every timer of relay §3 and §7 is a whole number of seconds (the open's resends at 1, 2 and 4 s; the
open after 10 s in Probing, again after 10, 20, 40 and then every 60 s; 30 s without a hub session;
300 s idle), so the clock steps one second at a time and runs each timer at its own second. At each
second, in this order: the hand actions of that second, the frames in flight delivered, each peer's
timers, the hub's §7 timers, and the probes (a relayed path validates when its probe is answered,
that is when the other peer holds the same set, Paths §3). Each record carries its account.

Draft 10 (§3's third and fourth cases): a relayed path that has been Validated since its set was granted and goes to
Probing opens at once (one that never was, after 10 s in Probing); with the peer's own hub path not Validated, one open
is handed to K5P all the same and waits for a path. For that, each peer has a small model of its K5P session with the
hub: a non-empty packet to the hub that nothing answers starts DEAD_AFTER (K5P §5, 15 s), which gives the peer a new
session with the hub (its handshake taken to complete within that second), and §3's second case then opens every pair.
"""

from collections import OrderedDict

from . import fixtures as F
from . import handgiven as HG
from . import relay as RL
from . import relayvec as X
from . import vectors as V
from .fragments import FragmentResponder
from .handshake import Identity, cookie_value
from .negatives import initiator
from .wire import Drop, rep

H = bytes.hex
OPEN_RESENDS = (1, 2, 4)
PROBING_OPENS = (10, 20, 40)             # after the first open of a Probing episode; then every 60 s
FIRST_WAIT = 10                          # §3: a path never Validated since its grant opens after 10 s in Probing
OPEN_CAP = 10                            # §3 (draft 10): at most one such open for a set in any 10 seconds
DEAD_AFTER = 15                          # K5P §5


class Driver:
    """A peer's §3 timers around a RelayPeer: the open's resends, and the open after 10 s in Probing while its
    own path to the hub is Validated."""

    def __init__(self, name, peer, hub_addr):
        self.name, self.p, self.hub_addr = name, peer, hub_addr
        self.open_at = None             # (first sent, resends done) of an open with no answer yet
        self.probing_since = None       # when its paths of the set went to Probing (with its hub path Validated)
        self.probe_opens = 0
        self.first_open = None          # the first open of this Probing episode
        self.last_open = None           # §3 (draft 10): at most one such open for a set in any 10 s
        self.ever_valid = set()         # (hub, other): a path of the set has been Validated since the set was granted
        self.handed = None              # §3's fourth case: the open handed to K5P, waiting for a path
        self.dead_from = None           # K5P §5: the first non-empty packet to the hub that nothing answered
        self.hub_path_ok = True
        self.req = 7
        # §3: the 10 s of a path never Validated since its grant count only while its own path to the hub is Validated
        self.count_from = None          # when the present stretch of counting began
        self.counted = 0                # seconds counted in earlier stretches

    def start_count(self, t):
        """A new grant, or a path back to Probing: the count starts again (at once if the hub path is Validated)."""
        self.counted, self.count_from = 0, (t if self.hub_path_ok else None)

    def hub_counts(self, t):
        """§3 (R3.11): pause the count while the peer's own path to the hub is not Validated; resume when it is."""
        if self.hub_path_ok and self.count_from is None:
            self.count_from = t
        elif not self.hub_path_ok and self.count_from is not None:
            self.counted += t - self.count_from
            self.count_from = None

    def waited(self, t):
        return None if self.count_from is None else self.counted + (t - self.count_from)

    def sent_open(self, now):
        self.open_at = (now, 0)


class RelaySim:
    def __init__(self, hub, drivers, lose=None):
        self.hub, self.d = hub, drivers          # pid -> Driver
        self.t = 0
        self.at = {}                             # second -> [fn]
        self.flight = []                         # (to, ctype, body)
        self.lose = lose or (lambda to, ct, body: False)
        self.probe_lost = lambda pid, t: False   # a row's loss of every envelope on a peer's relayed path
        self.trace = []
        self.dropped = []                        # frames a peer dropped (relay draft 18)

    def hand(self, t, fn):
        self.at.setdefault(t, []).append(fn)

    def frames(self, frames, t):
        for to, ct, body in frames:
            lost = self.lose(to, ct, body)
            who = "hub" if to == X.HUB else self.d[to].name
            self.trace.append(OrderedDict([("t", t), ("to", who), ("frame", RL.FRAME_NAMES[ct]), ("body", H(body)), ("lost", lost)]))
            if not lost:
                self.flight.append((to, ct, body))

    def _deliver(self, t):
        while self.flight:
            to, ct, body = self.flight.pop(0)
            if to == X.HUB:
                continue                         # frames to the hub are handled where they are sent
            try:
                self._deliver_one(to, ct, body, t)
            except Drop as e:
                # relay draft 18: a frame the peer drops (behind the door): counted there, answered with nothing
                self.dropped.append(OrderedDict([("t", t), ("at", self.d[to].name), ("frame", RL.FRAME_NAMES[ct]),
                                                 ("why", "%s (%s)" % (e.step, e.reason))]))

    def _deliver_one(self, to, ct, body, t):
        p = self.d[to]
        if ct == RL.RELAY_GRANT:
            held = {k: v["set_no"] for k, v in p.p.sets.items()}
            out = p.p.on_grant(X.HUB, "normal", body, t)
            p.open_at = None
            if not out:
                key = (X.HUB, RL.parse_grant(body)["peer_id"])
                if held.get(key) != p.p.sets[key]["set_no"]:
                    p.ever_valid.discard(key)        # a new set: none of its paths has been Validated yet
                    p.probing_since = t if p.hub_path_ok else None
                    p.probe_opens, p.first_open = 0, None
                    p.start_count(t)
            self.to_hub(to, out, t)
        elif ct == RL.RELAY_CLOSE:
            p.p.on_close(X.HUB, body, t)
        elif ct == RL.RELAY_SIZE:
            p.p.on_size(X.HUB, body, t)
        elif ct == RL.RELAY_REFUSE:
            p.open_at = None
            other = next(o for (h, o) in p.p.wanted if h == X.HUB)
            p.p.on_refuse(X.HUB, other, body, t)       # §3: a refusal erases the peer's set for that pair

    def to_hub(self, frm, frames, t):
        for _to, ct, body in frames:
            self.trace.append(OrderedDict([("t", t), ("to", "hub"), ("from", self.d[frm].name), ("frame", RL.FRAME_NAMES[ct]),
                                           ("body", H(body)), ("lost", False)]))
            A = self.hub.peers[frm]
            d = self.d[frm]
            if ct == RL.RELAY_OPEN:
                try:
                    self.frames(self.hub.on_open(frm, A.current(), body, t), t)
                    d.dead_from = None                   # answered: something authenticates on the session
                except Drop as e:
                    self.trace[-1]["dropped at the hub"] = e.step
                    if d.dead_from is None:
                        d.dead_from = t                  # K5P §5: a non-empty packet nothing answers
            elif ct == RL.RELAY_CLOSE:
                self.frames(self.hub.on_close(frm, A.current(), body, t), t)

    def _dead_after(self, pid, p, t):
        """K5P §5 on the peer's session with the hub: 15 s after a non-empty packet nothing answered, a handshake; the
        restarted hub answers it, so a new session (within the second). §3's fourth case's open was sealed on the old
        session and is never sent; the new session's handshake validated the path to the hub; then §3's second case."""
        if p.dead_from is None or t - p.dead_from < DEAD_AFTER:
            return
        self.p_log(p, t, "DEAD_AFTER on its session with the hub (%g s after the packet at t=%g): a handshake; a new session"
                   % (t - p.dead_from, p.dead_from))
        p.dead_from = None
        if p.handed is not None:
            self.p_log(p, t, "the RELAY_OPEN handed to K5P at t=%g is never sent: it was for the old session" % p.handed)
            p.handed = None
        p.hub_path_ok = True
        hp = self.hub.peers[pid]
        for s_ in hp.sessions:
            s_["current"] = False
        hp.sessions.append(dict(kind="normal", lanes=4, current=True, counts=True, alive=True))
        self.hub.log.append("t=%g a new session with %s" % (t, pid.hex()[:8]))
        out = p.p.hub_session_established(X.HUB, False, p.req, t)
        if out:
            p.sent_open(t)
            p.last_open = t
        self.to_hub(pid, out, t)

    def _peer_timers(self, t):
        for pid, p in self.d.items():
            self._dead_after(pid, p, t)
            if p.open_at is not None:
                t0, n = p.open_at
                if n < len(OPEN_RESENDS) and t - t0 >= sum(OPEN_RESENDS[:n + 1]):
                    p.open_at = (t0, n + 1)
                    other = next(o for (h, o) in p.p.wanted if h == X.HUB)
                    self.p_log(p, t, "RELAY_OPEN resent (%d s with no answer)" % OPEN_RESENDS[n])
                    self.to_hub(pid, [(X.HUB, RL.RELAY_OPEN, RL.f_open(p.req, other, p.p.wanted[(X.HUB, other)]))], t)
            probing = [k for k, v in p.p.paths.items() if v == "Probing"]
            if not probing:
                continue
            other = probing[0][1]
            key = (X.HUB, other)
            lanes = p.p.sets.get(key, {}).get("lanes", 1)
            was_valid = key in p.ever_valid
            if not was_valid and p.probe_opens == 0:
                p.hub_counts(t)
            if not p.hub_path_ok:
                # §3's fourth case (draft 10): handed to K5P at once, for one pair at that hub; it waits for a path, and
                # DEAD_AFTER runs from it
                if was_valid and p.handed is None:
                    p.handed = t
                    if p.dead_from is None:
                        p.dead_from = t
                    self.p_log(p, t, "a relayed path, Validated since its grant, went to Probing while its path to the hub "
                               "is not Validated: one RELAY_OPEN handed to K5P; it waits for a path")
                continue
            if not was_valid and p.probe_opens == 0:
                w = p.waited(t)
                if w is None or w < FIRST_WAIT:
                    continue
                due = t
            elif p.probing_since is None:
                continue
            elif p.probe_opens == 0:
                due = p.probing_since
            else:
                due = self.reopen_due(p)
            if t < due or (p.last_open is not None and t - p.last_open < OPEN_CAP):
                continue
            p.probe_opens += 1
            if p.first_open is None:
                p.first_open = t
            p.last_open = t
            p.p.wanted = getattr(p.p, "wanted", {})
            p.p.wanted[key] = lanes
            if was_valid and p.probe_opens == 1:
                self.p_log(p, t, "a relayed path in Probing (at once: the path was Validated since its grant and went to "
                                 "Probing): RELAY_OPEN")
            else:
                self.p_log(p, t, "a relayed path in Probing for %g s with its hub path Validated: RELAY_OPEN" % (t - p.probing_since))
            p.sent_open(t)
            self.to_hub(pid, [(X.HUB, RL.RELAY_OPEN, RL.f_open(p.req, other, lanes))], t)

    def reopen_due(self, p):
        """§3's third case: "again 10, 20 and 40 seconds after the first, and then every 60 seconds", each offset counted
        from the first open of the episode (draft 11, EN32): 10, 20, 40, 100, 160 ..."""
        n = p.probe_opens - 1
        return p.first_open + (PROBING_OPENS[n] if n < 3 else PROBING_OPENS[-1] + 60 * (n - 2))

    def p_log(self, p, t, s):
        p.p.log.append("t=%g %s" % (t, s))

    def _probes(self, t):
        before = {pid: dict(p.p.paths) for pid, p in self.d.items()}
        peers = [p.p for p in self.d.values()]
        for p in peers:
            if self.probe_lost(p.pid, t):
                continue
            for (h, other, lane) in list(p.paths):
                q = next((x for x in peers if x.pid == other), None)
                ps = self.hub.set_of(p.pid, other)
                mine = p.sets[(h, other)]["set_no"]
                if q is not None and q.sets.get((h, p.pid), {}).get("set_no") == mine and ps is not None and ps.set_no == mine:
                    p.paths[(h, other, lane)] = "Validated"
        for pid, p in self.d.items():
            for k, v in p.p.paths.items():
                if v == "Validated" and before[pid].get(k) != "Validated":
                    self.p_log(p, t, "relayed path to %s lane %d Validated (its probe answered)" % (k[1].hex()[:8], k[2]))
                    p.probing_since = None
                    p.probe_opens, p.first_open = 0, None
                    p.ever_valid.add(k[:2])
                    p.counted, p.count_from = 0, None

    def to_probing(self, p, t, why):
        """A peer's relayed paths go to Probing (Paths §4: its measurement went unanswered)."""
        for k in p.p.paths:
            p.p.paths[k] = "Probing"
        p.probing_since = t if p.hub_path_ok else None
        p.probe_opens, p.first_open = 0, None
        p.start_count(t)
        self.p_log(p, t, "its relayed paths went to Probing (%s)" % why)

    def restart_hub(self, t):
        """The hub restarts: its table and its sessions are gone (its peers' old sessions are still alive at them)."""
        for ps in list(self.hub.sets.values()):
            self.hub._delete(ps, "the hub restarts: its table is gone", t, tell=())
        self.hub._set_no = rep(0x51, 8)                  # §9: the restarted hub draws 51... for its set_no
        for hp in self.hub.peers.values():
            for s_ in hp.sessions:
                s_["alive"] = False
            hp.last_session = t
        self.hub.log.append("t=%g the hub restarted: no sets, no sessions; its peers' old sessions are still alive at them" % t)

    def run(self, until):
        while self.t <= until:
            t = self.t
            for fn in self.at.pop(t, []):
                fn(t)
            self._deliver(t)
            self._peer_timers(t)
            self._deliver(t)
            self.frames(self.hub.tick(t), t)
            self._deliver(t)
            self._probes(t)
            self.t += 1


def world():
    I, R, hub, hub_addr, pa, pb = X._world()
    hub._ids += [rep(0x60 + k, 8) for k in range(16)]
    da, db = Driver("A", pa, hub_addr), Driver("B", pb, hub_addr)
    db.req = X.REQ_B                                         # B's own req, wherever B opens (§9)
    pa.wanted = {(X.HUB, R.peer_id): 1}
    return I, R, hub, hub_addr, pa, pb, da, db


def account(sim, I, R):
    return OrderedDict([("frames", sim.trace), ("hub's log", sim.hub.log), ("A's log", sim.d[I.peer_id].p.log),
                        ("B's log", sim.d[R.peer_id].p.log)])


def first_open(sim, I, R, t=0):
    sim.hand(t, lambda tt: (sim.d[I.peer_id].sent_open(tt),
                            sim.to_hub(I.peer_id, [(X.HUB, RL.RELAY_OPEN, RL.f_open(7, R.peer_id, 1))], tt)))


def rec(rid, inp, required, observed, **more):
    hand = more.pop(HG.KEY, None)          # the frames given by hand: an input, beside the input
    return OrderedDict([("id", rid), ("input", inp)] + ([(HG.KEY, hand)] if hand is not None else [])
                       + [("required", required), ("observed", observed)] + list(more.items()))


def en14():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    first_open(sim, I, R)
    sim.run(301)
    idle = [l for l in hub.log if "nothing forwarded for 300 s" in l]
    I2, R2, hub2, hub_addr2, pa2, pb2, da2, db2 = world()
    sim2 = RelaySim(hub2, {I2.peer_id: da2, R2.peer_id: db2})
    first_open(sim2, I2, R2)

    def b_gone(t):
        for s in hub2.peers[R2.peer_id].sessions:
            s["alive"] = False
        hub2.peers[R2.peer_id].last_session = t
    sim2.hand(1, b_gone)
    sim2.run(32)
    gone = [l for l in hub2.log if "no session with the hub for 30 s" in l]
    assert idle and idle[0].startswith("t=300 ") and gone and gone[0].startswith("t=31 ")
    assert (X.HUB, R.peer_id) not in pa.sets and (X.HUB, I.peer_id) not in pb.sets and (X.HUB, R2.peer_id) not in pa2.sets
    return rec("EN14", "a path set unused for 301 seconds (opened at 0 s, nothing forwarded); a peer (B) with no hub session of any kind "
                       "for 31 seconds (its last one ends at 1 s)", "deleted; RELAY_CLOSE sent",
               "the idle set was deleted at 300 s and RELAY_CLOSE sent to both; the second set was deleted at 31 s, 30 s after B's last "
               "session ended, and RELAY_CLOSE sent to A",
               idle_set=account(sim, I, R), peer_with_no_session=account(sim2, I2, R2))


PROBING_AFTER_RESTART = 6        # PROVISIONAL: the relayed paths go to Probing 6 s after the hub's restart (§7: at most 6.34 s)


def en15():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    first_open(sim, I, R)
    t_r, t_p = 5, 5 + PROBING_AFTER_RESTART
    sim.hand(t_r, sim.restart_hub)
    sim.hand(t_p, lambda t: [sim.to_probing(d, t, "the restarted hub forwards nothing") for d in (da, db)])
    sim.run(30)
    a_opens = [e for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] > t_r]
    first = a_opens[0]
    dead = [l for l in pa.log if "DEAD_AFTER" in l]
    new = pa.sets[(X.HUB, R.peer_id)]["set_no"]
    assert first["t"] == t_p and first.get("dropped at the hub", "").startswith("relay 3/1"), first
    assert all(e.get("dropped at the hub") for e in a_opens if e["t"] < t_p + DEAD_AFTER)
    assert dead and dead[0].startswith("t=%d " % (t_p + DEAD_AFTER)) and new == rep(0x51, 8)
    assert pb.sets[(X.HUB, I.peer_id)]["set_no"] == new and pa.paths[(X.HUB, R.peer_id, 0)] == "Validated"
    return rec("EN15", "the hub restarts at %d s while A's old session with it is still alive at A; the pair has traffic and A's path to "
                       "the hub is Validated; A's and B's relayed paths, Validated until then, go to Probing at %d s" % (t_r, t_p),
               "A's relayed path, Validated until then, goes to Probing, and in that step A sends RELAY_OPEN on its old session (§3's "
               "third case, at once). Nothing answers it or its resends. 15 seconds after that open DEAD_AFTER starts A's handshake; on "
               "the new session A sends RELAY_OPEN for every pair it wants there (§3's second case); the grant has a new set_no and "
               "replaces the set at both peers",
               "at %d s A sent RELAY_OPEN on its old session, in the step its relayed path went to Probing; the restarted hub has no "
               "session with A and answered nothing (dropped at relay 3/1), nor the open's resends and the 10 s one. At %d s A's "
               "DEAD_AFTER gave it a new session with the hub, and A opened its pair there; B did the same in that second, so the "
               "hub granted set_no %s to both, which replaced the set at A and at B; the path validated at %d s"
               % (t_p, t_p + DEAD_AFTER, H(new), t_p + DEAD_AFTER), account=account(sim, I, R))


def en31():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    first_open(sim, I, R)
    t_r, t_h, t_p = 5, 8, 5 + PROBING_AFTER_RESTART

    def hub_path_lost(t):
        da.hub_path_ok = False
        sim.p_log(da, t, "its own path to the hub went to Probing (its keepalive was not answered)")
    sim.hand(t_r, sim.restart_hub)
    sim.hand(t_h, hub_path_lost)
    sim.hand(t_p, lambda t: [sim.to_probing(d, t, "the restarted hub forwards nothing") for d in (da, db)])
    sim.run(30)
    a_to_hub = [e for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] > t_r]
    handed = [l for l in pa.log if "handed to K5P" in l]
    dead = [l for l in pa.log if "DEAD_AFTER" in l]
    never = [l for l in pa.log if "is never sent" in l]
    assert handed and handed[0].startswith("t=%d " % t_p)
    assert all(e["t"] >= t_p + DEAD_AFTER for e in a_to_hub), a_to_hub          # nothing on the old session
    assert dead and dead[0].startswith("t=%d " % (t_p + DEAD_AFTER)) and never
    assert pa.sets[(X.HUB, R.peer_id)]["set_no"] == rep(0x51, 8) and pa.paths[(X.HUB, R.peer_id, 0)] == "Validated"
    return rec("EN31", "the hub restarts at %d s; A's own path to it goes to Probing at %d s (its keepalive was not answered), before A's "
                       "relayed path, Validated until then, does at %d s (B's goes to Probing then too; B's path to the hub stays "
                       "Validated)" % (t_r, t_h, t_p),
               "when the relayed path goes to Probing A hands K5P one RELAY_OPEN at once; it waits for a path and is never sent on the "
               "old session; A's handshake starts 15 seconds after that step (K5P §5), not at A's next HEAD; on the new session A "
               "opens every pair it wants there",
               "at %d s A handed K5P one RELAY_OPEN (§3's fourth case): it waited for a path and A sent nothing to the hub on its old "
               "session. At %d s A's DEAD_AFTER gave it a new session (the handshake also validated its path to the hub); the handed "
               "open, sealed on the old session, was never sent; A opened its pair on the new session (refused with code 3: B had no "
               "session with the hub yet), B's own DEAD_AFTER in the same second brought B's session and its open, and the hub "
               "granted set_no 51... to both" % (t_p, t_p + DEAD_AFTER), account=account(sim, I, R))


def en32():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    first_open(sim, I, R)
    t_p, span = 5, 170
    sim.probe_lost = lambda pid, t: pid == I.peer_id and t_p <= t < t_p + span
    sim.hand(t_p, lambda t: sim.to_probing(da, t, "every envelope on it is lost"))
    sim.run(t_p + span - 1)
    opens = [e["t"] for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] >= t_p]
    offsets = [t - opens[0] for t in opens]
    grants = [e for e in sim.trace if e["frame"] == "RELAY_GRANT" and e["t"] >= t_p]
    assert opens[0] == t_p and offsets == [0, 10, 20, 40, 100, 160], offsets
    assert not {30, 70, 130} & set(offsets)
    assert len(grants) == 2 * len(opens) and all(e["t"] in opens for e in grants)      # each answered, to A and to B
    assert pa.sets[(X.HUB, R.peer_id)]["set_no"] == pb.sets[(X.HUB, I.peer_id)]["set_no"] == X.SET_NO
    assert all(v == "Probing" for v in pa.paths.values()) and all(v == "Validated" for v in pb.paths.values())
    assert not [e for e in sim.trace if e["t"] >= t_p and e["frame"] not in ("RELAY_OPEN", "RELAY_GRANT")]
    return rec("EN32", "A's relayed path to B, Validated until then, goes to Probing at %d s and stays there for %d s (every envelope "
                       "on it is lost, so its probes go unanswered); A and B keep their sessions with the hub, and A's path to the hub "
                       "stays Validated" % (t_p, span),
               "A sends RELAY_OPEN for the pair in the step the path goes to Probing, and again 10, 20, 40, 100 and 160 seconds after "
               "that first one: each offset is counted from the first open, and after 40 the opens are 60 seconds apart. It sends none "
               "at 30, 70 or 130 seconds. Each is answered with the same set, and nothing else changes",
               "A sent RELAY_OPEN at %s s, offsets %s from the first; none at 30, 70 or 130. The hub answered each with the same set "
               "(set_no %s) to A and to B, in the second it was sent; no other frame; A's path stayed in Probing to %d s"
               % (", ".join(map(str, opens)), ", ".join(map(str, offsets)), H(X.SET_NO), t_p + span - 1),
               opens=opens, offsets=offsets, account=account(sim, I, R))


def en16():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    lose_once = {"done": False}

    def lose(to, ct, body):
        if ct == RL.RELAY_GRANT and to == R.peer_id and not lose_once["done"]:
            lose_once["done"] = True
            return True
        return False
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db}, lose=lose)
    first_open(sim, I, R)
    sim.run(12)
    opens = [e for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN"]
    grants = [e for e in sim.trace if e["frame"] == "RELAY_GRANT" and not e["lost"] and e["t"] == opens[1]["t"]]
    assert opens[1]["t"] == 10 and pa.paths[(X.HUB, R.peer_id, 0)] == "Validated" and len(grants) == 2
    assert pa.sets[(X.HUB, R.peer_id)]["set_no"] == pb.sets[(X.HUB, I.peer_id)]["set_no"] == X.SET_NO
    return rec("EN16", "the RELAY_GRANT to B is lost", "A's path stays in Probing; A's RELAY_OPEN after 10 seconds is answered with the "
                       "same set to A and to B; the path validates",
               "A's path stayed in Probing (B held no set to answer its probes); at 10 s A sent RELAY_OPEN; the hub sent the same set "
               "(set_no %s) to A and to B; the path validated at 10 s" % H(X.SET_NO), account=account(sim, I, R))


def en17():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    lose_close = {"on": False}
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db},
                   lose=lambda to, ct, body: lose_close["on"] and ct == RL.RELAY_CLOSE and to == R.peer_id)
    first_open(sim, I, R)

    def a_closes(t):
        lose_close["on"] = True
        sim.to_hub(I.peer_id, [pa.close(X.HUB, R.peer_id, t)], t)
        lose_close["on"] = False
        pa.wanted = {}
        pb.wanted = {(X.HUB, I.peer_id): 1}
        sim.to_probing(db, t, "its probes go unanswered now")
    sim.hand(5, a_closes)
    sim.run(16)
    b_open = [e for e in sim.trace if e.get("from") == "B" and e["frame"] == "RELAY_OPEN"]
    held = pb.sets.get((X.HUB, I.peer_id))
    assert b_open and b_open[0]["t"] == 5 and held is not None and held["set_no"] != X.SET_NO
    return rec("EN17", "the hub's RELAY_CLOSE to B is lost (A closes the set at 5 s)", "B's path goes to Probing; B's RELAY_OPEN is "
                       "answered with a new set or a refusal; either way B holds no dead ids",
               "B's path, Validated until then, went to Probing at 5 s, and B sent RELAY_OPEN in that step (§3's third case, draft 10: "
               "at once); the hub made a new set (set_no %s) and granted it to both; B holds no dead ids" % H(held["set_no"]),
               account=account(sim, I, R))


def en26():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    sim = RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    first_open(sim, I, R)
    A = hub.peers[I.peer_id]

    def a_gone(t):
        for s in A.sessions:
            s["alive"] = False
        A.last_session = t
        hub.log.append("t=%g A's last session with the hub ended" % t)

    def a_back(t):
        A.sessions.append(dict(kind="normal", lanes=4, current=True, counts=True, alive=True))
        sim.to_hub(I.peer_id, pa.hub_session_established(X.HUB, False, 7, t), t)
    sim.hand(1, a_gone)
    sim.hand(21, a_back)
    sim.run(22)
    opens = [e for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] == 21]
    assert opens and pa.sets[(X.HUB, R.peer_id)]["set_no"] == X.SET_NO and hub.set_of(I.peer_id, R.peer_id) is not None
    return rec("EN26", "A has had no session with the hub for 20 seconds (1 s to 21 s), then a new one", "A sends RELAY_OPEN for every "
                       "pair it wants there; the same set comes back",
               "at 21 s A's new session with the hub was Established after a gap, so A sent RELAY_OPEN for its one wanted pair; the "
               "hub still held the set (deleted only after 30 s), and sent its grant again (set_no %s) to both" % H(X.SET_NO),
               account=account(sim, I, R))


def en24():
    I, R, hub, hub_addr, pa, pb, da, db = world()
    X._open(I, R, hub, pa, pb, 1)
    st = pa.paths[(X.HUB, R.peer_id, 0)]
    a = pa.may_send(X.HUB, R.peer_id, 0, "handshake")
    b = pa.may_send(X.HUB, R.peer_id, 0, "data")
    assert st == "Probing" and a and not b
    d, _n = pa.send(X.HUB, R.peer_id, 0, initiator(I, R).init_packet())
    return rec("EN24", "an INIT on a relayed path in Probing; an IP packet on it", "sent; refused by the sender's own check",
               "the path was in Probing: the INIT was sent (relay §1: handshake packets may go before the path is validated); the IP "
               "packet was refused by A's own check (nothing else goes before validation)",
               INIT_envelope=H(d), IP_packet="not sent")


def en13():
    """C opens 4 lanes to B; in one second it sends 1,000 INITs with valid mac2 across them, and floods fragment entries;
    then A's fragmented INIT to B through the same hub, at 1 s."""
    I, R = V.identities()
    C = Identity(s=rep(0x3C, 32), kem_seed=rep(0x3D, 64), ed_pub=rep(0x3F, 32), mldsa_pub=rep(0x3E, 1952))
    ro = V.roster_of(I, R, C)
    resp = V.make_responder(R, ro)
    fr = FragmentResponder(resp)
    c_ids = [rep(0x70 + k, 8) for k in range(4)]             # §9: C's 4 lanes' ids toward B, given (A's set made first)
    names = [RL.source_name(X.HUB, C.peer_id, x) for x in c_ids]
    verdicts = OrderedDict()
    for k in range(1000):
        name = names[k % 4]
        ini = V.make_initiator(X.SUITE, C, R.S, sender_index=(0x100000 + k).to_bytes(4, "little"),
                                 e_i=rep(0xC0, 4) + (0x100000 + k).to_bytes(4, "little") + rep(0xC0, 24))
        cookie = cookie_value(F.rk, name[0], 0)
        try:
            resp.handle_init(ini.init_packet(cookie), name, k / 1000.0, relayed=True, expect=C.peer_id)
            v = "answered"
        except Drop as d:
            v = "%s (%s)" % (d.step, d.reason)
        verdicts[v] = verdicts.get(v, 0) + 1
    frag_verdicts = OrderedDict()
    from .fragments import source_ip_key
    c_src = source_ip_key(names[0][0])
    assert all(source_ip_key(n[0]) == c_src for n in names)      # one source IP address (§4.8 step 4): the /64, the pair hub-C
    live_c = lambda: len([e for e in fr.reasm.values() if e["ip"] == c_src])
    most_live, log0 = 0, len(fr.log)
    for k in range(40):
        name = names[k % 4]
        ini = V.make_initiator(X.SUITE, C, R.S, sender_index=(0x200000 + k).to_bytes(4, "little"),
                                 e_i=rep(0xC0, 4) + (0x200000 + k).to_bytes(4, "little") + rep(0xC0, 24))
        ini.cookie = cookie_value(F.rk, name[0], 0)
        first = ini.send_fragments(2)[0][1]
        try:
            out = fr.handle(first, name, 0.5 + k / 100.0, relayed=True, expect=C.peer_id)
            v = "an entry made" if out == [] else "answered"
        except Drop as d:
            v = "%s (%s)" % (d.step, d.reason)
        frag_verdicts[v] = frag_verdicts.get(v, 0) + 1
        most_live = max(most_live, live_c())
    erased = [x for x in fr.log[log0:] if isinstance(x, tuple) and x[0].startswith("erased-oldest")]
    erased_by = OrderedDict()
    for x in erased:
        erased_by[x[0]] = erased_by.get(x[0], 0) + 1
    live_end = live_c()
    assert most_live == 4 and live_end == 4 and erased_by == {"erased-oldest-of-source": 36}, (most_live, live_end, erased_by)
    a_name = RL.source_name(X.HUB, I.peer_id, X.ID_AB)
    ini_a = V.make_initiator(X.SUITE, I, R.S)
    ini_a.cookie = cookie_value(F.rk, a_name[0], 0)
    replies = []
    for _d, fpk in ini_a.send_fragments(2):
        replies += fr.handle(fpk, a_name, 1.0, relayed=True, expect=I.peer_id)
    assert replies and verdicts.get("answered", 0) < 1000
    return rec("EN13", "member C opens 4 lanes to B (ids 70... to 73..., given; A's set is the one the hub made first) and sends 1,000 INITs in one second with valid mac2 "
                       "(each under the cookie for its own path's name), spread over its 4 relayed paths, and floods first fragments; then "
                       "A's fragmented INIT to B through the same hub, at 1 s", "C spends the budgets of its own names and of (hub, C); A's "
                       "handshake completes",
               "C's 1,000 INITs: %s. C's 40 first fragments (at 0.5 s to 0.89 s, 10 ms apart, none past its 1 second): %s, that is "
               "40 entries made over time, AT MOST 4 LIVE AT ONCE (§4.8 step 4: at most 4 per source IP address, and C's four names "
               "are one such address, their /64, the pair hub-C): from the fifth on, each new entry erased the oldest of that address "
               "(%d erased that way, none by the /48 or the table's limit; most live at once: %d; live after the fortieth: %d). A's two fragments under its own name (%s) were joined and answered "
               "(%d RESP fragment(s)): A's handshake goes on. C's names share their first 8 bytes (%s, the pair hub-C); A's begins %s"
               % (dict(verdicts), dict(frag_verdicts), erased_by.get("erased-oldest-of-source", 0), most_live, live_end,
                  H(a_name[0]), len(replies), H(names[0][0][:8]), H(a_name[0][:8])),
               C_names=[H(n[0]) for n in names], A_name=H(a_name[0]),
               C_fragment_entries=OrderedDict([("made", frag_verdicts.get("an entry made", 0)), ("most live at once", most_live),
                                               ("erased as the oldest of C's address", erased_by.get("erased-oldest-of-source", 0)),
                                               ("live after the fortieth", live_end)]))


def en22():
    """A relayed CONF's ACK; and the §8.6 count by name."""
    from . import scenarios as S
    I, R = V.identities()
    from .relayneg import C_PID
    B = S.Machine("B", R, I, V.roster_of(I, R), addr=F.other_src)
    ev2 = X.ev2()
    c_names = [RL.source_name(X.HUB, C_PID, rep(0x70 + k, 8)) for k in range(4)]
    a_name = RL.source_name(X.HUB, I.peer_id, X.ID_AB)
    for k in range(4):
        B.count_wrong_tag(S.tag_key(c_names[k % 4]), 10.0 * k)          # four wrong tags in 30 s from C, through the hub
    ignored_c = S.tag_key(c_names[0]) in B.ignore_until
    ignored_a = S.tag_key(a_name) in B.ignore_until
    assert ignored_c and not ignored_a
    return rec("EN22", "a relayed CONF: where the ACK goes; 4 wrong pair-key tags within a minute from C through a hub, then a pair-key "
                       "frame from A through the same hub", "in an envelope under the receiver's send_id; A's frame is processed (the "
                       "count is against C's name)",
               "the ACK of EV2's relayed CONF went back in an envelope under B's send_id (%s). B's §8.6 counter took C's four wrong tags "
               "against C's name, keyed by its first 8 bytes (the pair hub-C, relay §5), so pair-key frames from that name are ignored "
               "for 60 s; A's name (the pair hub-A) is not ignored, so A's pair-key frame through the same hub is processed. (C's "
               "four wrong tags are given to B's counter as from sessions whose handshake source is C's names; the frames themselves "
               "are not built: the count is what this row tests)" % H(X.ID_BA),
               ACK_envelope=ev2["ACK envelope"], C_key=H(S.tag_key(c_names[0])[0]), A_key=H(S.tag_key(a_name)[0]),
               ignored=OrderedDict([("C's name", ignored_c), ("A's name", ignored_a)]))


def relay_clocked():
    rows = [HG.run_stating(f) for f in (en13, en14, en15, en16, en17, en22, en24, en26, en31, en32)]
    return OrderedDict([
        ("what", "relay draft 11, §9's negative rows where time matters, on a one-second clock (§9: within one second, the actions "
                 "the row states by hand; the frames delivered; each peer's §3 timers, A then B; the hub's §7 timers; then the probes, "
                 "which carry no bytes: a relayed path is Validated at the first second at which the other peer and the hub hold the "
                 "same set). Fixed inputs as relay-ev and relay-en-stepped (§9): B's req 9 wherever it opens; in EN13 C has keys "
                 "(static secret 3C..., ML-KEM seed 3D..., device keys 3F... and 3E...), its peer_id their hash, and in EN22 C is 4C...; "
                 "C's ids toward B 70... to 73..., given; the restarted hub's set_no 51... (EN15, EN31); A opens the set (1 lane) at 0 s unless a "
                 "row says otherwise. Each peer's session with the hub (draft 10): a non-empty packet to the hub that nothing answers "
                 "starts K5P's DEAD_AFTER (15 s), and the handshake it starts is answered within that second (one round trip, nothing "
                 "lost: §7's part 4). EN29 and EN30 are not here: they need Paths §4 to §6's timers to the millisecond and two hubs' "
                 "data choice, which this clock does not carry"),
        ("provisional", OrderedDict([("C's INITs (EN13)", "the k-th, k counting from 0 (0 to 999; 0 to 39 for its fragments): "
                                                          "sender_index, and bytes 4 to 7 of e_i, the counter 0x100000 + k (0x200000 + k "
                                                          "for its fragments), little-endian; the rest of e_i C0..."),
                                     ("when the relayed paths go to Probing after the hub's restart (EN15, EN31)",
                                      "6 s after it (whole seconds; §7's part 1 allows at most 6.34 s with rto at most 333 ms)"),
                                     ("A's own path to the hub in EN31", "goes to Probing 3 s after the restart (8 s), before its relayed "
                                      "path; Validated again by the new session's handshake")])),
        ("rows", OrderedDict((r["id"], r) for r in rows))])


SETS = [("relay-en-clocked", relay_clocked)]
