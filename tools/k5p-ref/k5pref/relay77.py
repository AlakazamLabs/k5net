"""Relay group C (k5p-relay-v1.md draft 12): the liveness and recovery rows job 76's audit left "none" or "partial", as
records (job 77). EN29 and EN30 (a second hub crashes after the first's restart) and §7's parts run on a clock of whole
milliseconds: each peer's paths are pathsclock's machine (Paths §4, §5, §6), each peer's sessions with the hubs are
K5P's DEAD_AFTER and one round trip of handshake, and the restarted hub answers relay §3 as relay.py's Hub does. Each
rule is a method of its own, so a test can put a mutation in place of it."""

import copy
from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from . import fixtures as F
from . import pathsclock as C
from . import pathsm as PM
from . import pathsrest as PR
from . import relay as RL
from . import relayclock as RC
from . import relayneg as RN
from . import relayvec as X
from .clock import Sim as KSim
from .wire import Drop, rep

H = bytes.hex
ONE_WAY = 20                    # ms, a peer and a hub (a hub session's round trip 40 ms)
RELAYED_RTT = 4 * ONE_WAY       # a relayed path's round trip: A, hub, B, hub, A
DEAD_AFTER_MS = 15000


def rec(rid, rows, inp, required, **observed):
    return OrderedDict([("id", rid), ("rows", rows), ("input", inp), ("required", required)] + list(observed.items()))


def hub_frames(frames):
    return [OrderedDict([("to", to.hex()[:8]), ("frame", RL.FRAME_NAMES[ct]), ("body", H(b))]) for to, ct, b in frames]


# ------------------------------------------------------------------------------------------------- the two-hub clock
class TwoHubs:
    """A pair (A, B) carried by two hubs. Each peer has two relayed paths, through hub 1 and hub 2 (srtt 90 and 80 ms, so
    hub 2's is in use). Hub 1 restarts at `t_r`; hub 2 crashes at `t_c` (or never). A peer's relayed path through hub 1
    that goes from Validated to Probing sends §3's third-case open at once on its old session, which nothing answers;
    DEAD_AFTER (K5P §5) then starts a handshake 15 s after it; on the new session the peer sends §3's second-case open; the
    hub grants once both peers hold a session with it (an open before that is refused with code 3); a grant's path is
    probed and Validated as Paths §3 says. `traffic_from`: when the pair's traffic starts (§6: no measurement before)."""

    def __init__(self, t_r, t_c, hb_every, traffic_from=0, phase_b=1000):
        self.t_r, self.t_c, self.hb_every, self.traffic_from = t_r, t_c, hb_every, traffic_from
        self.log = []
        self.sim = OrderedDict()
        self.events = []                        # (t, peer, what)
        self.hub1 = {"A": "old", "B": "old"}    # each peer's session at hub 1: old (lost at the restart), new
        self.dead_from = {}
        self.handshake_at = {}
        self.pending = []                       # (arrival t, to, what)
        self.granted = False
        self.hb = []
        self.plog = OrderedDict()
        for name, at in (("A", 0), ("B", phase_b)):
            self.plog[name] = []
            s = C.Sim(self.plog[name])
            s.traffic = False
            self.sim[name] = (s, at)

    def ev(self, t, peer, what):
        self.events.append((t, peer, what))
        self.log.append("%7d > %s %s" % (t, peer, what))

    def traffic_for(self, peer, t):
        """§6: a pair with no traffic is not measured."""
        return t >= self.traffic_from

    def opens_on_new_session(self, peer):
        """§3's second case: on a new session with a hub after a gap, an open for every pair it wants there."""
        return True

    def setup(self, name, s, t):
        s.add(t, "h2", "relayed", 3, RELAYED_RTT, samples=(RELAYED_RTT,) * 8)
        s.add(t, "h1", "relayed", 3, RELAYED_RTT + 10, samples=(RELAYED_RTT + 10,) * 8)
        for pid in ("h1", "h2"):
            s.net[pid]["inbound"] = pid == "h2"

    def step(self, t):
        if t == self.t_r:
            self.ev(t, "hub 1", "restarts: no sets, no sessions")
            for s, _at in self.sim.values():
                if "h1" in s.net:
                    s.net["h1"].update(up=False, inbound=False)
        if self.t_c is not None and t == self.t_c:
            self.ev(t, "hub 2", "crashes and stays down")
            for s, _at in self.sim.values():
                s.net["h2"].update(up=False, inbound=False)
        if self.hb_every and t % self.hb_every == 0 and (self.t_c is None or t < self.t_c):
            self.hb.append(t)                    # a heartbeat from hub 2 on each hub-2 session: nothing here reads it
        for to, what in [(to, w) for at, to, w in self.pending if at == t]:
            self.arrive(t, to, what)
        self.pending = [x for x in self.pending if x[0] != t]
        for name, (s, at) in self.sim.items():
            if t == at:
                self.setup(name, s, t)
            s.traffic = self.traffic_for(name, t)
            before = s.paths["h1"].state if "h1" in s.paths else None
            s.step(t)
            after = s.paths["h1"].state if "h1" in s.paths else None
            if before in ("Validated", "Suspect") and after == "Probing" and self.hub1[name] == "old":
                self.ev(t, name, "relayed path through hub 1 to Probing: RELAY_OPEN at once on the old session (§3)")
                self.pending.append((t + ONE_WAY, "hub 1", ("open on the old session", name)))
                self.dead_from.setdefault(name, t)
            if name in self.dead_from and name not in self.handshake_at and t - self.dead_from[name] >= DEAD_AFTER_MS:
                self.handshake_at[name] = t
                self.ev(t, name, "DEAD_AFTER on its session with hub 1 (15 s after the open): a handshake")
                self.pending.append((t + 2 * ONE_WAY, name, ("session", None)))

    def arrive(self, t, to, what):
        kind, who = what
        if to == "hub 1":
            if kind == "open on the old session":
                self.ev(t, "hub 1", "the open from %s on a session it no longer has: dropped, no answer" % who)
            elif kind == "open":
                if all(v == "new" for v in self.hub1.values()):
                    self.ev(t, "hub 1", "open from %s: both hold a session: RELAY_GRANT to both" % who)
                    for p in ("A", "B"):
                        self.pending.append((t + ONE_WAY, p, ("grant", None)))
                else:
                    self.ev(t, "hub 1", "open from %s: the other has no session: RELAY_REFUSE code 3" % who)
            return
        if kind == "session":
            self.hub1[to] = "new"
            self.ev(t, to, "new session with hub 1 (one round trip)")
            if self.opens_on_new_session(to):
                self.ev(t, to, "RELAY_OPEN on the new session (§3, second case)")
                self.pending.append((t + ONE_WAY, "hub 1", ("open", to)))
        elif kind == "grant":
            s, _at = self.sim[to]
            if "h1" in s.paths and s.in_use is not s.paths["h1"] and s.copy is not s.paths["h1"]:
                del s.paths["h1"]
            s.add(t, "h1n", "relayed", 3, RELAYED_RTT, validated=False)
            s.net["h1n"]["inbound"] = False
            self.ev(t, to, "RELAY_GRANT: the new set; its relayed path in Probing")

    def run(self, until):
        for t in range(0, until + 1):
            self.step(t)
        return self

    def first(self, peer, text):
        return next((t for t, p, w in self.events if p == peer and text in w), None)

    def validated(self, peer):
        return next((int(l.split()[0]) for l in self.plog[peer] if "STATE h1n Probing -> Validated" in l), None)

    def data_back(self, after):
        """The first instant from `after` on at which both peers' data goes on a path that carries it."""
        out = []
        for name, (s, _at) in self.sim.items():
            t = next((t for t, on in s.data if t > after and any(s.net[p]["up"] for p in on)), None)
            out.append(t)
        return None if None in out else max(out)


def outline(h):
    return OrderedDict([("A's open on its old session", h.first("A", "RELAY_OPEN at once")),
                        ("B's open on its old session", h.first("B", "RELAY_OPEN at once")),
                        ("A's handshake", h.handshake_at.get("A")), ("B's handshake", h.handshake_at.get("B")),
                        ("A's new session", h.first("A", "new session")), ("B's new session", h.first("B", "new session")),
                        ("grant", next((t for t, p, w in h.events if p == "hub 1" and "RELAY_GRANT" in w), None)),
                        ("A's new relayed path Validated", h.validated("A")),
                        ("B's new relayed path Validated", h.validated("B"))])


def en29_en30(crash_after, until):
    runs = OrderedDict()
    for hb in (2000, 60000):
        h = TwoHubs(t_r=10100, t_c=10100 + crash_after, hb_every=hb).run(until)
        runs[hb] = (h, outline(h), h.data_back(h.t_c))
    (h2s, o2, d2), (h60, o60, d60) = runs[2000], runs[60000]
    assert o2 == o60 and d2 == d60, "the heartbeat's interval changed something"
    return h2s, o2, d2, len(h2s.hb), len(h60.hb)


def en29():
    h, o, back, hb2, hb60 = en29_en30(21000, 45000)
    t_r, t_c = h.t_r, h.t_c
    for p in ("A", "B"):
        op = h.first(p, "RELAY_OPEN at once")
        assert op is not None and op - t_r <= 6340, (p, op)
        assert h.handshake_at.get(p) is not None and h.handshake_at[p] - op == 15000, p    # K5P §5's 15 s
    vs = [o["A's new relayed path Validated"], o["B's new relayed path Validated"]]
    assert None not in vs, "the new relayed path through hub 1 is never Validated"
    v = max(vs)
    assert v is not None and (v < t_c or v - t_r <= 21340 + 5 * RELAYED_RTT), v
    assert back is not None and back - t_c <= 5000, back
    return rec("EN29", ["R7.11 (§7: a second hub that crashes after the first one's restart: data back within the stated "
                        "bounds)", "R7.10 (§7: the restart's parts and their sum)", "§9's EN29"],
               "two hubs carry a pair with traffic (A and B each have a relayed path through each; hub 2's in use); hub 1 "
               "restarts at 10.1 s, just after A's 5-second measurement of its path through hub 1 was answered (the worst "
               "phase; B's measurements fall 1 s later); hub 2 crashes 21 s after the restart and stays down; nothing is lost; one "
               "way between a peer and a hub 20 ms (a relayed path's round trip 80 ms, every rto at most 333 ms); once "
               "with a heartbeat from hub 2 every 2 s and once every minute",
               "each peer's open to hub 1 within 6.34 s of the restart; its handshake 15 s after its open; the pair's path "
               "through hub 1 Validated before hub 2 crashes or within 21.34 s and five round trips of the restart; data "
               "flows again within 5 s of the crash; the same with either heartbeat",
               restart_ms=t_r, crash_ms=t_c, parts=o,
               open_after_the_restart_s=OrderedDict((p, (h.first(p, "RELAY_OPEN at once") - t_r) / 1000.0) for p in "AB"),
               path_validated_after_the_restart_s=(v - t_r) / 1000.0,
               data_back_after_the_crash_s=(back - t_c) / 1000.0,
               heartbeats=OrderedDict([("every 2 s", hb2), ("every minute", hb60), ("outcome", "the same")]),
               events=[OrderedDict([("t (ms)", t), ("who", p), ("what", w)]) for t, p, w in h.events])


def en30():
    h, o, back, hb2, hb60 = en29_en30(8000, 45000)
    t_r, t_c = h.t_r, h.t_c
    for p in ("A", "B"):
        op = h.first(p, "RELAY_OPEN at once")
        assert op is not None and op - t_r <= 6340 and h.handshake_at.get(p) is not None and h.handshake_at[p] - op == 15000, p
    assert back is not None and back - t_c <= 13340 + 5 * RELAYED_RTT, back
    stopped = [t for t, on in h.sim["A"][0].data if t_c < t < back and not on]
    assert stopped, "sending stops while no path is Validated or Suspect"
    return rec("EN30", ["R7.11 (§7: a crash 8 s after the restart: data back at most 13.34 s and five round trips after "
                        "it)", "§9's EN30"],
               "as EN29, and hub 2 crashes 8 s after hub 1's restart",
               "the opens and the handshakes as in EN29; data flows again within 13.34 s and five round trips of the crash "
               "(DEAD_AFTER is not shortened); meanwhile, with no path Validated or Suspect, sending stops",
               restart_ms=t_r, crash_ms=t_c, parts=o, data_back_after_the_crash_s=(back - t_c) / 1000.0,
               sending_stopped_from_ms=stopped[0], heartbeats=OrderedDict([("every 2 s", hb2), ("every minute", hb60),
                                                                           ("outcome", "the same")]),
               events=[OrderedDict([("t (ms)", t), ("who", p), ("what", w)]) for t, p, w in h.events])


def r7_12_no_traffic():
    h = TwoHubs(t_r=10100, t_c=None, hb_every=0, traffic_from=60000).run(100000)
    opens = [h.first(p, "RELAY_OPEN at once") for p in "AB"]
    assert all(o is not None and o >= 60000 for o in opens), opens
    assert all(o - 60000 <= 6340 for o in opens), opens
    vs = [h.validated("A"), h.validated("B")]
    assert None not in vs, vs
    v = max(vs)
    assert v is not None and v - 60000 <= 21340 + 5 * RELAYED_RTT, v
    return rec("R7.12", ["R7.12 (§7: a pair with no traffic is not measured; it meets the dead ids when traffic starts, and "
                         "the parts run from then)"],
               "as EN29 without hub 2's crash, and the pair has no traffic until 60 s (hub 1 restarted at 10.1 s)",
               "no open before 60 s: the relayed path through hub 1 is not measured and stays Validated; from 60 s the "
               "parts run: each open within 6.34 s of it, the new path Validated within 21.34 s and five round trips of it",
               opens_ms=OrderedDict(zip("AB", opens)), new_path_validated_ms=v,
               events=[OrderedDict([("t (ms)", t), ("who", p), ("what", w)]) for t, p, w in h.events])


# ------------------------------------------------------------------------------------------------- stepped and small rows
def r3_11_ten_seconds_both_hold():
    """§3: the 10 s count only while the peer's own path to the hub is Validated (relayclock's driver)."""
    I, R, hub, hub_addr, pa, pb, da, db = RC.world()
    sim = RC.RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    RC.first_open(sim, I, R)
    sim.probe_lost = lambda pid, t: pid == I.peer_id and t <= 40      # A's relayed path is never Validated
    sim.hand(3, lambda t: setattr(da, "hub_path_ok", False))
    sim.hand(8, lambda t: setattr(da, "hub_path_ok", True))
    sim.run(30)
    opens = [e["t"] for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] > 0]
    assert opens[:1] == [15], opens
    return rec("R3.11", ["R3.11 (§3: the 10 seconds count only while both hold: time a path spent in Probing while the peer's "
                         "own path to the hub was not Validated does not count)"],
               "A's grant at t=0 (seconds); A's relayed path never Validated (its probes lost); A's own path to the hub not "
               "Validated from 3 s to 8 s",
               "A's open after 10 counted seconds: 0 to 3 and 8 to 15, so at 15 s, not at 10",
               opens=opens, account=RC.account(sim, I, R))


def r3_32_late_old_grant():
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    old_grant = RL.parse_grant(hub.set_of(I.peer_id, R.peer_id).grant_for(I.peer_id, X.REQ))
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 2), 2.0)
    new_body = next(b for to, _c, b in frames if to == I.peer_id)
    pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, new_body, 2.0)
    new_no = pa.sets[(X.HUB, R.peer_id)]["set_no"]
    late = RL.f_grant(X.REQ, R.peer_id, 1, 1440, X.SET_NO, old_grant["ids"])
    out = pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, late, 3.0)
    kept = pa.sets[(X.HUB, R.peer_id)]["set_no"]
    other = RL.f_grant(X.REQ, R.peer_id, 1, 1440, rep(0x51, 4) + bytes(4), [(rep(0x60, 8), rep(0x61, 8))])
    out2 = pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, other, 4.0)
    took = pa.sets[(X.HUB, R.peer_id)]["set_no"]
    assert new_no == rep(0x44, 4) + bytes.fromhex("45444444") and out == [] and kept == new_no, (new_no, kept)
    assert out2 == [] and took == rep(0x51, 4) + bytes(4)
    return rec("R3.32", ["R3.32 (§3: another set_no whose first 4 bytes equal those of the set held and whose counter is not "
                         "larger: an old grant arriving late, ignored)"],
               "A holds set 44444444 44444444; A opens for 2 lanes at t=2 and the hub replaces it with 44444444 45444444; at "
               "t=3 the first set's grant arrives late; at t=4 a grant with set_no 51515151 00000000 (another hub process: "
               "other first 4 bytes, a smaller counter)",
               "the late grant is ignored and the set 44444444 45444444 is kept with its paths; the other process's grant "
               "replaces it", late_grant=H(late), held_after_it=H(kept), other_process=H(other), held_after_that=H(took))


def r4_5_copy_charged_once():
    I, R, hub, hub_addr, pa, pb = RN.world()
    hub.peers[R.peer_id].paths[0][1] = "Suspect"
    hub.peers[R.peer_id].copy[0] = [("198.18.6.2", 40000), "Validated"]
    inner = b"\x06" + bytes(1389)
    d = RL.envelope(X.ID_AB, inner)
    res = [hub.receive(d, X.A_ADDR, 1.0)[0] for _ in range(1430)]
    sent = hub.flush()
    to_main = [x for x in sent if x[1] == X.B_ADDR]
    to_copy = [x for x in sent if x[1] == ("198.18.6.2", 40000)]
    hub.peers[R.peer_id].paths[0][1] = "Validated"
    one = hub.receive(d, X.A_ADDR, 100.0)
    one_sent = hub.flush()
    assert res.count("queued") == 1428 and len(to_main) == len(to_copy) == 1428, (res.count("queued"), len(to_main))
    assert all(x[2] == d for x in sent) and len(one_sent) == 1 and one_sent[0][1] == X.B_ADDR
    return rec("R4.5", ["R4.5 (§4 step 6: while the hub's path to B is Suspect it duplicates as Paths §5 says; the datagram "
                        "is charged once)"],
               "the hub's path to B Suspect, its next-best path to B (198.18.6.2:40000) Validated; 1,430 envelopes of 1,400 "
               "bytes from A at t=1; then B's path Validated again and one more at t=100",
               "the first 1,428 pass the set's bucket (2,000,000 bytes: each datagram charged once) and each goes to B "
               "twice, the same bytes on each path; the 1,429th is dropped; once B's path is Validated a datagram goes "
               "once", passed=res.count("queued"), sent_on_the_suspect_path=len(to_main), sent_on_the_copy=len(to_copy),
               after_validated=len(one_sent))


def r5_12_smaller_size():
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    key = (X.HUB, R.peer_id)
    steps = []
    steps.append(("granted (hub's figure %d), no own probe yet" % pa.sets[key]["size"], pa.path_size(*key)))
    pa.own_sizes[key] = 1408
    steps.append(("own probes confirm 1408", pa.path_size(*key)))
    pa.on_size(X.HUB, RL.f_size(R.peer_id, 1232, X.SET_NO), 2.0)
    steps.append(("RELAY_SIZE 1232", pa.path_size(*key)))
    pa.own_sizes[key] = 1472
    pa.on_size(X.HUB, RL.f_size(R.peer_id, 1440, X.SET_NO), 3.0)
    steps.append(("own probes confirm 1472; RELAY_SIZE 1440", pa.path_size(*key)))
    assert [s for _w, s in steps] == [1440, 1408, 1232, 1440], steps
    return rec("R5.12", ["R5.12 (§5: a peer uses the smaller of the hub's figure and what its own probes confirm)"],
               "A's set with B granted at 1440; its own end-to-end probes confirm 1408; RELAY_SIZE 1232; then its probes "
               "confirm 1472 and RELAY_SIZE 1440", "A's size is 1440, 1408, 1232, 1440",
               steps=[OrderedDict([("after", w), ("A's size", s)]) for w, s in steps])


def r3_3_current_session():
    pa = RL.RelayPeer(ST.state("the peer's own peer_id, any one the vectors do not use (16 bytes)", rep(0xA1, 16)))
    pa.add_hub(X.HUB, ("198.18.0.10", 5000))
    pa.hub_sessions[X.HUB] = [dict(name="s0", kind="restricted", current=False, alive=True),
                              dict(name="s1", kind="normal", current=False, alive=True),
                              dict(name="s2", kind="normal", current=True, alive=True)]
    first = pa.frame_session(X.HUB)["name"]
    for x in pa.hub_sessions[X.HUB]:
        x["current"] = False
    pa.hub_sessions[X.HUB].append(dict(name="s3", kind="normal", current=True, alive=True))
    second = pa.frame_session(X.HUB)["name"]
    assert (first, second) == ("s2", "s3"), (first, second)
    return rec("R3.3", ["R3.3 (§3: a machine sends the relay's frames on its CURRENT normal session with the hub; the hub "
                        "takes them on any live one, EN25)"],
               "A's sessions with the hub: s0 restricted, s1 a previous normal one still alive, s2 its current normal one; "
               "then a rekey makes s3 current",
               "A's frames go on s2, and after the rekey on s3; never on s1 or s0", before_the_rekey=first,
               after_it=second)


def r3_35_close_with_another_set_no():
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 2), 2.0)
    new_no = hub.set_of(I.peer_id, R.peer_id).set_no
    old = hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), RL.RELAY_CLOSE, RL.f_close(R.peer_id, X.SET_NO), 3.0)
    kept = hub.set_of(I.peer_id, R.peer_id)
    cur = hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), RL.RELAY_CLOSE, RL.f_close(R.peer_id, new_no), 4.0)
    assert old == [] and kept is not None and kept.set_no == new_no
    assert [(to, ct) for to, ct, _b in cur] == [(R.peer_id, RL.RELAY_CLOSE)] and hub.set_of(I.peer_id, R.peer_id) is None
    return rec("R3.35", ["R3.35 (§3: RELAY_CLOSE applies only to the set whose set_no it carries; any other is ignored, at "
                         "the hub as at a peer)"],
               "the hub replaced A and B's set 44444444 44444444 with 44444444 45444444 (A asked for 2 lanes at t=2); at t=3 "
               "A's RELAY_CLOSE names the old set_no; at t=4 one names the new",
               "the first is ignored: the set is kept and nothing goes to B; the second deletes it and the hub sends B "
               "RELAY_CLOSE", first_close="ignored; set %s kept" % H(new_no), second_close=hub_frames(cur))


def r4_18_hub_follows_a_roam():
    """§4: a peer that changes network is followed once its new list has arrived and one of its addresses has answered
    the hub's probe; until then its datagrams from the new address fail step 3; nothing else happens to the path."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    new = ("198.18.7.2", 40000)
    log = []
    hm = PM.Machine("hub", ["198.18.0.10"], log=log, rand=lambda n: ST.state("the hub's random bytes (%d bytes)" % n, rep(0x77, n)) if n >= ST.MIN_LEN else rep(0x77, n))
    verdicts = []
    script = {}
    # the peer's probe from its new address reaches the hub at 20 ms; its response validates the peer's own path to the
    # hub at 40 ms; the peer's CAND (the new address) reaches the hub at 60 ms; the hub probes it; the answer at 100 ms
    state = {}

    def cand(t):
        state["took"] = hm.on_cand(t, "A", "s1", True, "pair", 2, [(1, 0, new)], lanes=1)
        (p, token), = hm.probe_round(t)
        state["p"], state["token"] = p, token

    def answer(t):
        p = state["p"]
        ok = hm.on_response(t, p.id, PM.response(state["token"], b"\0" * 4, PM.addr18("198.18.0.10", 5000), 80), new)
        if ok and p.state == "Validated":
            hub.peers[I.peer_id].paths[0] = [new, "Validated"]     # the hub's pair table for A now has the new address
    script[60], script[100] = cand, answer
    for t in range(0, 141, 10):
        if t in script:
            script[t](t)
        r = hub.receive(RL.envelope(X.ID_AB, RN.tx()), new, t / 1000.0)
        hub.flush()
        verdicts.append((t, r[0] if r[0] == "queued" else r[1]))
    first_ok = next(t for t, v in verdicts if v == "queued")
    drops = sum(1 for t, v in verdicts if v != "queued")
    assert first_ok == 100 and drops == 10 and all(v.startswith("step 3") for t, v in verdicts if t < 100), verdicts
    assert hub.set_of(I.peer_id, R.peer_id).set_no == X.SET_NO
    return rec("R4.18", ["R4.18 (§4: a peer that changes network is followed once its new list has arrived and one of its "
                         "addresses has answered the hub's probe, about two round trips; until then its datagrams from the "
                         "new address fail step 3; nothing else happens to the path)"],
               "A moves to 198.18.7.2:40000 at t=0 and sends an envelope under 42... every 10 ms from there; its probe "
               "reaches the hub at 20 ms, its list (the new address) at 60 ms; the hub probes the address and the answer "
               "arrives at 100 ms",
               "the envelopes from 0 to 90 ms fail step 3 and are dropped; from 100 ms, the address validated by the hub's "
               "own token round trip, they are forwarded; the set and its ids are unchanged throughout (no lockout)",
               envelopes=[OrderedDict([("t (ms)", t), ("verdict", v)]) for t, v in verdicts], lines=log)


def r5_2_sender_names():
    """§5: at the sender, the cookie it holds 'for this responder address' and the small_path mark 'for that address' are
    keyed by the relayed path's name: K5P (clock.py's machine) reads it as any 16 bytes."""
    k = KSim()
    A = k.A
    pa = RL.RelayPeer(A.me.peer_id if hasattr(A, "me") else rep(0xA1, 16))
    I, R, hub, hub_addr, _pa, pb = X._world(lanes=2)
    X._open(I, R, hub, _pa, pb, 2)
    _e0, name0 = _pa.send(X.HUB, R.peer_id, 0, ST.state("the 32-byte payload A sends on each lane", rep(0x01, 32)))
    _e1, name1 = _pa.send(X.HUB, R.peer_id, 1, ST.state("the 32-byte payload A sends on each lane", rep(0x01, 32)))
    cookie = rep(0xC0, 16)
    A.cookies[name0] = (cookie, 1.0)
    A.small[name0] = 1.0
    got = OrderedDict([("cookie for lane 0's name", A.cookie_for(name0, 2.0)), ("cookie for lane 1's name", A.cookie_for(name1, 2.0)),
                       ("cookie for B's own address", A.cookie_for(F.other_src, 2.0)),
                       ("small for lane 0's name", A.is_small(name0, 2.0)), ("small for lane 1's name", A.is_small(name1, 2.0)),
                       ("small for B's own address", A.is_small(F.other_src, 2.0))])
    assert name0 != name1 and name0[0][:8] == name1[0][:8]
    assert list(got.values()) == [cookie, None, None, True, False, False], got
    return rec("R5.2", ["R5.2 (§5: at the sender, the cookie held 'for this responder address' and the small_path mark 'for "
                        "that address' are keyed by the name of the relayed path, under its send_id)"],
               "A's set with B, 2 lanes (send_ids 42... and 45...); A holds a cookie (c0 sixteen times) and a small_path mark "
               "under lane 0's name, as K5P's own store holds them (clock.py's machine, per responder address)",
               "lane 0's name has the cookie and the mark; lane 1's name (same pair, so the same first 8 bytes) and B's own "
               "address have neither",
               names=OrderedDict([("lane 0", H(name0[0])), ("lane 1", H(name1[0]))]),
               lookups=OrderedDict((k2, H(v) if isinstance(v, bytes) else v) for k2, v in got.items()))


def r5_11_hub_size_probes():
    """§5: the hub confirms its leg sizes itself, probing upward from 1232; a grant made before its probes have finished
    carries a smaller figure, and RELAY_SIZE follows to both peers when the figure changes."""
    I, R, hub, hub_addr, pa, pb = X._world(size_a=1232, size_b=1232)
    frames = X._open(I, R, hub, pa, pb, 1)
    g = RL.parse_grant(next(b for to, _c, b in frames if to == I.peer_id))
    log = []
    legs = OrderedDict([(I.peer_id, PR.Pmtu(log, lambda t: 1472)), (R.peer_id, PR.Pmtu(log, lambda t: 1440))])
    sizes = []
    for t in range(0, 6001, 1000):
        for pid, p in legs.items():
            p.tick(t)
            hub.peers[pid].size = p.size
        out = hub.sizes_changed(t / 1000.0)
        X._deliver(out, {I.peer_id: pa, R.peer_id: pb}, t / 1000.0)
        sizes.append((t, [legs[x].size for x in legs], [RL.FRAME_NAMES[ct] + " %d" % int.from_bytes(b[16:18], "little")
                                                      for _to, ct, b in out]))
    assert g["size"] == 1232 and sizes[1][2] == ["RELAY_SIZE 1408", "RELAY_SIZE 1408"], sizes
    assert all(not s[2] for s in sizes if s[0] != 1000) and pa.sets[(X.HUB, R.peer_id)]["size"] == 1408
    return rec("R5.11", ["R5.11 (§5: the hub confirms the leg sizes itself by probing upward on its path to each member; each "
                         "leg starts at 1232; a grant made before its probes finish carries a smaller figure and RELAY_SIZE "
                         "follows)"],
               "A's leg carries 1472, B's 1440; both start at 1232 and the set is granted at t=0; the hub probes each leg "
               "upward (Paths §8), once a second",
               "the grant carries 1232; at 1 s the legs are at 1440 and 1440 and the figure (the largest size at most "
               "1440 - 10) is 1408: RELAY_SIZE 1408 to both; no other RELAY_SIZE (A's leg reaches 1472, but B's stays "
               "1440)", grant_size=g["size"],
               seconds=[OrderedDict([("t (ms)", t), ("legs (A, B)", lg), ("sent", o)]) for t, lg, o in sizes], lines=log)


# ------------------------------------------------------------------------------------------------- relay draft 13
class Pair:
    """Seconds. A and B at one hub (relay.py), A needing its relayed path to B at every second; B's relayed lease for A
    in or out; a hub close to A goes 1 second after the frame that caused it (a round trip through B and the hub)."""

    def __init__(self):
        self.I, self.R, self.hub, self.hub_addr, self.pa, self.pb = X._world()
        self.hub._ids += [rep(0x60 + k, 8) for k in range(32)]    # §9: after 48..., 60..., 61... and upward
        self.hub._ids += [b"\xa0" + k.to_bytes(7, "little") for k in range(512)]   # never reached by a record that holds
        self.lease_b = {"out": False}
        self.pb.admit_relayed = lambda p: "control-only" if self.lease_b["out"] else "yes"
        self.later = []                 # (t, frames to A)
        self.opens, self.trace = [], []

    def deliver_to_a(self, t, frames):
        for to, ct, b in frames:
            if to == self.I.peer_id:
                self.trace.append((t, "to A", RL.FRAME_NAMES[ct]))
                self.pa.on_frame(X.HUB, "normal", ct, b, float(t))

    def step(self, t, need=True):
        due = [f for at, f in self.later if at == t]
        self.later = [(at, f) for at, f in self.later if at != t]
        for frames in due:
            self.deliver_to_a(t, frames)
        key = (X.HUB, self.R.peer_id)
        if not need or key in self.pa.sets:
            return
        f = self.pa.want(X.HUB, self.R.peer_id, 1, X.REQ, now=float(t))
        if f is None:
            return
        self.opens.append(t)
        self.trace.append((t, "A", "RELAY_OPEN"))
        frames = self.hub.on_open(self.I.peer_id, self.hub.peers[self.I.peer_id].current(), f[2], float(t))
        self.deliver_to_a(t, frames)
        for to, ct, b in frames:
            if to == self.R.peer_id:
                back = self.pb.on_frame(X.HUB, "normal", ct, b, float(t))
                for _h, ct2, b2 in back:
                    self.trace.append((t, "B", RL.FRAME_NAMES[ct2] + " (it holds no relayed lease for A)"))
                    out = self.hub.on_frame(self.R.peer_id, self.hub.peers[self.R.peer_id].current(), ct2, b2, float(t))
                    self.later.append((t + 1, out))

    def hub_closes(self, t, why):
        ps = self.hub.set_of(self.I.peer_id, self.R.peer_id)
        self.trace.append((t, "hub", "deletes the set (%s): RELAY_CLOSE to both" % why))
        self.deliver_to_a(t, self.hub._delete(ps, why, float(t), tell=(self.I.peer_id, self.R.peer_id)))


def en33():
    from .relay14 import B_REQ, b_opens          # relay draft 14's open by B (relay14 imports this module)
    p = Pair()
    p.b_opens = []
    p.lease_b["out"] = True
    for t in range(0, 141):
        if t == 60:
            p.lease_b["out"] = False
            p.trace.append((t, "B", "its relayed lease for A holds again"))
            b_opens(p, t, p.pb.lease_holds_again(p.I.peer_id, float(t), B_REQ))
        if t == 100:
            p.hub_closes(t, "the hub lost B's session")
            p.lease_b["out"] = True
            p.trace.append((t, "B", "its relayed lease for A is out again"))
        p.step(t)
    assert p.opens == [0, 11, 32, 100, 111, 132] and p.b_opens == [60], (p.opens, p.b_opens)
    assert (X.HUB, p.R.peer_id) not in p.pa.sets, p.pa.sets
    return rec("EN33", ["relay draft 13, §3: a set the hub closes within 10 s of its grant makes the peer that asked wait as "
                        "after code 3 or 4, 10 s doubling to 10 minutes; the doubling goes back to 10 s only when a set has "
                        "stood 10 s", "relay draft 14, §3: a peer that closed a grant only because its relayed lease was "
                        "out opens for that pair when the lease is back (EN35), and A's wait ends at the grant",
                        "§9's EN33"],
               "seconds: B's relayed lease for A is out; A needs its relayed path to B at every second; A opens, the hub "
               "grants to both, B closes its grant, and the hub's close reaches A 1 s after A's grant. B's lease holds "
               "again from 60. At 100 the hub deletes the set (it lost B's session) and B's lease is out again",
               "A opens at 0; the close at 1 makes it wait 10 s: it opens at 11; that set is closed at 12 and A waits 20 s: "
               "it opens at 32; closed at 33, it waits 40 s. At 60 B's lease holds again and B, which closed those grants "
               "only for its lease, opens for the pair (relay draft 14): the hub grants to both, the grant is kept, and A's "
               "wait ends at it, so A sends no RELAY_OPEN at 73. The set stood 40 s, so at 100 A opens at once; that grant "
               "is closed young again (at 101) and the wait is 10 s, not 80: A opens at 111; closed at 112, it waits 20 s: "
               "A opens at 132 (to 140 s)",
               opens=p.opens, B_opens=p.b_opens, steps=[OrderedDict([("t (s)", t), ("who", w), ("what", x)]) for t, w, x in p.trace],
               A_log=p.pa.log)


def en34():
    out = OrderedDict()
    p = Pair()
    for t in range(0, 302):
        if t == 300:
            p.trace.append((t, "hub", "nothing forwarded for 300 s: deletes the set, RELAY_CLOSE to both"))
            p.deliver_to_a(t, p.hub.tick(float(t)))
        p.step(t)
    out["closed 300 s after its grant, for having forwarded nothing"] = (p.opens, p.trace)
    q = Pair()
    for t in range(0, 13):
        if t == 11:
            q.hub_closes(t, "a set closed 11 s after its grant")
        q.step(t)
    out["closed 11 s after its grant"] = (q.opens, q.trace)
    assert out["closed 300 s after its grant, for having forwarded nothing"][0] == [0, 300], out
    assert out["closed 11 s after its grant"][0] == [0, 11], out
    return rec("EN34", ["relay draft 13, §3: a close of a set that is older than 10 s carries no wait", "§9's EN34"],
               "a set A asked for (granted at 0, kept) closed by the hub at 300 s for having forwarded nothing; and one "
               "closed 11 s after its grant; A needs the path at every second",
               "in each case A's next need, in the second of the close, sends RELAY_OPEN at once",
               cases=OrderedDict((k, OrderedDict([("opens (s)", o), ("steps", [OrderedDict([("t (s)", t), ("who", w),
                                                                                             ("what", x)]) for t, w, x in tr])]))
                                 for k, (o, tr) in out.items()))


RECORDS = (en29, en30, r7_12_no_traffic, r3_11_ten_seconds_both_hold, r3_32_late_old_grant, r4_5_copy_charged_once,
           r5_12_smaller_size, r3_3_current_session, r3_35_close_with_another_set_no, r4_18_hub_follows_a_roam,
           r5_2_sender_names, r5_11_hub_size_probes, en33, en34)


def relay_group_c():
    return OrderedDict([("what", "relay group C (k5p-relay-v1.md drafts 12 to 14): liveness and recovery, EN29, EN30, EN33 and EN34 among them"),
                        ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-group-c", relay_group_c)]
