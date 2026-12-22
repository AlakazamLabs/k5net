"""Relay draft 21: EN37 (c), a suspended machine's mark and its opens (§3 "behind the door", §7), on two clocks.

The relay layer (k5pref.relayclock: A's and B's RelayPeers and the hub, one-second steps) carries the relay frames and
A's sets, paths and marks. A's K5P sessions with the hub H are a clocked pair (k5pref.clock: A the member, H the hub,
every packet 1 ms), run first and on their own, since nothing of the relay layer changes them: they give every handshake
between A and H, the sessions' kinds at each end, and the session the RELAY_OPEN of 50 s goes on (sent there as a
control frame). A K5P session with H Established inside a second is given to the relay layer at the next whole second.

EN37 (c): A's relayed lease for B is out and B's for A is not; both hold a normal session with H (A's made at 0 s). At
0 s B needs the path once: B opens, H grants to both, A closes its grant and holds §3's mark for the pair at H, H closes
to B; B needs the path no more. At 5 s a notice against A is given to A alone, as a file: A hands H the notice (a
SUSPENSION on its session with H, and a handshake at once, control §7), and H acts on it in that step. From 6 s to 29 s
A is given a packet for B every second. At 30 s A, B and H accept an entry that ends the suspension; at 35 s A starts a
handshake with H by hand. At 40 s A's relayed lease for B holds again, A having nothing for B. At 50 s A is given a
packet for B. Run to 55 s."""

import math
from collections import OrderedDict

from . import clock as CK
from . import handgiven as HG
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from . import vectors as V
from .pairkey import pair_key_id
from . import stated as ST
from .wire import T_INIT, T_RESP, T_FRAG, rep

H = bytes.hex
LAT = 0.001
UNTIL = 55
NOTICE_BODY = b"NOTICE-AGAINST-A"
NOTICE = 0x15


# --------------------------------------------------------------------------------------- K5P: A and H
def k5p_world():
    sim = CK.Sim(latency=LAT)
    A, Hm = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    Hm.resp.roster = V.roster_of(I, R, hub=R)
    Hm.resp.is_hub = True
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (A, Hm):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    return sim, A, Hm


def is_init(pkt):
    return pkt[0] == T_INIT or (pkt[0] == T_FRAG and pkt[2] == T_INIT)


def is_resp(pkt):
    return pkt[0] == T_RESP or (pkt[0] == T_FRAG and pkt[2] == T_RESP)


def k5p_run(open_body):
    sim, A, Hm = k5p_world()
    did = []
    orig = Hm.receive

    def h_receive(desc, pkt, now, src=None):
        n = len(Hm.delivered)
        out = orig(desc, pkt, now, src)
        for idx, kind, pt in Hm.delivered[n:]:
            if kind == "control" and NOTICE_BODY in bytes(pt) and not Hm.sessions[idx].erased:
                Hm.peer_suspended(now)
                did.append([round(now, 3), "H acts on the notice against A (on %s): every session with A erased, the pair "
                                           "key kept" % idx.hex()])
            if kind == "control" and open_body in bytes(pt):
                s = Hm.sessions[idx]
                did.append([round(now, 3), "H takes the RELAY_OPEN on its session %s (%s, Established at H at %g s)"
                            % (idx.hex(), s.kind, round(s.established_at, 3))])
        return out
    Hm.receive = h_receive

    def at5(t):
        out = A.learns_suspended(t)
        s0 = A.control_session()
        out += A._send([(s0, NOTICE, NOTICE_BODY)], t)
        did.append([t, "A sends the SUSPENSION on %s and starts a handshake (control §7)" % s0.local_index.hex()])
        return out + A.start_hs(t, "control §7: its own notice sent to H")

    def at30a(t):
        did.append([t, "A: the entry that ends the suspension (K5P §2: every session with H erased, one handshake)"])
        return A.member_suspension_ended(t)

    def at30h(t):
        did.append([t, "H: the entry that ends the suspension (K5P §2: one last HEAD on the door, the door erased)"])
        return Hm.suspension_ended(t)
    opened = []

    def at50(t):
        s = A.control_session()
        opened.append([s.local_index.hex(), s.kind, round(s.established_at, 3), s.remote_index.hex()])
        did.append([t, "A sends the RELAY_OPEN on %s" % s.local_index.hex()])
        return A._send([(s, RL.RELAY_OPEN, open_body)], t)

    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (EN37 (c): the session made before)"))
    sim.at(5.0, "A", at5)
    sim.at(30.0, "B", at30h)
    sim.at(30.0, "A", at30a)
    sim.at(35.0, "A", lambda t: A.start_hs(t, "by hand (EN37 (c))"))
    sim.at(50.0, "A", at50)
    sim.run(float(UNTIL))

    def starts():
        out = []
        for m, who in ((A, "A"), (Hm, "H")):
            for l in m.events:
                if " INIT (handshake " in l:
                    t, rest = l.split(" ", 1)
                    k, why = rest.split("(handshake ", 1)[1].rsplit("), names", 1)[0].split(", ", 1)
                    out.append([float(t[2:]), who, int(k), why])
        return sorted(out)

    def sessions(m):
        return [[s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased, getattr(s, "role", None)]
                for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]
    a_s = sessions(A)
    h_by_remote = {s.remote_index.hex(): s for s in Hm.sessions.values()}
    rel = None
    if opened:
        idx, kind, est, remote = opened[0]
        h = Hm.sessions.get(bytes.fromhex(remote))
        rel = OrderedDict([("A's index", idx), ("kind at A", kind), ("Established at A", est),
                           ("H's index", remote), ("kind at H", h.kind if h is not None else None),
                           ("Established at H", round(h.established_at, 3) if h is not None else None)])
    lines = lambda m: [x for x in m.events if any(w in x for w in (
        "Established", "erased", "DEAD_AFTER", "INIT", "door", "suspension", "suspended", "HEAD", "dropped", "no session"))]
    return OrderedDict([
        ("handshakes (t, started by, number, why)", starts()),
        ("INITs (t, from, lost)", [[e["t"], "A" if e["from"] == "A" else "H", e["lost"]] for e in sim.trace
                                   if is_init(e["packet"])]),
        ("RESPs (t, from, lost)", [[e["t"], "A" if e["from"] == "A" else "H", e["lost"]] for e in sim.trace
                                   if is_resp(e["packet"])]),
        ("what happened", did),
        ("A's sessions with H (index, kind, Established at, erased by the end, role)", a_s),
        ("H's sessions with A (index, kind, Established at, erased by the end, role)", sessions(Hm)),
        ("the session the RELAY_OPEN of 50 s goes on", rel),
        ("A's lines", lines(A)), ("H's lines", lines(Hm)),
    ]), sim, A, Hm


# --------------------------------------------------------------------------------------- the relay layer
def run():
    I, R, hub, hub_addr, pa, pb, da, db = RC.world()
    sim = RC.RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    pa.wanted, pb.wanted = {}, {}
    state = {"a for b": "control-only"}                 # A's relayed lease for B is out (§3: control-only, not no)
    pa.admit_relayed = lambda p: state["a for b"]
    open_body = RL.f_open(da.req, R.peer_id, 1)
    k5p, ksim, KA, KH = k5p_run(open_body)
    hand = [HG.given(5.0, "A", NOTICE, NOTICE_BODY, "the session K5P draft 76's §5 picks (A's with H)",
                     note="K5P: a stand-in for A's own notice; H acts on it when it is delivered"),
            HG.given(50.0, "A", RL.RELAY_OPEN, open_body, "the session K5P draft 76's §5 picks (A's with H)",
                     built_from=OrderedDict([("req", da.req), ("peer_id (B)", R.peer_id.hex()), ("lanes", 1),
                                             ("reserved", "3 zero bytes")]))]
    steps, packets = [], []

    def snap(t, what):
        steps.append([t, what, sorted([H(k[1])[:8] for k in pa.sets]), sorted("%s lane %d: %s" % (H(k[1])[:8], k[2], v)
                                                                             for k, v in pa.paths.items()),
                      sorted(H(m[1])[:8] for m in pa.marks), pa.behind_door])

    def b_opens(t):
        pb.wanted = {(X.HUB, I.peer_id): 1}
        db.sent_open(t)
        body = RL.f_open(db.req, I.peer_id, 1)
        hand.append(HG.given(t, "B, to the hub", RL.RELAY_OPEN, body, "the relay layer: B's session with the hub",
                             built_from=OrderedDict([("req", db.req), ("peer_id (A)", I.peer_id.hex()), ("lanes", 1),
                                                     ("reserved", "3 zero bytes")])))
        sim.to_hub(R.peer_id, [(X.HUB, RL.RELAY_OPEN, body)], t)
        snap(t, "B opens")

    def b_done(t):
        pb.wanted = {}
        snap(t, "B needs the path no more")

    def notice(t):
        state["a for b"] = "no"                          # Control §6.4: no for every member that is not a hub
        frames = pa.own_notice_in_force(t) + pa.state_changed(t)
        sim.to_hub(I.peer_id, frames, t)
        hub.peers[I.peer_id].admit = "no"
        out = hub.admit_changed(I.peer_id, t)
        for s_ in hub.peers[I.peer_id].sessions:
            s_["alive"] = False                          # K5P §2: H erases its end of A's session
        sim.frames(out, t)
        snap(t, "the notice is in force at A (%d frame(s) of this file from A); H acts on it" % len(frames))

    def packet(t):
        # §3: a need opens only with no set at that hub (the callers check, as relay76 and relay77 do)
        out = None if (X.HUB, R.peer_id) in pa.sets else pa.want(X.HUB, R.peer_id, 1, da.req, t)
        sent = []
        if out is not None:
            da.sent_open(t)
            sim.to_hub(I.peer_id, [out], t)
            sent = ["RELAY_OPEN"]
        has_path = any(k[1] == R.peer_id and v == "Validated" for k, v in pa.paths.items())
        packets.append([t, sent, "sent on the relayed path" if has_path else
                        "not sent: A holds no path to B (A holds no set for the pair as it is given the packet; no "
                        "other path in this world)"])
        snap(t, "A is given a packet for B")

    def ended(t):
        pa.own_notice_ended(t)
        state["a for b"] = "control-only"                # the notice ends; the lease for B is still out
        hub.peers[I.peer_id].admit = "yes"
        snap(t, "the entry that ends the suspension, at A, B and H")

    def k5p_session(t, s):
        """A K5P session of A's with H Established in (t-1, t]: given to the relay layer (hub side and A's §3)."""
        hp = hub.peers[I.peer_id]
        had = any(x.get("alive") and x.get("kind") == "normal" and x.get("counts", True) for x in hp.sessions)
        for x in hp.sessions:
            x["current"] = False
        if s.kind == "normal":
            hp.sessions.append(dict(kind="normal", lanes=4, current=True, counts=True, alive=True))
        out = pa.hub_session_established(X.HUB, had, da.req, t) if s.kind == "normal" else []
        if out:
            da.sent_open(t)
        sim.to_hub(I.peer_id, out, t)
        snap(t, "A's K5P session %s with H (%s, Established at %g s) given to the relay layer"
             % (s.local_index.hex(), s.kind, round(s.established_at, 3)))

    def lease_back(t):
        state["a for b"] = "yes"
        out = pa.lease_holds_again(R.peer_id, t, da.req)
        sim.to_hub(I.peer_id, out, t)
        snap(t, "A's relayed lease for B holds again (%d RELAY_OPEN)" % len(out))

    sim.hand(0, b_opens)
    sim.hand(1, b_done)
    sim.hand(5, notice)
    for t in range(6, 30):
        sim.hand(t, packet)
    sim.hand(30, ended)
    for s in sorted(KA.sessions.values(), key=lambda s: s.est_order):
        if s.established_at is not None and s.established_at > 1.0:
            sim.hand(int(math.ceil(s.established_at)), lambda t, s=s: k5p_session(t, s))
    sim.hand(40, lease_back)
    sim.hand(50, packet)
    orig_run_step = sim._probes

    def probes(t):
        orig_run_step(t)
        snap(t, "the end of the second")
    sim._probes = probes
    sim.run(UNTIL)
    return OrderedDict([
        ("A's sets, paths and marks after every step (t, step, sets (peer), paths, marks (peer), behind the door)", steps),
        ("relay frames (t, to, from, frame, lost, dropped at the hub)",
         [[e["t"], e["to"], e.get("from", "hub"), e["frame"], e["lost"], e.get("dropped at the hub")] for e in sim.trace]),
        ("relay frames dropped at a peer", sim.dropped),
        ("each packet A was given for B (t, frames it caused, what became of it)", packets),
        ("at the end: the hub holds a set for A and B", hub.set_of(I.peer_id, R.peer_id) is not None),
        ("at the end: A holds the set", (X.HUB, R.peer_id) in pa.sets),
        ("at the end: B holds the set", (X.HUB, I.peer_id) in pb.sets),
        ("A's relay log", pa.log), ("B's relay log", pb.log), ("hub's relay log", hub.log),
        ("K5P: A and H", k5p),
        (HAND, hand),
    ])


HAND = "the frames given by hand (taken out of the cases into the record's input)"
STEPS = "A's sets, paths and marks after every step (t, step, sets (peer), paths, marks (peer), behind the door)"
FRAMES = "relay frames (t, to, from, frame, lost, dropped at the hub)"
PACKETS = "each packet A was given for B (t, frames it caused, what became of it)"


def check(x):
    fr = x[FRAMES]
    st = x[STEPS]
    k = x["K5P: A and H"]
    # B opens at 0 s, H grants to both, A closes its grant and holds the mark, H closes to B
    assert [f[:4] for f in fr if f[0] == 0] == [[0, "hub", "B", "RELAY_OPEN"], [0, "B", "hub", "RELAY_GRANT"],
                                                [0, "A", "hub", "RELAY_GRANT"], [0, "hub", "A", "RELAY_CLOSE"],
                                                [0, "B", "hub", "RELAY_CLOSE"]], x
    before = [s for s in st if s[0] == 4 and s[1] == "the end of the second"][0]
    assert len(before[4]) == 1 and not before[5], x                          # the mark held until the notice
    step5 = [s for s in st if s[0] == 5 and s[1].startswith("the notice")][0]
    assert step5[2:6] == [[], [], [], True], x                                # forgotten in that step, behind the door
    assert "0 frame(s) of this file from A" in step5[1], x                    # no RELAY_CLOSE: it holds no set
    assert all(s[4] == [] for s in st if s[0] >= 5), x                        # no mark from then
    # A sends one RELAY_CLOSE in the run, at 0 s, and one RELAY_OPEN, at 50 s
    assert [f[0] for f in fr if f[2] == "A" and f[3] == "RELAY_CLOSE"] == [0], x
    assert [f[0] for f in fr if f[2] == "A" and f[3] == "RELAY_OPEN"] == [50], x
    assert [p[1] for p in x[PACKETS]] == [[]] * 24 + [["RELAY_OPEN"]], x       # 6 to 29 s: no open, whatever given
    lease = [s for s in st if s[0] == 40 and s[1].startswith("A's relayed lease")][0]
    assert "(0 RELAY_OPEN)" in lease[1], x                                    # the lease's return finds no mark
    # the set of 50 s is kept, at A, B and H
    assert x["at the end: A holds the set"] and x["at the end: B holds the set"], x
    assert x["at the end: the hub holds a set for A and B"] and not x["relay frames dropped at a peer"], x
    # K5P: the session of 35 s is normal at both ends, and the RELAY_OPEN of 50 s goes on it
    hs = k["handshakes (t, started by, number, why)"]
    assert [h[0] for h in hs if h[1] == "A"][-2:] == [30.0, 35.0] and hs[-1][3] == "by hand (EN37 (c))", x
    rel = k["the session the RELAY_OPEN of 50 s goes on"]
    assert [rel["kind at A"], rel["kind at H"], rel["Established at A"], rel["Established at H"]] == \
        ["normal", "normal", 35.004, 35.003], x
    assert any("H takes the RELAY_OPEN on its session %s" % rel["H's index"] in w[1] for w in k["what happened"]), x


def en37c():
    x = run()
    hand = x.pop(HAND)
    check(x)
    k = x["K5P: A and H"]
    hs = k["handshakes (t, started by, number, why)"]
    rel = k["the session the RELAY_OPEN of 50 s goes on"]
    return RC.rec(
        "EN37 (c)", __doc__.split("\n\n", 2)[2].replace("\n", " "),
        "In the step the notice is in force at A, A forgets the mark (it holds none from then) and sends no RELAY_CLOSE "
        "(it holds no set); it sends H the notice, as in (a). From 5 s to 30 s A sends no RELAY_OPEN, whatever it is given "
        "for B. The session of 35 s is normal at both ends. At 40 s A sends no RELAY_OPEN: the mark went at 5 s, and the "
        "lease's return finds none. At 50 s A sends RELAY_OPEN at once, as any peer at its need (§7), and that set is "
        "kept. A sends one RELAY_CLOSE in the run, at 0 s, and one RELAY_OPEN, at 50 s",
        "the mark held from 0 s is gone in the 5 s step (A behind the door, no set, no path, no mark), with no RELAY_CLOSE; "
        "the packets of 6 s to 29 s made no want and no frame; A's handshakes with H at %s s (%s); the session of 35 s "
        "normal at both ends (A %s, H %s); at 40 s no RELAY_OPEN (no mark); at 50 s RELAY_OPEN on that session, granted "
        "to both and kept; A's one RELAY_CLOSE at 0 s and one RELAY_OPEN at 50 s"
        % (", ".join("%g" % h[0] for h in hs), "; ".join("%g s: %s" % (h[0], h[3]) for h in hs),
           rel["A's index"], rel["H's index"]),
        readings=["K5net's ruling on CQ-R21-1: from 5 s to 30 s A's admit for every member that is not a hub is no under "
                  "its own notice (Control §6.4; relay L175); a packet for a peer whose admit is no makes no want of a "
                  "relayed path, so at the session of 30 s there is no pair A still wants relayed (L67), and L175's 'opens "
                  "at its next need' is the packet of 50 s",
                  "the relay layer steps whole seconds; a K5P session of A's with H Established inside a second is given "
                  "to it at the next whole second (the sessions of 30.004 s and 35.004 s at 31 s and 36 s)"],
        not_fixed_by_the_row=OrderedDict([
            ("the instant H closes to B after A's close at 0 s", [f[0] for f in x[FRAMES] if f[1] == "B" and
                                                                  f[3] == "RELAY_CLOSE"]),
            ("the handshakes around 30 s", "the end of the suspension at A (K5P §2) erases every session A holds with H "
                                           "and A starts one handshake at once (30 s, normal at both ends); H sends one "
                                           "last HEAD on the door and erases it; the handshake by hand at 35 s is a "
                                           "second one, and its session takes the place of the one of 30 s"),
            ("what A does with each packet for B from 6 s to 29 s", "no want, no frame; not sent: A holds no path to B"),
        ]),
        cases=OrderedDict([("(c)", x)]), **{HG.KEY: hand})


RECORDS = (en37c,)


def relay_draft_21():
    return OrderedDict([("what", "relay draft 21: EN37 (c)"), ("rows", [f() for f in RECORDS])])


SETS = [("relay-draft-21", relay_draft_21)]
