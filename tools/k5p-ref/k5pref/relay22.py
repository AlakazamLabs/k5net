"""Relay draft 22: EN41, a peer whose own relayed lease is out asks for nothing (§3, the list of opens), on the relay clock.

The relay layer is k5pref.relayclock's (A's and B's RelayPeers and the hub, one-second steps). In (b) A's sessions with
the hub H are also a clocked K5P pair (k5pref.clock: A the member, H the hub, every packet 1 ms; k5pref.relay21's world),
which gives the handshake and the session the row's "none" is said of; a K5P session Established inside a second is given
to the relay layer at the next whole second.

EN41: A's relayed lease for B is out and B's for A is not; both hold a normal session with H (A's made at 0 s), and no
set exists. A is given a packet for B every second from 0 s. (a) For 30 s (0 s to 29 s); run to 35 s. (b) As (a), and at
10 s A's session with H is lost at both ends (erased by hand) and A starts a handshake with H by hand, whose session
becomes Established with A holding none that counts (§3's second case). (c) As (a), the packets going on to 35 s, and at
30 s A's relayed lease for B holds again; run to 40 s."""

import math
from collections import OrderedDict

from . import handgiven as HG
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from .relay21 import k5p_world, is_init
from .wire import rep

H = bytes.hex


def k5p_b():
    """(b)'s K5P pair: A's session of 0 s with H, lost at both ends at 10 s, and A's handshake by hand then."""
    sim, A, Hm = k5p_world()

    def lose(t):
        for m in (A, Hm):
            for x in m.live():
                x.erased = True
            m.current, m.previous = None, []
            for k in m.slot:
                m.slot[k] = None
        A.log("t=%g" % t, "the session with H is lost (erased by hand at both ends, EN41 (b))")
        return A.start_hs(t, "by hand (EN41 (b): a new session)")
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (EN41: the session made before)"))
    sim.at(10.0, "A", lose)
    sim.run(20.0)

    def sessions(m):
        return [[s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]
    return OrderedDict([
        ("INITs (t, from)", [[e["t"], "A" if e["from"] == "A" else "H"] for e in sim.trace if is_init(e["packet"])]),
        ("A's sessions with H (index, kind, Established at, erased by the end)", sessions(A)),
        ("H's sessions with A (index, kind, Established at, erased by the end)", sessions(Hm)),
    ]), A


def run(case):
    I, R, hub, hub_addr, pa, pb, da, db = RC.world()
    # ids are drawn from the front (Hub._new_id): more put at the end, for a machine that opens at every packet (the
    # mutations), leave the ids of the row's one grant unchanged
    hub._ids = hub._ids + [rep(0x90 + k % 16, 7) + bytes([k]) for k in range(128)]
    sim = RC.RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    pa.wanted, pb.wanted = {}, {}
    state = {"a for b": "control-only"}               # A's relayed lease for B is out
    pa.admit_relayed = lambda p: state["a for b"]
    until = {"a": 35, "b": 35, "c": 40}[case]
    last = 35 if case == "c" else 29
    steps, packets = [], []
    k5p = None

    def snap(t, what):
        steps.append([t, what, sorted(H(k[1])[:8] for k in pa.sets),
                      sorted("%s lane %d: %s" % (H(k[1])[:8], k[2], v) for k, v in pa.paths.items()),
                      sorted(H(m[1])[:8] for m in pa.marks)])

    def packet(t):
        out = None if (X.HUB, R.peer_id) in pa.sets else pa.want(X.HUB, R.peer_id, 1, da.req, t)
        sent = []
        if out is not None:
            da.sent_open(t)
            sim.to_hub(I.peer_id, [out], t)
            sent = ["RELAY_OPEN"]
        if pa.may_send(X.HUB, R.peer_id, 0, "data"):
            fate = "sent on the relayed path"
        elif (X.HUB, R.peer_id) in pa.sets:
            fate = "not sent: the relayed path is not yet Validated (relay §1)"
        else:
            fate = ("not sent: A holds no path to B (A holds no set for the pair as it is given the packet; no direct "
                    "path in this world)")
        packets.append([t, sent, fate])
        snap(t, "A is given a packet for B")

    for t in range(0, last + 1):
        sim.hand(t, packet)
    if case == "b":
        k5p, KA = k5p_b()

        def lost(t):
            for x in hub.peers[I.peer_id].sessions:
                x["alive"] = False
            snap(t, "A's session with H is lost")
        sim.hand(10, lost)
        for s in sorted(KA.sessions.values(), key=lambda s: s.est_order):
            if s.established_at is not None and s.established_at > 1.0:
                def given(t, s=s):
                    hp = hub.peers[I.peer_id]
                    had = any(x["alive"] and x["kind"] == "normal" and x.get("counts", True) for x in hp.sessions)
                    for x in hp.sessions:
                        x["current"] = False
                    hp.sessions.append(dict(kind="normal", lanes=4, current=True, counts=True, alive=True))
                    out = pa.hub_session_established(X.HUB, had, da.req, t)
                    sim.to_hub(I.peer_id, out, t)
                    snap(t, "A's K5P session %s with H (%s, Established at %g s) given to the relay layer: A held none "
                            "that counts: %s; %d RELAY_OPEN" % (s.local_index.hex(), s.kind, round(s.established_at, 3),
                                                                not had, len(out)))
                sim.hand(int(math.ceil(s.established_at)), given)
    if case == "c":
        def lease_back(t):
            state["a for b"] = "yes"
            out = pa.lease_holds_again(R.peer_id, t, da.req)
            sim.to_hub(I.peer_id, out, t)
            snap(t, "A's relayed lease for B holds again (%d RELAY_OPEN)" % len(out))
        sim.hand(30, lease_back)
    orig = sim._probes

    def probes(t):
        orig(t)
        snap(t, "the end of the second")
    sim._probes = probes
    sim.run(until)
    out = OrderedDict([
        ("A's sets, paths and marks after every step (t, step, sets (peer), paths, marks (peer))", steps),
        ("relay frames (t, to, from, frame, lost, dropped at the hub)",
         [[e["t"], e["to"], e.get("from", "hub"), e["frame"], e["lost"], e.get("dropped at the hub")] for e in sim.trace]),
        ("relay frames dropped at a peer", sim.dropped),
        ("each packet A was given for B (t, frames it caused, what became of it)", packets),
        ("at the end: the hub holds a set for A and B", hub.set_of(I.peer_id, R.peer_id) is not None),
        ("at the end: A holds the set", (X.HUB, R.peer_id) in pa.sets),
        ("at the end: B holds the set", (X.HUB, I.peer_id) in pb.sets),
        ("A's relay log", pa.log), ("B's relay log", pb.log), ("hub's relay log", hub.log),
    ])
    if k5p is not None:
        out["K5P (b): A and H"] = k5p
    return out


FRAMES = "relay frames (t, to, from, frame, lost, dropped at the hub)"
STEPS = "A's sets, paths and marks after every step (t, step, sets (peer), paths, marks (peer))"
PACKETS = "each packet A was given for B (t, frames it caused, what became of it)"


def check(case, x):
    fr, st, pk = x[FRAMES], x[STEPS], x[PACKETS]
    assert not x["relay frames dropped at a peer"], x
    assert [p[0] for p in pk] == list(range(0, 36 if case == "c" else 30)), x
    assert not [f for f in fr if f[2] == "A" and f[3] == "RELAY_CLOSE"], x          # no RELAY_CLOSE from A
    assert all(s[4] == [] for s in st), x                                           # no mark at any step
    if case in "ab":
        # no RELAY_OPEN; the hub makes no set and B is sent nothing
        assert fr == [], x
        assert all(p[1] == [] for p in pk) and not x["at the end: the hub holds a set for A and B"], x
        assert all(s[2] == [] for s in st), x
    if case == "b":
        k = x["K5P (b): A and H"]
        a = k["A's sessions with H (index, kind, Established at, erased by the end)"]
        assert [r[1:4] for r in a] == [["normal", 0.004, True], ["normal", 10.004, False]], x
        assert [i[0] for i in k["INITs (t, from)"]] == [0.0, 10.0], x
        g = [s for s in st if "given to the relay layer" in s[1]]
        assert len(g) == 1 and g[0][0] == 11 and "none that counts: True; 0 RELAY_OPEN" in g[0][1], x
    if case == "c":
        # none in the step the lease returns (no mark); at the next packet, 1 s later, at once, no wait; granted, kept
        assert [s for s in st if s[0] == 30 and s[1].startswith("A's relayed lease")][0][1].endswith("(0 RELAY_OPEN)"), x
        assert [f[0] for f in fr if f[2] == "A" and f[3] == "RELAY_OPEN"] == [31], x
        assert [p[1] for p in pk] == [[]] * 31 + [["RELAY_OPEN"]] + [[]] * 4, x
        assert [f[:4] for f in fr if f[3] == "RELAY_GRANT"] == [[31, "A", "hub", "RELAY_GRANT"],
                                                                [31, "B", "hub", "RELAY_GRANT"]], x
        assert not [f for f in fr if f[3] == "RELAY_CLOSE"], x
        assert x["at the end: A holds the set"] and x["at the end: B holds the set"], x
        assert x["at the end: the hub holds a set for A and B"], x


def en41():
    cases = OrderedDict()
    for c, title in (("a", "(a) a packet for B every second for 30 s"),
                     ("b", "(b) as (a); A's session with H lost at 10 s and a new one"),
                     ("c", "(c) as (a), packets to 35 s; A's relayed lease for B holds again at 30 s")):
        x = run(c)
        check(c, x)
        cases[title] = x
    c = cases["(c) as (a), packets to 35 s; A's relayed lease for B holds again at 30 s"]
    return RC.rec(
        "EN41", __doc__.split("\n\n", 2)[2].replace("\n", " "),
        "(a) A sends no RELAY_OPEN; the hub makes no set and B is sent nothing. (b) None on the new session either. (c) "
        "A sends no RELAY_OPEN in the step the lease returns (it holds no mark: it closed no grant); at its next packet, 1 "
        "second later, it opens at once, with no wait; the set is granted and kept. A sends one RELAY_OPEN in the run and "
        "no RELAY_CLOSE",
        "(a) no relay frame at all; no set; each packet not sent (A holds no path to B). (b) the same; A's new session "
        "with H (Established at A at 10.004 s, given to the relay layer at 11 s, A holding none that counts) carried no "
        "RELAY_OPEN. (c) no RELAY_OPEN at 30 s; RELAY_OPEN at 31 s, granted to both and kept; the packets of 31 s to 35 s: "
        "%s" % "; ".join("%d s %s" % (p[0], p[2]) for p in c[PACKETS] if p[0] >= 31),
        readings=["relay draft 22 (§3 L66): a machine needs no relayed path to a peer for which its own admit on a "
                  "relayed path is not yes, and sends no RELAY_OPEN for that pair by any case of the list; the packets "
                  "make no want, so §3's second case finds no pair it still wants relayed",
                  "the relay layer steps whole seconds; a K5P session Established inside a second is given to it at the "
                  "next whole second"],
        cases=cases)


RECORDS = (en41,)


def relay_draft_22():
    return OrderedDict([("what", "relay draft 22: EN41"), ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-draft-22", relay_draft_22)]
