"""K5P draft 82, row N85: DEAD_AFTER fires once: a dead session behind the door (§5, §2), on the clock.

A member M and a hub H (the reference's clocked machines, k5pref.clock; every packet takes 1 ms, a handshake completes
in 4 ms at M) hold a pair key; M starts a handshake at 0 s and holds the normal session it makes, as its initiator. No
notice against M is in force at H. At 5 s M learns that a notice against it is in force: it sends H a SUSPENSION (0x15)
on the session §5 names, and starts a handshake with H (control §7, as CN172 (a)). H reads the SUSPENSION before the
INIT (it was sent first): it acts on it, erasing every session with M and keeping the pair key (K5P §2), and answers the
handshake with the door. The body of the SUSPENSION is a stand-in naming M; the K5P machines read none of it (CN172).
Nothing is given to M to send before (b). (b) At 60 s M is given a GET_HELD (0x25) to send. Each runs to 250 s: past
the 180 s at which the session of 0 s is erased, and past 240 s, when the control-only session made at 120 s is
itself 120 s old. K5P draft 84 (§5): a session's age counts at each end from the instant that end derived its keys: at M,
the initiator, the RESP it took, 2 ms after its INIT; at H the CONF that made it."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from . import handgiven as HG
from . import vectors as V
from .pairkey import pair_key_id
from . import stated as ST
from .wire import T_INIT, T_RESP, rep

NOTICE, GET_HELD = 0x15, 0x25
NOTICE_BODY = b"NOTICE-AGAINST-M"     # a stand-in for M's own notice: H acts on it when it is delivered


def hand(case, get_held_at=None, dead_send_at=None):
    """What run() gives by hand, for the record's input."""
    out = [HG.given(5.0, "A (M)", NOTICE, NOTICE_BODY, "the session K5P draft 76's §5 picks", case=case)]
    if get_held_at is not None:
        out.append(HG.given(get_held_at, "A (M)", GET_HELD, b"", "the session K5P draft 76's §5 picks", case=case))
    if dead_send_at is not None:
        out.append(HG.given(dead_send_at, "A (M)", GET_HELD, b"", "M's current session (dead)", case=case))
    return out
LAT = 0.001
UNTIL = 250.0
SNAPS = (1.0, 10.0, 19.0, 21.0, 119.0, 121.0, 179.0, 181.0, 239.0, 241.0, 249.0)   # the sessions each end holds


def world():
    sim = CK.Sim(latency=LAT)
    M, H = sim.A, sim.B
    I, R = V.identities()
    M.resp.roster = V.roster_of(I, R, hub=R)
    H.resp.roster = V.roster_of(I, R, hub=R)
    H.resp.is_hub = True
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (M, H):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    return sim, M, H


def run(get_held_at=None, dead_send_at=None, lose=None, hand_at=None, row="N85"):
    """N85's run. Not N85's own: dead_send_at, a GET_HELD sent by hand on the dead session of 0 s (a new run, draft 82);
    lose(t, frm, desc), packets lost (REKEY_AFTER's handshake given up); hand_at, a handshake M starts by hand (N88)."""
    sim, M, H = world()
    sim.lose = lose
    did = []
    jitter = []
    orig_rand = M._rand

    def rand(label, n):
        out = orig_rand(label, n)
        if label == "jitter":
            jitter.append(out[0])
        return out
    M._rand = rand
    orig_h_rx = H.receive

    def h_receive(desc, pkt, now, src=None):
        n = len(H.delivered)
        out = orig_h_rx(desc, pkt, now, src)
        for idx, kind, pt in H.delivered[n:]:
            if kind == "control" and NOTICE_BODY in bytes(pt) and not H.sessions[idx].erased:
                H.peer_suspended(now)
                did.append([round(now, 3), "H acts on the notice against M (on %s): every session with M erased, the "
                                           "pair key kept" % idx.hex()])
        return out
    H.receive = h_receive

    def at5(t):
        out = M.learns_suspended(t)
        s0 = M.control_session()
        out += M._send([(s0, NOTICE, NOTICE_BODY)], t)
        did.append([t, "M sends the SUSPENSION on %s and starts a handshake" % s0.local_index.hex()])
        return out + M.start_hs(t, "control §7: its own notice sent to H")

    held = OrderedDict()

    def snap(t):
        held["%g" % t] = OrderedDict([
            ("M", [[x.local_index.hex(), x.kind, round(x.established_at, 3)] for x in
                   sorted(M.live(), key=lambda x: x.est_order) if x.established_at is not None]),
            ("M's current", M.current.local_index.hex() if M.current is not None and not M.current.erased else None),
            ("H", [[x.local_index.hex(), x.kind, round(x.established_at, 3)] for x in
                   sorted(H.live(), key=lambda x: x.est_order) if x.established_at is not None])])
        return []
    for t in SNAPS:
        sim.at(t, "B", snap)
    sim.at(0.0, "A", lambda t: M.start_hs(t, "by hand (%s)" % row))
    if hand_at is not None:
        sim.at(hand_at, "A", lambda t: M.start_hs(t, "by hand (%s)" % row))
    sim.at(5.0, "A", at5)
    if get_held_at is not None:
        def gh(t):
            s = M.control_session()
            did.append([t, "M is given a GET_HELD: it goes on %s" % (s.local_index.hex() if s else None)])
            return M.send_control([(GET_HELD, b"")], t)
        sim.at(get_held_at, "A", gh)
    if dead_send_at is not None:
        def on_dead(t):
            s0 = M.current
            did.append([t, "M sends a GET_HELD by hand on the dead session %s" % s0.local_index.hex()])
            return M._send([(s0, GET_HELD, b"")], t)
        sim.at(dead_send_at, "A", on_dead)
    sim.run(UNTIL)

    def sessions(m):
        return [[s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased, getattr(s, "role", None),
                 round(CK.age0(s), 3)]
                for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]

    lines = lambda m: [x for x in m.events if any(w in x for w in (
        "Established", "erased", "DEAD_AFTER", "REKEY", "REJECT_AFTER", "INIT", "door", "got control frame", "back-off"))]
    return OrderedDict([
        ("M's INITs to H (t)", [e["t"] for e in sim.trace if e["from"] == "A" and e["packet"][0] == T_INIT]),
        ("H's answers (RESP, t)", [e["t"] for e in sim.trace if e["from"] == "B" and e["packet"][0] == T_RESP]),
        ("what M sent H (t, what)", [[e["t"], e["what"]] for e in sim.trace if e["from"] == "A"]),
        ("what happened", did),
        ("GET_HELD taken at H (t, on)", [[float(x.split()[0][2:]), x.split(" on ")[-1]] for x in H.events
                                         if " got control frame 0x%02x on " % GET_HELD in x]),
        ("the sessions each end holds (live: index, kind, Established at)", held),
        ("M's sessions (index, kind, Established at, erased by the end, role, keys derived at)", sessions(M)),
        ("H's sessions (index, kind, Established at, erased by the end, role, keys derived at)", sessions(H)),
        ("M's lines", lines(M)), ("H's lines", lines(H)),
        ("the back-off's random bytes at M (each wait's, in order)", jitter),
    ])


def check(x, b=False):
    m_s = x["M's sessions (index, kind, Established at, erased by the end, role, keys derived at)"]
    h_s = x["H's sessions (index, kind, Established at, erased by the end, role, keys derived at)"]
    s0 = m_s[0]
    assert s0[1] == "normal" and s0[2] == 0.004 and s0[4] == "i", x                   # M's session of 0 s, initiated
    # K5P draft 84 (§5): its age counts at M from the RESP M took (0.002 s), at H from the CONF that made it (0.003 s)
    assert s0[5] == 0.002 and h_s[0][5] == h_s[0][2] == 0.003, x
    # INITs at 5 s and 20 s and at no other instant before the session of 0 s is 120 s old; then REKEY_AFTER's one, and
    # the renewal of the control-only session it made, by its own age
    assert x["M's INITs to H (t)"] == [0.0, 5.0, 20.0, 120.002, 240.004], x
    assert x["H's answers (RESP, t)"] == [0.001, 5.001, 20.001, 120.003, 240.005], x
    assert [r[1] for r in m_s[1:]] == ["control-only"] * 4 and [round(r[2], 3) for r in m_s[1:]] == \
        [5.004, 20.004, 120.006, 240.008], x
    assert [r[5] for r in m_s[1:]] == [5.002, 20.002, 120.004, 240.006], x
    assert [r[3] for r in m_s] == [True, True, True, True, False], x
    assert [r[1] for r in h_s] == ["normal"] + ["control-only"] * 4, x                  # H answered each with the door
    lines = x["M's lines"]
    assert [l.split()[0] for l in lines if "DEAD_AFTER on" in l] == ["t=20"], x
    assert [l.split()[0] for l in lines if "REKEY_AFTER" in l] == ["t=120.002", "t=240.004"], x
    assert [l for l in lines if "REJECT_AFTER: session %s erased" % s0[0] in l][0].startswith("t=180.002 "), x
    # the sessions each end holds: the session of 0 s current at M, and dead, until it is erased at 180.002 s; at M and
    # at H one door session, each taking the place of the one before; H's end of the session of 0 s gone from 5.001 s
    h = x["the sessions each end holds (live: index, kind, Established at)"]
    ix = lambda r: [e[0] for e in r]
    door = {t: m_s[k][0] for t, k in (("10", 1), ("19", 1), ("21", 2), ("119", 2), ("121", 3), ("179", 3), ("181", 3),
                                      ("239", 3), ("241", 4), ("249", 4))}
    assert ix(h["1"]["M"]) == [s0[0]] and h["1"]["M's current"] == s0[0] and len(h["1"]["H"]) == 1, x
    for t, d in door.items():
        assert ix(h[t]["M"]) == ([s0[0]] if float(t) < 180 else []) + [d], (t, x)
        assert h[t]["M's current"] == (s0[0] if float(t) < 180 else None), (t, x)
        assert len(h[t]["H"]) == 1 and h[t]["H"][0][1] == "control-only", (t, x)
    # M sends nothing on the session of 0 s after the SUSPENSION: handshake packets only
    assert [w for w in x["what M sent H (t, what)"] if w[0] > 5.0 and not w[1].startswith(("INIT", "CONF"))] == \
        ([[60.0, "0x25"]] if b else []), x
    if b:
        assert x["GET_HELD taken at H (t, on)"] == [[60.001, h_s[2][0]]], x               # on the door session of 20 s


def n85():
    a, b = run(), run(get_held_at=60.0)
    check(a)
    check(b, b=True)
    return OrderedDict([("id", "N85"), ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                        (HG.KEY, hand("(a)") + hand("(b)", get_held_at=60.0)),
                        ("required", "M's INITs to H at 5 s and 20 s and at no other instant before the session of 0 s "
                                     "is 120 s old (none at 35 s, none at 50 s); H answers three handshakes of M's in "
                                     "that time (0 s, 5 s, 20 s), each of the last two with the door; the control-only "
                                     "session of 20 s takes the place of the one of 5 s; M's session of 0 s is current "
                                     "and dead throughout and M sends nothing more on it. (b) the GET_HELD goes on the "
                                     "control-only session, is delivered, and starts no 15 s on the dead session. When the "
                                     "session of 0 s is 120 s old M starts one handshake for REKEY_AFTER, answered with the "
                                     "door, and no other for that session; at 180 s it is erased (REJECT_AFTER); the "
                                     "control-only session that handshake made is renewed when it is itself 120 s old"),
                        ("(a)", a), ("(b) a GET_HELD at 60 s", b)])


def set_n85():
    return OrderedDict([("what", "K5P drafts 82 and 84: N85 (DEAD_AFTER fires once: a dead session behind the door; clocked; ages from the "
                                 "keys)"),
                        ("vectors", [n85()])])


SETS = [("n85-dead-once", set_n85)]


def main(out_dir):
    rec = n85()
    with open(os.path.join(out_dir, "n85-dead-once.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
