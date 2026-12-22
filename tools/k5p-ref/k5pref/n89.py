"""K5P draft 87, row N89: the counts that start when a session became Established (§5, §8.4, §8.5), on the clock.

Every datagram takes 100 ms, as in N87: a handshake started at t gives its initiator its keys at t + 0.2 s, makes its
responder's end at t + 0.3 s, and is Established at its initiator at t + 0.4 s. (a) N71 (b)'s world (k5pref.n71n74: A is
O and made the pair key 26 hours before; B is R, whose key is young on its own clock, so it sends no pair-key frame of
its own); a handshake started by hand at 0 s, once by O and once by R; each run to 10 s. (b) K5P draft 107: a first
contact: O and R hold no pair key and no session; O's handshake, started by hand at 0 s, is restricted; the exchange
commits at both ends and R has its PK_ACK; the INIT of the handshake §8.5 then asks of O, and every datagram O sends
after it, are lost; O is given nothing to send; run to 50 s. (Until draft 107 this was N60 (b)'s world, in which since
draft 103 O erases its end 15 s after its PK2.) (c) A and B hold a pair key; A's handshake at
0 s makes the normal session S1; at 20 s A starts a handshake by hand, which makes the normal session S2; nothing is
sent on S1 after 20 s; run to 40 s."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from . import deadsession as DS
from .n69n70 import keyed_sim
from .wire import T_DATA

LAT = 0.1
HOUR = 3600.0
HS = ("INIT", "RESP", "CONF", "ACK")
SNAPS_C = (19.95, 20.15, 20.25, 20.35, 20.45, 30.35, 30.45)
PK = ("PK_REQ", "PK1", "PK2", "PK3", "PK_ACK")


def who(sim, e):
    return "O" if e["from"] == "A" else "R"


def hs_packets(sim, names=("A", "B")):
    """Every handshake datagram, the cookie requests and replies of §4.6 and §9.1 included."""
    return [[e["t"], names[0] if e["from"] == "A" else names[1], e["what"], e["lost"]]
            for e in sim.trace if e["what"].split(" ")[0] in HS or e["what"].startswith("cookie ")]


def session_of(sim, e):
    """The sender's session a data packet went on: the one whose remote index the packet names."""
    m = sim.A if e["from"] == "A" else sim.B
    idx = bytes(e["packet"][4:8])
    for s in m.sessions.values():
        if s.remote_index == idx:
            return s.local_index.hex()
    return None


def starts(m):
    """Each handshake m started: [t, its number, why], from its 'INIT (handshake k, why), names ...' lines."""
    out = []
    for l in m.events:
        if " INIT (handshake " in l:
            t, rest = l.split(" ", 1)
            k, why = rest.split("(handshake ", 1)[1].rsplit("), names", 1)[0].split(", ", 1)
            out.append([float(t[2:]), int(k), why])
    return out


def established(m):
    return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(s.established_at, 3), round(CK.age0(s), 3)]
            for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]


def watch(m):
    """Each instant a session became Established at m, and what m's current and previous sessions were after it."""
    log = []
    orig = m._established

    def est(sess, used, now):
        out = orig(sess, used, now)
        log.append([round(now, 3), sess.local_index.hex(), sess.kind,
                    m.current.local_index.hex() if m.current is not None else None,
                    sorted(s.local_index.hex() for s in m.previous)])
        return out
    m._established = est
    return log


# ------------------------------------------------------------------------------------------------ (a)
def run_a(by):
    sim, A, B, _I = keyed_sim(latency=LAT)
    assert A.role == "O" and B.role == "R"
    A.pk.key_made_at = -26 * HOUR
    m = A if by == "O" else B
    sim.at(0.0, "A" if by == "O" else "B", lambda t: m.start_hs(t, "by hand (N89)"))
    sim.run(10.0)
    return OrderedDict([
        ("the handshake started by", by),
        ("handshake packets (t, from, what, lost)", hs_packets(sim, ("O", "R"))),
        ("sessions at O (index, kind, role, Established at, keys at)", established(A)),
        ("sessions at R (index, kind, role, Established at, keys at)", established(B)),
        ("PK_REQ (t, on O's session, lost)", [[e["t"], session_of(sim, e), e["lost"]] for e in sim.trace
                                               if e["from"] == "A" and e["what"] == "PK_REQ"]),
        ("pair-key frames (t, from, what, lost)", [[e["t"], who(sim, e), e["what"], e["lost"]] for e in sim.trace
                                                   if e["what"] in PK]),
    ])


def check_a(x, by):
    o = x["sessions at O (index, kind, role, Established at, keys at)"]
    r = x["sessions at R (index, kind, role, Established at, keys at)"]
    assert len(o) == 1 and len(r) == 1, x
    est_o = 0.4 if by == "O" else 0.3
    assert o[0][3] == est_o and r[0][3] == (0.3 if by == "O" else 0.4), x
    assert x["PK_REQ (t, on O's session, lost)"] == [[round(est_o + 5.0, 3), o[0][0], False]], x   # once, 5 s on
    assert [p[0] for p in x["handshake packets (t, from, what, lost)"]] == [0.0, 0.1, 0.2, 0.3], x


# ------------------------------------------------------------------------------------------------ (b)
def run_b(until=50.0):
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    assert A.role == "O" and B.role == "R" and A.store.current is None and B.store.current is None
    cut = []

    def lose(t, frm, d):
        # the INIT of §8.5's handshake at O, and every datagram O sends after it
        if frm == "A" and d.startswith("INIT (handshake 2"):
            cut.append(t)
        return frm == "A" and bool(cut)
    sim.lose = lose
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N89)"))
    sim.run(until)
    return OrderedDict([
        ("handshake packets (t, from, what, lost)", hs_packets(sim, ("O", "R"))),
        ("sessions at O (index, kind, role, Established at, keys at)", established(A)),
        ("sessions at R (index, kind, role, Established at, keys at)", established(B)),
        ("pair-key frames (t, from, what, lost)", [[e["t"], who(sim, e), e["what"], e["lost"]] for e in sim.trace
                                                   if e["what"] in PK]),
        ("erasures at O (t, what)", [[round(t, 3), w] for t, w in A.fired if "erased" in w or "RESTRICTED_AFTER" in w]),
        ("erasures at R (t, what)", [[round(t, 3), w] for t, w in B.fired if "erased" in w or "RESTRICTED_AFTER" in w]),
        ("handshakes O started (t, number, why)", starts(A)),
        ("handshakes R started (t, number, why)", starts(B)),
        ("empty packets (t, from, lost)", [[e["t"], who(sim, e), e["lost"]] for e in sim.trace if e["what"] == "keepalive"]),
        ("the pair key at the end, the same at both ends", A.store.current == B.store.current and A.store.current is not None),
        ("pair-key states at the end (O, R)", [A.pk.state, B.pk.state]),
    ])


def check_b(x):
    o = x["sessions at O (index, kind, role, Established at, keys at)"]
    r = x["sessions at R (index, kind, role, Established at, keys at)"]
    assert o[0][1:4] == ["restricted", "i", 0.4] and r[0][1:4] == ["restricted", "r", 0.3], x
    assert [p[0] for p in x["handshake packets (t, from, what, lost)"]][:4] == [0.0, 0.1, 0.2, 0.3], x
    pk = x["pair-key frames (t, from, what, lost)"]
    # K5P draft 107: the exchange commits at both ends, R has its PK_ACK; then O's §8.5 INIT and all O sends are lost
    assert pk == [[0.3, "R", "PK1", False], [0.4, "O", "PK2", False], [0.5, "R", "PK3", False], [0.6, "O", "PK_ACK", False]], x
    assert x["the pair key at the end, the same at both ends"] and x["pair-key states at the end (O, R)"] == ["Idle", "Idle"], x
    assert x["handshakes O started (t, number, why)"][:2] == [[0.0, 1, "by hand (N89)"], [0.6, 2, "§8.5"]], x
    assert all(p[0] < 0.6 for p in x["handshake packets (t, from, what, lost)"] if not p[3]), x
    # K5P L643 (§9.1, AwaitResp on a path not marked small): the 1 s resend goes with a cookie request, since O holds
    # no cookie younger than 120 s; the 3 s resend goes alone
    assert [p[:3] for p in x["handshake packets (t, from, what, lost)"] if p[0] >= 0.6] == [
        [0.6, "O", "INIT (handshake 2)"], [1.6, "O", "INIT resend (handshake 2)"],
        [1.6, "O", "cookie request (handshake 2)"], [3.6, "O", "INIT resend (handshake 2)"]], x
    # O's PK_ACK is answered by R's empty packet 10 s later (KEEPALIVE_AFTER): no 15 s run at either end (§8.5)
    assert [e for e in x["empty packets (t, from, lost)"] if e[1] == "R"][:1] == [[10.7, "R", False]], x
    assert not [w for _t, w in x["erasures at O (t, what)"] + x["erasures at R (t, what)"]
                if w.startswith("DEAD_AFTER: restricted session")], x
    ro = [t for t, w in x["erasures at O (t, what)"] if "RESTRICTED_AFTER" in w and o[0][0] in w]
    rr = [t for t, w in x["erasures at R (t, what)"] if "RESTRICTED_AFTER" in w and r[0][0] in w]
    assert ro == [45.4] and rr == [45.3], x


# ------------------------------------------------------------------------------------------------ (c)
def run_c(until=40.0):
    sim, A, B, _I = keyed_sim(latency=LAT)
    la, lb = watch(A), watch(B)
    snaps = OrderedDict()

    def snap(t):
        cur = lambda m: m.current.local_index.hex() if m.current is not None and not m.current.erased else None
        snaps["%g" % t] = [cur(A), cur(B)]
        return []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N89)"))
    sim.at(20.0, "A", lambda t: A.start_hs(t, "by hand (N89)"))
    for t in SNAPS_C:
        sim.at(t, "A", snap)
    sim.run(until)

    def erased(m):
        return [[round(t, 3), w] for t, w in m.fired if "erased" in w]
    return OrderedDict([
        ("handshake packets (t, from, what, lost)", hs_packets(sim)),
        ("what was sent from 0.5 s (t, from, what, on the sender's session)",
         [[e["t"], e["from"], e["what"], session_of(sim, e) if e["packet"][0] == T_DATA else None]
          for e in sim.trace if e["t"] >= 0.5]),
        ("sessions at A (index, kind, role, Established at, keys at)", established(A)),
        ("sessions at B (index, kind, role, Established at, keys at)", established(B)),
        ("at A, each session Established (t, index, kind, current after, previous after)", la),
        ("at B, each session Established (t, index, kind, current after, previous after)", lb),
        ("erasures at A (t, what)", erased(A)), ("erasures at B (t, what)", erased(B)),
        ("the current session at A and at B (between deliveries)", snaps),
    ])


def check_c(x):
    a = x["sessions at A (index, kind, role, Established at, keys at)"]
    b = x["sessions at B (index, kind, role, Established at, keys at)"]
    assert [s[1:4] for s in a] == [["normal", "i", 0.4], ["normal", "i", 20.4]], x
    assert [s[1:4] for s in b] == [["normal", "r", 0.3], ["normal", "r", 20.3]], x
    la = x["at A, each session Established (t, index, kind, current after, previous after)"]
    lb = x["at B, each session Established (t, index, kind, current after, previous after)"]
    # S2 current and S1 previous at B from 20.3 s, at A from 20.4 s
    assert la == [[0.4, a[0][0], "normal", a[0][0], []], [20.4, a[1][0], "normal", a[1][0], [a[0][0]]]], x
    assert lb == [[0.3, b[0][0], "normal", b[0][0], []], [20.3, b[1][0], "normal", b[1][0], [b[0][0]]]], x
    sn = x["the current session at A and at B (between deliveries)"]
    s1, s2 = [a[0][0], b[0][0]], [a[1][0], b[1][0]]
    assert sn["19.95"] == sn["20.15"] == sn["20.25"] == s1, x            # not from the RESP at A (20.2 s)
    assert sn["20.35"] == [a[0][0], b[1][0]], x                          # B from 20.3 s, A not yet
    assert sn["20.45"] == sn["30.35"] == sn["30.45"] == s2, x            # A from 20.4 s
    # nothing sent on S1 after 20 s
    s1 = (a[0][0], b[0][0])
    assert not [w for w in x["what was sent from 0.5 s (t, from, what, on the sender's session)"]
                if w[0] >= 20.0 and w[3] in s1], x
    # KEEP_PREVIOUS: B erases S1 at 30.3 s, A at 30.4 s
    ea = [t for t, w in x["erasures at A (t, what)"] if a[0][0] in w]
    eb = [t for t, w in x["erasures at B (t, what)"] if b[0][0] in w]
    assert ea == [30.4] and eb == [30.3], x
    assert all("KEEP_PREVIOUS" in w for t, w in x["erasures at A (t, what)"] + x["erasures at B (t, what)"]
               if a[0][0] in w or b[0][0] in w), x


def n89():
    ao, ar = run_a("O"), run_a("R")
    check_a(ao, "O")
    check_a(ar, "R")
    b = run_b()
    check_b(b)
    c = run_c()
    check_c(c)
    return OrderedDict([
        ("id", "N89"), ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) O's PK_REQ 5 s after the session became Established at O: at 5.4 s where O is the initiator, "
                     "at 5.3 s where R is; once in each. (b) each end's last frame was answered, R's PK3 by the PK_ACK "
                     "and O's PK_ACK by the empty packet R sends 10 s after it (KEEPALIVE_AFTER), so no 15 s run at "
                     "either end (§8.5); each end erases the restricted session 45 s after it became Established there: "
                     "O at 45.4 s, R at 45.3 s. (c) S2 current and S1 previous at B from 20.3 s and at "
                     "A from 20.4 s; B erases S1 at 30.3 s and A at 30.4 s (KEEP_PREVIOUS). In each the session's age "
                     "counts from its keys all the same (N87)"),
        ("(a) O starts the handshake", ao), ("(a) R starts the handshake", ar),
        ("(b) a first contact; the exchange commits, O's §8.5 handshake and all after it lost", b), ("(c) S1 at 0 s, S2 at 20 s", c)])


def set_n89():
    return OrderedDict([("what", "K5P draft 87: N89 (the counts that start when a session became Established; clocked, "
                                 "100 ms a datagram)"), ("vectors", [n89()])])


SETS = [("n89-counts-from-established", set_n89)]


def main(out_dir):
    rec = n89()
    with open(os.path.join(out_dir, "n89-counts-from-established.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
