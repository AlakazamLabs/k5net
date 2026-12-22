"""K5P draft 78's row N83: pair-key frames go on the current session, never on a previous one (§8.4, §5), on the clock
of §10.

N83: N71 (c)'s world, with R's side recorded. A is O and B is R; both hold the same pair key, Idle, and no session; O's
key was made 25 h 59 min before 0 s, R's is young on its own clock. O starts a handshake by hand at 0 s and the normal
session S1 is Established; a second normal session S2 replaces it. (a) No latency; O starts a handshake by hand at
130 s. (b) No latency; at 129.8 s R is asked for a refresh by hand and the PK1 it sends is lost (the one packet lost); O
starts a handshake by hand at 130 s. (c) 10 ms a packet; R starts a handshake by hand at 130 s, so O, its responder,
holds S2 from the CONF at 130.03 s and R from the ACK at 130.04 s; at 130.03 s R is asked for a refresh by hand. Each
run goes on to 141 s. A session is named by the order in which the machine established it (S1, S2)."""

from collections import OrderedDict

from .n69n70 import keyed_sim
from .wire import T_DATA

HOUR = 3600.0
PK_NAMES = ("PK1", "PK2", "PK3", "PK_ACK", "PK_REQ")


def names(m):
    """remote index -> (S<n> by m's establishment order, local index) for every session m made."""
    return {x.remote_index: ("S%d" % x.est_order, x) for x in m.sessions.values() if getattr(x, "est_order", None)}


def pk_frames(sim, t0, t1=None):
    """[t, from, frame, the session it went on (at the sender), lost] for every pair-key frame sent in [t0, t1]."""
    out = []
    by = {"A": names(sim.A), "B": names(sim.B)}
    for e in sim.trace:
        if e["what"] not in PK_NAMES or e["t"] < t0 or (t1 is not None and e["t"] > t1) or e["packet"][0] != T_DATA:
            continue
        s = by[e["from"]].get(bytes(e["packet"][4:8]))
        out.append([e["t"], "O" if e["from"] == "A" else "R", e["what"], s[0] if s else None, e["lost"]])
    return out


def erased_at(m, label):
    """When m erased its session `label` (KEEP_PREVIOUS), from its log."""
    s = next(x for _r, (n, x) in names(m).items() if n == label)
    idx = s.local_index.hex()
    return [float(x.split()[0][2:]) for x in m.events if idx in x and "erased" in x and "KEEP_PREVIOUS" in x][:1]


def took(m, what):
    """(t, the session it came on, what was done) for each pair-key frame m got, from its log."""
    by_idx = {x.local_index.hex(): n for _r, (n, x) in names(m).items()}
    out = []
    for x in m.events:
        if " got %s on the " % what not in x:
            continue
        t = float(x.split()[0][2:])
        rest = x.split(" session ", 1)[1]
        idx, _sep, verdict = rest.partition(": ")
        out.append([t, by_idx.get(idx.strip(), idx.strip()), verdict or "taken"])
    return out


def keys(m):
    return m.store.current[1].hex() if m.store.current else None


def world(latency):
    sim, A, B, _I = keyed_sim(latency=latency)
    assert A.role == "O" and B.role == "R"
    A.pk.key_made_at = -(26 * HOUR - 60.0)
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N83)"))
    return sim, A, B


def summary(sim, A, B, t0):
    return OrderedDict([
        ("pair-key frames from %g s (t, from, frame, session at the sender, lost)" % t0, pk_frames(sim, t0)),
        ("PK1s O got (t, session at O, what O did)", took(A, "PK1")),
        ("S1 erased by KEEP_PREVIOUS at (O, R)", [erased_at(A, "S1"), erased_at(B, "S1")]),
        ("R's exchanges abandoned for a newer session (t, xid)", [[t, x.hex()] for t, x in
                                                                  getattr(B.pk, "abandoned_for_newer", [])]),
        ("O's PK1s dropped on a previous session (count)", getattr(A.pk, "previous_pk1_drops", 0)),
        ("the current key at the end (O, R)", [keys(A), keys(B)]),
        ("exchange states at the end (O, R)", [A.pk.state, B.pk.state]),
    ])


def n83_a():
    sim, A, B = world(0.0)
    sim.at(130.0, "A", lambda t: A.start_hs(t, "by hand (N83 (a))"))
    sim.run(141.0)
    return summary(sim, A, B, 130.0)


def n83_b():
    sim, A, B = world(0.0)
    sim.lose = lambda t, frm, d: frm == "B" and d == "PK1" and abs(t - 129.8) < 1e-9
    sim.at(129.8, "B", lambda t: B.ask_refresh(t))
    sim.at(130.0, "A", lambda t: A.start_hs(t, "by hand (N83 (b))"))
    sim.run(141.0)
    return summary(sim, A, B, 129.0)


def n83_c():
    sim, A, B = world(0.01)
    sim.at(130.0, "B", lambda t: B.start_hs(t, "by hand (N83 (c))"))
    sim.at(130.03, "B", lambda t: B.ask_refresh(t))
    sim.run(141.0)
    s2 = OrderedDict([("S2 Established at (O, R)", [
        next(x.established_at for _r, (n, x) in names(A).items() if n == "S2"),
        next(x.established_at for _r, (n, x) in names(B).items() if n == "S2")])])
    s2.update(summary(sim, A, B, 130.0))
    return s2


def check_common(r):
    frames = r[next(k for k in r if k.startswith("pair-key frames"))]
    assert frames, r
    o, rr = r["the current key at the end (O, R)"]
    assert o is not None and o == rr, r
    assert r["exchange states at the end (O, R)"] == ["Idle", "Idle"], r
    return frames


def check_a(r):
    f = check_common(r)
    assert [x[:4] for x in f] == [[135.0, "O", "PK_REQ", "S2"], [135.0, "R", "PK1", "S2"], [135.0, "O", "PK2", "S2"],
                                  [135.0, "R", "PK3", "S2"], [135.0, "O", "PK_ACK", "S2"]], r
    assert r["S1 erased by KEEP_PREVIOUS at (O, R)"] == [[140.0], [140.0]], r
    assert r["R's exchanges abandoned for a newer session (t, xid)"] == [], r


def check_b(r):
    f = check_common(r)
    assert [x[:5] for x in f if x[0] < 130.0] == [[129.8, "R", "PK1", "S1", True]], r
    assert [x[:4] for x in f if x[0] >= 130.0] == [[130.0, "R", "PK1", "S2"], [130.0, "O", "PK2", "S2"],
                                                   [130.0, "R", "PK3", "S2"], [130.0, "O", "PK_ACK", "S2"]], r
    ab = r["R's exchanges abandoned for a newer session (t, xid)"]
    assert len(ab) == 1 and ab[0][0] == 130.0, r
    assert r["S1 erased by KEEP_PREVIOUS at (O, R)"] == [[140.0], [140.0]], r


def check_c(r):
    assert r["S2 Established at (O, R)"] == [130.03, 130.04], r
    f = r["pair-key frames from 130 s (t, from, frame, session at the sender, lost)"]
    assert [x[:4] for x in f] == [[130.03, "R", "PK1", "S1"], [130.04, "R", "PK1", "S2"], [130.05, "O", "PK2", "S2"],
                                  [130.06, "R", "PK3", "S2"], [130.07, "O", "PK_ACK", "S2"]], r
    got = r["PK1s O got (t, session at O, what O did)"]
    assert [x[:2] for x in got] == [[130.04, "S1"], [130.05, "S2"]] and got[0][2].startswith("dropped: a previous"), r
    assert got[1][2] == "taken", r
    assert r["O's PK1s dropped on a previous session (count)"] == 1, r
    assert len(r["R's exchanges abandoned for a newer session (t, xid)"]) == 1, r
    assert r["R's exchanges abandoned for a newer session (t, xid)"][0][0] == 130.04, r
    # K5P draft 94 (§5 KEEP_PREVIOUS): at R, S1 is O's, replaced by R's own S2: its 10 s begin at O's PK2 on S2, the
    # first non-empty packet from O on a newer session, which reaches R at 130.06 s
    assert r["S1 erased by KEEP_PREVIOUS at (O, R)"] == [[140.04], [140.06]], r
    o, rr = r["the current key at the end (O, R)"]
    assert o is not None and o == rr and r["exchange states at the end (O, R)"] == ["Idle", "Idle"], r


def n83():
    a, b, c = n83_a(), n83_b(), n83_c()
    check_a(a)
    check_b(b)
    check_c(c)
    return OrderedDict([("(a) O's handshake at 130 s; no latency", a),
                        ("(b) R's PK1 of 129.8 s lost; O's handshake at 130 s; no latency", b),
                        ("(c) 10 ms a packet; R's handshake at 130 s; R asked for a refresh at 130.03 s", c)])


# -------------------------------------------------------------------------------- further runs (tests only, not rows)
def pk3_on_the_pick():
    """§8.4 R's Done row (draft 78): the kept PK3, sent again for a PK2 with the finished xid, goes on the session the
    rule picks, whichever session the PK2 came on. 10 ms a packet. R asked for a refresh at 50 s; its PK3 of 50.02 s is
    lost; O starts a handshake at 50.48 s, so R holds S2 from the CONF at 50.51 s, O from the ACK at 50.52 s; O's PK2 sent
    again at 50.51 s goes on S1 (O's current) and reaches R at 50.52 s."""
    sim, A, B = world(0.01)
    sim.lose = lambda t, frm, d: frm == "B" and d == "PK3" and abs(t - 50.02) < 1e-9
    sim.at(50.0, "B", lambda t: B.ask_refresh(t))
    sim.at(50.48, "A", lambda t: A.start_hs(t, "by hand (PK3 on the pick)"))
    sim.run(52.0)
    return OrderedDict([("pair-key frames from 50 s", pk_frames(sim, 50.0)),
                        ("PK2s R got (t, session at R, what R did)", took(B, "PK2")),
                        ("the current key at the end (O, R)", [keys(A), keys(B)])])


def check_pk3_on_the_pick(r):
    f = r["pair-key frames from 50 s"]
    assert [50.51, "O", "PK2", "S1"] in [x[:4] for x in f], r
    assert [x[1] for x in r["PK2s R got (t, session at R, what R did)"] if x[0] == 50.52] == ["S1"], r
    again = [x for x in f if x[1] == "R" and x[2] == "PK3" and x[0] >= 50.51]
    assert again and all(x[3] == "S2" for x in again), r
    assert [x for x in again if x[0] == 50.52], r
    o, rr = r["the current key at the end (O, R)"]
    assert o is not None and o == rr, r


def pk2_not_on_previous():
    """§8.4 O's T row (draft 78): no PK2 sent again on a session that is no longer the one the rule picks. No latency. R
    asked for a refresh at 50 s; O's PK2 of 50 s is lost; R starts a handshake at 50.2 s and every packet O sends from
    50.2 s to 50.6 s but its RESP is lost (its ACK too), so O holds S2 (from the CONF) and R still holds S1 as current; O's T fires at 50.5 s."""
    sim, A, B = world(0.0)
    sim.lose = lambda t, frm, d: (frm == "A" and d == "PK2" and abs(t - 50.0) < 1e-9) or \
        (frm == "A" and d != "RESP" and 50.2 - 1e-9 <= t <= 50.6 + 1e-9)
    sim.at(50.0, "B", lambda t: B.ask_refresh(t))
    sim.at(50.2, "B", lambda t: B.start_hs(t, "by hand (PK2 not on a previous session)"))
    seen = {}
    sim.at(50.5, "A", lambda t: (seen.__setitem__("O at 50.5 s", [A.pk.state, A.store.pending is not None]), [])[1])
    sim.run(50.9)
    return OrderedDict([("pair-key frames from 50 s", pk_frames(sim, 50.0)),
                        ("O at 50.5 s: exchange state, a pending key", seen["O at 50.5 s"])])


def check_pk2_not_on_previous(r):
    f = [x[:4] for x in r["pair-key frames from 50 s"]]
    assert [x for x in f if x[1] == "O" and x[2] == "PK2" and x[0] <= 50.6] == [[50.0, "O", "PK2", "S1"]], r
    assert [x for x in f if x[3] == "S1" and x[0] > 50.2 and x[1] == "O"] == [], r
    assert r["O at 50.5 s: exchange state, a pending key"] == ["AwaitPK3", True], r      # the pending key is kept


def ack_on_the_pick():
    """§8.4 O's PK3 row (draft 78): the PK_ACK goes on the session the rule picks, whichever session the PK3 came on.
    10 ms a packet. R starts a handshake at 49.99 s, so O holds S2 from the CONF at 50.02 s, R from the ACK at 50.03 s;
    R asked for a refresh at 50 s; its PK3 of 50.02 s goes on S1 (R's current) and reaches O at 50.03 s, where S1 is
    previous."""
    sim, A, B = world(0.01)
    sim.at(49.99, "B", lambda t: B.start_hs(t, "by hand (PK_ACK on the pick)"))
    sim.at(50.0, "B", lambda t: B.ask_refresh(t))
    sim.run(51.0)
    return OrderedDict([("pair-key frames from 50 s", pk_frames(sim, 50.0)),
                        ("PK3s O got (t, session at O, what O did)", took(A, "PK3")),
                        ("the current key at the end (O, R)", [keys(A), keys(B)])])


def check_ack_on_the_pick(r):
    f = [x[:4] for x in r["pair-key frames from 50 s"]]
    assert [x for x in f if x[2] == "PK3"][:1] == [[50.02, "R", "PK3", "S1"]], r
    assert [x[:2] for x in r["PK3s O got (t, session at O, what O did)"]][:1] == [[50.03, "S1"]], r
    assert [x for x in f if x[2] == "PK_ACK"][:1] == [[50.03, "O", "PK_ACK", "S2"]], r
    assert all(x[3] == "S2" for x in f if x[1] == "O" and x[0] > 50.02), r
    o, rr = r["the current key at the end (O, R)"]
    assert o is not None and o == rr, r


def further():
    a, b, c = pk3_on_the_pick(), pk2_not_on_previous(), ack_on_the_pick()
    check_pk3_on_the_pick(a)
    check_pk2_not_on_previous(b)
    check_ack_on_the_pick(c)
    return a, b, c


def set_n83():
    return OrderedDict([
        ("id", "N83"), ("what", "K5P draft 78: pair-key frames go on the current session, never on a previous one"),
        ("rows", "N83 (K5P draft 78, §8.4, §5)"), ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("result", n83()),
    ])


SETS = [("n83-pair-key-current-session", set_n83)]
