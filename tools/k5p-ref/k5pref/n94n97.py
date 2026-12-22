"""K5P draft 94's rows N94 to N97 (§5 KEEP_PREVIOUS and DEAD_AFTER), on the clock (k5pref.clock).

Two machines A and B (the reference's clocked machines) hold a pair key and no session, unless the row gives one. Every
packet takes the row's time on its way. A control frame given by hand is a GET_HELD (0x25) with an empty body, which the
K5P machines carry and do not read; it goes on the session K5P draft 76's §5 picks (the one that became Established
last). An IP packet given by hand is §10's, sealed on the current session (§5)."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from . import handgiven as HG
from . import vectors as V
from . import stated as ST
from .pairkey import pair_key_id
from .wire import T_INIT, T_DATA, rep

FRAME = 0x25


def world(lat, hubs=""):
    """A and B; hubs names which of them are hubs ("B": a hub and a member; "AB": two hubs)."""
    sim = CK.Sim(latency=lat)
    A, B = sim.A, sim.B
    I, R = V.identities()
    for m in (A, B):
        ro = V.roster_of(I, R)
        for ident, name in ((I, "A"), (R, "B")):
            if name in hubs:
                ro.entries[ident.peer_id].kind = "hub"
        m.resp.roster = ro
        m.resp.is_hub = m.name in hubs
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (A, B):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    return sim, A, B


def frame_at(sim, name, t, did):
    m = sim.m[name]

    def go(now):
        s = m.control_session()
        did.append([now, "%s is given a GET_HELD: it goes on %s" % (name, s.local_index.hex() if s else None)])
        return m.send_control([(FRAME, b"")], now)
    sim.at(t, name, go)


def ip_each_second(sim, name, first, last):
    m = sim.m[name]
    for k in range(first, last + 1):
        sim.at(float(k), name, lambda now, m=m: m.send_ip(now))


def observe(sim, A, B, did):
    def sessions(m):
        return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(s.established_at, 3),
                 None if getattr(s, "prev_at", None) is None else round(s.prev_at, 3), bool(getattr(s, "waits", False)),
                 None if getattr(s, "seen_newer", None) is None else round(s.seen_newer, 3), s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]

    def who_holds(e):
        """The session the packet is for, by its receiver index, at the receiving end."""
        dst = sim.m[e["to"]] if e["to"] in sim.m else None
        if dst is None or e["packet"][0] != T_DATA:
            return None
        return e["packet"][4:8].hex()

    def ends(m):
        return [[round(t, 3), w] for t, w in m.fired if "erased" in w or "DEAD_AFTER" in w or "starts no handshake" in w]
    sent = [[round(e["t"], 3), e["from"], e["what"], who_holds(e)] + (["dropped: " + e["dropped at the receiver"]]
                                                                       if "dropped at the receiver" in e else [])
            for e in sim.trace if not e["what"].startswith("IP packet")]
    ip = OrderedDict()
    for e in sim.trace:
        if e["what"].startswith("IP packet"):
            k = "%s on %s" % (e["from"], who_holds(e))
            r = ip.setdefault(k, OrderedDict([("first", round(e["t"], 3)), ("last", round(e["t"], 3)), ("sent", 0),
                                              ("dropped at the receiver", [])]))
            r["last"], r["sent"] = round(e["t"], 3), r["sent"] + 1
            if "dropped at the receiver" in e:
                r["dropped at the receiver"].append([round(e["t"], 3), e["dropped at the receiver"]])
    taken = lambda m: [[float(x.split()[0][2:]), x.split(" on ")[-1]] for x in m.events
                       if " got control frame 0x%02x on " % FRAME in x]
    lines = lambda m: [x for x in m.events if "draft 94" in x]
    hs_lines = lambda m: [[round(t, 3), w] for t, w in m.fired if "given up" in w or "REKEY_AFTER" in w]
    return OrderedDict([
        ("what happened", did),
        ("INITs (t, by)", [[round(e["t"], 3), e["from"]] for e in sim.trace if e["packet"][0] == T_INIT]),
        ("every packet but IP packets (t, from, what, the receiver's session index)", sent),
        ("IP packets, by sender and the receiver's session (first, last, how many, dropped)", ip),
        ("GET_HELD taken at A (t, on)", taken(A)), ("GET_HELD taken at B (t, on)", taken(B)),
        ("A's sessions (index, kind, role, Established at, previous from, waits, the peer's use of a newer one, erased "
         "by the end)", sessions(A)),
        ("B's sessions (index, kind, role, Established at, previous from, waits, the peer's use of a newer one, erased "
         "by the end)", sessions(B)),
        ("A's ends and DEAD_AFTER (t, what)", ends(A)), ("B's ends and DEAD_AFTER (t, what)", ends(B)),
        ("A's draft 94 lines", lines(A)), ("B's draft 94 lines", lines(B)),
        ("A's renewals and give-ups (t, what)", hs_lines(A)), ("B's renewals and give-ups (t, what)", hs_lines(B)),
    ])


# ---------------------------------------------------------------------------------------------------------- N94

N94_FRAMES = (1.0, 60.0, 100.0)
N94_UNTIL = 115.0


def n94_run():
    sim, A, B = world(0.01)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N94)"))
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N94)"))
    for t in N94_FRAMES:
        frame_at(sim, "A", t, did)
        frame_at(sim, "B", t, did)
    sim.run(N94_UNTIL)
    return observe(sim, A, B, did)


def n94_hand():
    return [HG.given(t, x, FRAME, b"", "the session K5P draft 76's §5 picks", case="N94") for t in N94_FRAMES
            for x in ("A", "B")]


# ---------------------------------------------------------------------------------------------------------- N95

N95_UNTIL = 170.0


def n95_run(case):
    sim, A, B = world(0.001)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N95)"))
    if case == "a":
        ip_each_second(sim, "A", 1, int(N95_UNTIL))
        ip_each_second(sim, "B", 1, int(N95_UNTIL))
    else:
        # the authors' ruling; (c) is (b) with B's renewal by hand: A sends nothing past 120 s of age until 140 s, keepalives included, so B renews
        ip_each_second(sim, "A", 1, 119)
        ip_each_second(sim, "A", 140, int(N95_UNTIL))
        if case == "b":
            ip_each_second(sim, "B", 136, int(N95_UNTIL))
        else:
            # K5P draft 97: as (b), but B starts the renewal by hand at 136 s (§10), so no packet of B's goes on S1
            sim.at(136.0, "B", lambda t: B.start_hs(t, "by hand (N95 (c))"))
            ip_each_second(sim, "B", 137, int(N95_UNTIL))
    sim.run(N95_UNTIL)
    return observe(sim, A, B, did)


# ---------------------------------------------------------------------------------------------------------- N96

N96_UNTIL = 160.0


def n96_run():
    sim, A, B = world(0.001)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N96)"))
    ip_each_second(sim, "A", 1, int(N96_UNTIL))
    ip_each_second(sim, "B", 1, int(N96_UNTIL))
    lost = []

    def lose(t, frm, desc):
        # a one-way outage, every datagram B sends in the 5 s after A's CONF of the new
        # session (A's renewal at REKEY_AFTER)
        first = next((e["t"] for e in sim.trace if e["from"] == "A" and e["what"].startswith("CONF") and e["t"] > 100),
                     None)
        if frm == "B" and first is not None and first <= t < first + CK.ACK_WAIT:
            lost.append(round(t, 3))
            return True
        return False
    sim.lose = lose
    sim.run(N96_UNTIL)
    out = observe(sim, A, B, did)
    out["B's datagrams lost (t)"] = lost
    return out


# ---------------------------------------------------------------------------------------------------------- N97

N97_SILENT_FROM = 10.0
N97_FRAME = 20.0
N97_UNTIL = 185.0


def n97_run(hubs):
    """A is M (a member), or H2 (a hub) in the second run; B is H. A initiates the session at 0 s."""
    sim, A, B = world(0.001, hubs=hubs)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N97)"))
    frame_at(sim, "B", N97_FRAME, did)
    sim.lose = lambda t, frm, desc: frm == "A" and t >= N97_SILENT_FROM
    sim.run(N97_UNTIL)
    return observe(sim, A, B, did)


# ---------------------------------------------------------------------------------------------------------- checks

A_S = "A's sessions (index, kind, role, Established at, previous from, waits, the peer's use of a newer one, erased by the end)"
B_S = "B's sessions (index, kind, role, Established at, previous from, waits, the peer's use of a newer one, erased by the end)"
SENT = "every packet but IP packets (t, from, what, the receiver's session index)"


def sent_by(x, who, what):
    return [e[0] for e in x[SENT] if e[1] == who and e[2].startswith(what)]


def check_n94(x):
    assert x["INITs (t, by)"] == [[0.0, "A"], [0.0, "B"]], x
    for me, peer in (("A", "B"), ("B", "A")):
        ss = x[A_S if me == "A" else B_S]
        assert [s[1:7] for s in ss] == [["normal", "r", 0.03, 0.04, True, None], ["normal", "i", 0.04, None, False, None]], x
        assert [s[7] for s in ss] == [False, False], x
        # every frame of the peer's is taken on the peer's session (previous here), at 1.01, 60.01 and 100.01 s
        assert x["GET_HELD taken at %s (t, on)" % me] == [[t + 0.01, ss[0][0]] for t in N94_FRAMES], x
        # answered with KEEPALIVE_AFTER's empty packet 10 s later, on the session the frame came on
        assert sent_by(x, me, "keepalive") == [round(t + 10.01, 3) for t in N94_FRAMES], x
        assert x["%s's ends and DEAD_AFTER (t, what)" % me] == [], x


def check_n95a(x):
    assert x["INITs (t, by)"] == [[0.0, "A"], [121.0, "A"]], x                 # A's renewal at its send of 121 s
    for ss in (x[A_S], x[B_S]):
        assert [s[5] for s in ss] == [False, False] and [s[7] for s in ss] == [True, False], x     # nothing waits
    # each end erases S1 10 s after the last packet on it, the peer's keepalive of 131.001 s (KEEPALIVE_AFTER applies to
    # a previous session too)
    assert x["A's ends and DEAD_AFTER (t, what)"] == [[141.002, "KEEP_PREVIOUS ended: session %s erased" % x[A_S][0][0]]], x
    assert x["B's ends and DEAD_AFTER (t, what)"] == [[141.002, "KEEP_PREVIOUS ended: session %s erased" % x[B_S][0][0]]], x


def check_n97(a, b):
    h = a["B's ends and DEAD_AFTER (t, what)"]
    assert [t for t, w in h if "DEAD_AFTER" in w] == [35.0], a
    assert [t for t, w in h if "starts no handshake" in w] == [35.0], a
    assert [w for t, w in h if "REJECT_AFTER" in w] and [t for t, w in h if "REJECT_AFTER" in w] == [180.003], a
    assert [t for t, w in a["INITs (t, by)"] if w == "B"] == [], a             # H starts none toward M, then or later
    assert a[B_S][0][2] == "r" and a[B_S][0][3] == 0.003, a
    hb = b["B's ends and DEAD_AFTER (t, what)"]
    assert [t for t, w in hb if "DEAD_AFTER" in w][:1] == [35.0] and not [w for t, w in hb if "starts no handshake" in w], b
    assert [t for t, w in b["INITs (t, by)"] if w == "B"][:1] == [35.0], b     # H starts one toward H2 at 35 s


def check_n95b(x):
    assert x["INITs (t, by)"] == [[0.0, "A"], [136.0, "B"]], x                 # B renews, at its send of 136 s
    a, b = x[A_S], x[B_S]
    # at B, S1 (the peer's) is replaced by B's own S2: it waits until A's IP packet of 140 s on S2
    assert b[0][1:8] == ["normal", "r", 0.003, 136.004, True, 140.001, True] and b[1][2] == "i", x
    # at A, S1 is A's own, replaced by the peer's: no wait
    assert a[0][1:8] == ["normal", "i", 0.004, 136.003, False, None, True] and a[1][2] == "r", x
    # A ends S1 10 s after it became previous there (B's packet of 136 s on S1 came before); B 10 s after the last packet
    # on S1 itself, A's keepalive of 146.001 s (later than A's packet of 140 s on S2)
    assert x["A's ends and DEAD_AFTER (t, what)"] == [[146.003, "KEEP_PREVIOUS ended: session %s erased" % a[0][0]]], x
    assert x["B's ends and DEAD_AFTER (t, what)"] == [[156.002, "KEEP_PREVIOUS ended: session %s erased" % b[0][0]]], x
    assert [e[0] for e in x[SENT] if e[1] == "A" and e[2] == "keepalive" and e[3] == b[0][0]][-1:] == [146.001], x


def check_n95c(x):
    assert x["INITs (t, by)"] == [[0.0, "A"], [136.0, "B"]], x
    a, b = x[A_S], x[B_S]
    assert b[0][1:8] == ["normal", "r", 0.003, 136.004, True, 140.001, True] and b[1][2] == "i", x
    assert a[0][1:8] == ["normal", "i", 0.004, 136.003, False, None, True] and a[1][2] == "r", x
    # no packet of B's on S1 after 136 s, so no keepalive of A's there: B ends S1 10 s after A's packet of 140 s on S2
    assert x["A's ends and DEAD_AFTER (t, what)"] == [[146.003, "KEEP_PREVIOUS ended: session %s erased" % a[0][0]]], x
    assert x["B's ends and DEAD_AFTER (t, what)"] == [[150.001, "KEEP_PREVIOUS ended: session %s erased" % b[0][0]]], x


def check_n96(x):
    a, b = x[A_S], x[B_S]
    assert x["INITs (t, by)"] == [[0.0, "A"], [121.0, "A"], [128.0, "A"]], x
    # A's renewal at its packet of 121 s; AwaitAck's 5 s end at 126.002 s, and the renewal is tried again at 128 s
    g = x["A's renewals and give-ups (t, what)"]
    assert [t for t, w in g if "given up" in w] == [126.002], x
    assert [t for t, w in g if "REKEY_AFTER" in w] == [121.0, 128.0], x
    # B holds S2 from A's CONF and sends on it; A never holds it (AwaitAck ends at 126.002 s) and goes on with S1
    assert [s[1:4] for s in b] == [["normal", "r", 0.003], ["normal", "r", 121.003], ["normal", "r", 128.003]], x
    assert [s[1:4] for s in a] == [["normal", "i", 0.004], ["normal", "i", 128.004]], x
    ip = x["IP packets, by sender and the receiver's session (first, last, how many, dropped)"]
    s2 = next(v for k, v in ip.items() if k.startswith("B on ") and v["first"] == 122.0)
    assert [d[0] for d in s2["dropped at the receiver"]] == [127.0, 128.0], x                  # after the outage
    assert all(d[1].startswith("4.5/no-session") for d in s2["dropped at the receiver"]), x
    assert all(not v["dropped at the receiver"] for k, v in ip.items() if v is not s2), x
    # A's packets on S1 are accepted at B throughout, to 128 s; nothing waits anywhere
    assert [s[5] for s in a + b] == [False] * 5, x
    # A's REKEY_AFTER handshake, given up at the end of AwaitAck, is tried again under the back-off at A's next send
    # (128 s): it makes S3, and the pair sends on it from 129 s; B's DEAD_AFTER (due at 137 s) never fires
    assert not [w for t, w in x["B's ends and DEAD_AFTER (t, what)"] if "DEAD_AFTER" in w], x
    assert [t for t, w in x["B's ends and DEAD_AFTER (t, what)"]] == [138.001, 138.003], x


# ---------------------------------------------------------------------------------------------------------- records

def n94():
    x = n94_run()
    check_n94(x)
    return OrderedDict([
        ("id", "N94"), ("rows", "N94 (K5P draft 94; §5 simultaneous initiation, KEEP_PREVIOUS)"),
        ("input", "on the clock, every packet 10 ms on its way. A and B hold a pair key and no session. Each starts a "
                  "handshake by hand at 0 s and is given one control frame to send the other at 1 s, 60 s and 100 s, "
                  "and nothing else. Run to 115 s"),
        (HG.KEY, n94_hand()),
        ("required", "both handshakes complete; at each end the peer's session is Established first (its CONF) and "
                     "the end's own after it (its ACK), so each end's own is current and the peer's previous; every "
                     "frame goes on its sender's own session and is delivered, at 1 s, 60 s and 100 s, each answered "
                     "with the empty packet of KEEPALIVE_AFTER 10 s later on the session it came on; no DEAD_AFTER "
                     "fires and no handshake starts after 0 s"),
        ("observed", x)])


def n95():
    a, b, c = n95_run("a"), n95_run("b"), n95_run("c")
    check_n95a(a)
    check_n95b(b)
    check_n95c(c)
    return OrderedDict([
        ("id", "N95"), ("rows", "N95 (K5P drafts 94, 95 and 97; §5 KEEP_PREVIOUS: an ordinary rekey)"),
        ("input", "on the clock, every packet 1 ms on its way. A and B hold a pair key; A starts a handshake by hand "
                  "at 0 s (S1). (a) each is given an IP packet each second from 1 s; A renews by REKEY_AFTER. (b) A "
                  "is given one each second from 1 s to 119 s and again from 140 s; B one each second from 136 s, and "
                  "nothing before; B renews by REKEY_AFTER (the responder's: A sends nothing past 120 s of age before "
                  "140 s, keepalives included; K5net's ruling, Q-N95-1). (c) as (b), but B starts the renewal by hand at "
                  "136 s and is given IP packets each second from 137 s (K5P draft 97). Run to 170 s"),
        ("required", "(a) no end waits: each ends S1 10 s after the later of the last packet on it and its becoming "
                     "previous there. (b) B renews at 136 s; at B, S1 waits until A's packet of 140 s on S2, and B "
                     "ends it 10 s after the latest of that packet, the last packet on S1 and its becoming previous; A "
                     "ends it 10 s after the later of the last packet on it and its becoming previous there; neither "
                     "end's REJECT_AFTER is reached. (c) B ends S1 at 150.001 s, A at 146.003 s"),
        ("(a)", a), ("(b)", b), ("(c)", c)])


def n96():
    x = n96_run()
    check_n96(x)
    return OrderedDict([
        ("id", "N96"), ("rows", "N96 (K5P drafts 94 and 95; §5, §9.1: nothing from the responder for the whole of AwaitAck, a "
                                  "stated limit)"),
        ("input", "on the clock, every packet 1 ms on its way. A and B hold a pair key; A starts a handshake by hand "
                  "at 0 s (S1); each is given an IP packet each second from 1 s; A renews by REKEY_AFTER (S2), and "
                  "every datagram B sends in the 5 s after A's CONF of S2 is lost, and nothing else (a one-way "
                  "outage; K5net's ruling, Q-N96-1). Run to 160 s"),
        ("required", "B holds S2 from A's CONF and sends on it; A hears nothing on it, gives it up 5 s after its "
                     "CONF and goes on with S1, whose packets B accepts throughout; B's packets on S2 reach no session "
                     "at A once the 5 s are over. K5P draft 95's row has the pair restored by B's DEAD_AFTER (15 s "
                     "after B's first packet on S2); under §5's REKEY_AFTER (L425, 'tried again under the back-off "
                     "after a give-up') A's renewal is tried again first, at A's next send once the back-off allows, "
                     "and that handshake restores it: so the record has it"),
        ("observed", x)])


def n97():
    a, b = n97_run("B"), n97_run("AB")
    check_n97(a, b)
    return OrderedDict([
        ("id", "N97"), ("rows", "N97 (K5P drafts 94 and 97; §5 DEAD_AFTER at a hub: no handshake, and the run is over)"),
        ("input", "on the clock, every packet 1 ms on its way. A hub H (B) and a member M (A) hold a pair key; M "
                  "starts a handshake by hand at 0 s. From 10 s nothing M sends arrives; M is given nothing to send; "
                  "H is given a control frame at 20 s. A second run: a second hub H2 in M's place. Run to 185 s"),
        (HG.KEY, [HG.given(N97_FRAME, "B (H)", FRAME, b"", "the session K5P draft 76's §5 picks", case=c)
                  for c in ("(a)", "(b)")]),
        ("required", "(a) H's session is dead at 35 s and H starts no handshake, then or later; it keeps the session "
                     "to its REJECT_AFTER. (b) H starts a handshake with H2 at 35 s"),
        ("(a) H and a member M", a), ("(b) H and a hub H2", b)])


def set_n94_n97():
    return OrderedDict([("what", "K5P drafts 94 to 97: N94 (two handshakes that cross, then sparse traffic), N95 (an ordinary "
                                 "rekey), N96 (nothing from the responder for the whole of AwaitAck, a stated limit) and N97 (a hub's "
                                 "DEAD_AFTER toward a member); clocked"),
                        ("vectors", [n94(), n95(), n96(), n97()])])


SETS = [("n94-n97-keep-previous", set_n94_n97)]


def main(out_dir):
    rec = set_n94_n97()
    with open(os.path.join(out_dir, "n94-n97-keep-previous.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
