"""K5P draft 88, row N92: a joiner's suites (§4.9), on the clock.

V3's joiner and hub: the joiner J (V3's initiator, holding V3's join line) and the hub H (V3's responder, with V3's
invite), the reference's clocked machines (k5pref.clock). The joiner's proposed record lists both suites and the hub's
record lists both. Every packet takes 1 ms on the way (the row gives no path delay; this driver's is 1 ms each way). The
joiner starts its join at 0 s (it has J_HELLO to send and no session: a standing want, §9.1), and every datagram it
sends before 6 s is lost. At 10 s the joiner is given the hub's
record (its J_NONCE, control §9.2); before that it holds no record of the hub. Nothing is given to the joiner to send.
The run goes on to 140 s."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from . import suites as SU
from .handshake import join_keys
from .n86 import is_init, is_resp
from .responder import Invite

LAT = 0.001
UNTIL = 140.0


def sessions(m):
    return [[s.local_index.hex(), s.kind, s.suite, round(s.established_at, 3), s.erased]
            for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]


def run():
    sim = CK.Sim(latency=LAT)
    J, Hm = sim.A, sim.B
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    Hm.resp.is_hub = True
    Hm.resp.invites[invite_id] = Invite(invite_id, join_psk)
    J.join_code = F.join_code
    J.suites, J.peer_suites = (1, 2), None             # its proposed record lists both; no record of the hub yet
    Hm.suites, Hm.peer_suites = (1, 2), (1, 2)
    sim.lose = lambda t, frm, desc: frm == "A" and t < 6.0
    jitter = []
    orig_rand = J._rand

    def rand(label, n):
        out = orig_rand(label, n)
        if label == "jitter":
            jitter.append(out[0])
        return out
    J._rand = rand
    offers = OrderedDict()

    def nonce(t):
        J.peer_suites = (1, 2)
        J.log("t=%g" % t, "the hub's record is held (its J_NONCE): it lists suites %s" % SU.text(J.peer_suites))
        return []

    def offer(t):
        offers["%g s" % t] = J.offered_suite()
        return []
    def join(t):
        # the join starts: the joiner has its first control frame (J_HELLO, control §9.2) to send and no session, a
        # standing want (§9.1's Idle row), so a give-up is followed by the next attempt under the back-off
        J.want = True
        J.log("t=%g" % t, "the join starts: J_HELLO to send and no session; a standing want is set (§9.1)")
        return J.start_hs(t, "the join (N92): J_HELLO to send")
    sim.at(0.0, "A", join)
    sim.at(10.0, "A", nonce)
    for t in (0.0, 9.0, 10.0, UNTIL):
        sim.at(t, "A", offer)
    sim.run(UNTIL)

    def who(e):
        return "joiner" if e["from"] == "A" else "hub"
    return OrderedDict([
        ("path delay (s, each way)", LAT),
        ("the joiner's own list (its proposed record), and the hub's", [SU.text(J.suites), SU.text((1, 2))]),
        ("the suite the joiner offers (§4.1, §4.9), at", offers),
        ("INITs (t, from, what, suite, lost)", [[e["t"], who(e), e["what"], e["packet"][2], e["lost"]]
                                                for e in sim.trace if is_init(e["packet"])]),
        ("RESPs (t, from, what, suite, lost)", [[e["t"], who(e), e["what"], e["packet"][2], e["lost"]]
                                                for e in sim.trace if is_resp(e["packet"])]),
        ("the joiner's give-ups", [x for x in J.events if "given up" in x]),
        ("the back-off's random bytes at the joiner (each give-up's, in order)", jitter),
        ("the joiner's sessions (index, kind, suite, Established at, erased by the end)", sessions(J)),
        ("the hub's sessions (index, kind, suite, Established at, erased by the end)", sessions(Hm)),
        ("the joiner's lines", [x for x in J.events if any(w in x for w in (
            "Established", "given up", "back-off", "INIT", "REKEY", "record", "previous", "erased", "want", "join starts"))]),
        ("the hub's lines", [x for x in Hm.events if any(w in x for w in ("Established", "INIT", "REKEY"))]),
        ("the joiner's timers that fired (t, what)", [[t, w] for t, w in J.fired]),
        ("the hub's timers that fired (t, what)", [[t, w] for t, w in Hm.fired]),
    ])


def check(x):
    inits = x["INITs (t, from, what, suite, lost)"]
    assert not [i for i in inits if i[1] == "hub"], x                       # the hub never initiates on a join session
    j = [i for i in inits if i[1] == "joiner"]
    # 0 s, resent at 1 and 3 s (lost), given up at 5 s; the INIT after the back-off's first wait (1 s, byte 0x00)
    assert [i[0] for i in j] == [0.0, 1.0, 3.0, 6.0, 126.002], x
    assert [i[4] for i in j] == [True, True, True, False, False], x
    assert [i[3] for i in j] == [2, 2, 2, 2, 1], x                          # suite 2 until it holds the record; then 1
    assert x["the back-off's random bytes at the joiner (each give-up's, in order)"] == [0], x
    assert x["the suite the joiner offers (§4.1, §4.9), at"] == OrderedDict([("0 s", 2), ("9 s", 2), ("10 s", 1),
                                                                              ("140 s", 1)]), x
    js = x["the joiner's sessions (index, kind, suite, Established at, erased by the end)"]
    hs = x["the hub's sessions (index, kind, suite, Established at, erased by the end)"]
    assert [s[1:4] for s in js] == [["join", 2, 6.004], ["join", 1, 126.006]], x
    assert [s[1:3] for s in hs] == [["join", 2], ["join", 1]], x
    assert [f[0] for f in x["the joiner's timers that fired (t, what)"] if "REKEY_AFTER (hub session)" in f[1]] == [126.002], x
    assert not [f for f in x["the hub's timers that fired (t, what)"] if "REKEY" in f[1] or "DEAD_AFTER" in f[1]], x


def n92():
    x = run()
    check(x)
    j = [i for i in x["INITs (t, from, what, suite, lost)"] if i[1] == "joiner"]
    return OrderedDict([
        ("id", "N92"), ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "the joiner's INIT of 0 s, its resends and the INIT that follows the give-up are all in suite 2, "
                     "and the join session that one makes is in suite 2; the handshake the joiner starts for REKEY_AFTER "
                     "is in suite 1, and so is the join session it makes"),
        ("observed", "the joiner's INITs: %s; the first join session (Established at the joiner at 6.004 s) in suite 2; "
                     "at 10 s the joiner holds the hub's record and offers suite 1 from then; REKEY_AFTER at 126.002 s "
                     "(the keys of 6.002 s, 120 s old; nothing given to send), its INIT in suite 1, and the join session "
                     "it makes (Established at the joiner at 126.006 s) in suite 1" % "; ".join("%g s suite %d%s" % (i[0], i[3], " (lost)" if i[4] else "")
                                                                for i in j)),
        ("readings", ["the row gives no path delay: this driver's is 1 ms each way",
                      "K5P draft 89 (L425; K5net's ruling on CQ-88-1): a joiner's join session is a session with a hub "
                      "from its first one, so the joiner's handshake goes as soon as REKEY_AFTER has passed, with nothing "
                      "to send: when the join session of 6 s is 120 s old (L874), its age counting from its keys "
                      "(6.002 s, §5)",
                      "the hub's record given at 10 s is its list alone here: K5P reads nothing else of it",
                      "the join's start is the joiner having J_HELLO to send with no session, a standing want (§9.1): "
                      "the row's 'the INIT that follows the give-up' is that want's next attempt"]),
        ("cases", OrderedDict([("N92", x)])),
    ])


def set_n92():
    return OrderedDict([("what", "K5P draft 88: N92 (a joiner's suites, §4.9; clocked)"), ("vectors", [n92()])])


SETS = [("n92-joiner-suites", set_n92)]
