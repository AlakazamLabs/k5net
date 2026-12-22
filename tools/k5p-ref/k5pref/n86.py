"""K5P draft 83, row N86: DEAD_AFTER and a control-only session the peer's handshake gave (§5, §9.1), on the clock.

Two members A and B (the reference's clocked machines, k5pref.clock) hold a pair key and a normal session A initiated,
made at 0 s. Every packet takes 1 ms on the way (the row gives no path delay; this driver's is 1 ms each way). At 5 s
A's own lease for B goes out: A's answer admit(B) becomes control-only (K5P §2, §9.3); B's lease for A holds. At 6 s A
sends B a HEAD on that session. Nothing B sends from 6 s until 21 s arrives (the empty packet it owes at 16 s is lost),
and nothing A sends from 21 s until 25 s arrives. (a) Nothing else is done by hand. (b) At 26.2 s B starts a handshake
with A, and it completes. Each runs to 60 s."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from .wire import rep
from . import handgiven as HG
from . import scenarios as SC
from . import vectors as V
from .n80n81 import head_body
from .n69n70 import keyed_sim
from .wire import T_INIT, T_RESP, T_FRAG

LAT = 0.001
UNTIL = 60.0


def is_init(pkt):
    return pkt[0] == T_INIT or (pkt[0] == T_FRAG and pkt[2] == T_INIT)


def is_resp(pkt):
    return pkt[0] == T_RESP or (pkt[0] == T_FRAG and pkt[2] == T_RESP)


def run(b_at=None):
    sim, A, B, I = keyed_sim(latency=LAT)
    _I, R = V.identities()
    sim.lose = lambda t, frm, desc: (frm == "B" and 6.0 <= t < 21.0) or (frm == "A" and 21.0 <= t < 25.0)
    jitter = []
    orig_rand = A._rand

    def rand(label, n):
        out = orig_rand(label, n)
        if label == "jitter":
            jitter.append(out[0])
        return out
    A._rand = rand
    kinds = OrderedDict()

    def snap(name):
        def f(t):
            kinds["%s (%g s)" % (name, t)] = OrderedDict([
                ("A", sessions(A, live=True)), ("A's current", idx(A.current)),
                ("B", sessions(B, live=True)), ("B's current", idx(B.current))])
            return []
        return f

    def lease_out(t):
        A.resp.roster.entries[R.peer_id].admit_answer = "control-only"
        return A.admit_changed("control-only", t)

    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N86)"))
    sim.at(5.0, "A", lease_out)
    sim.at(6.0, "A", lambda t: A.send_control([(SC.HEAD, head_body())], t))
    if b_at is not None:
        sim.at(b_at, "B", lambda t: B.start_hs(t, "by hand (N86)"))
    for t in (1.0, 26.1, 26.5, 28.0, UNTIL):
        sim.at(t, "A", snap("sessions"))
    sim.run(UNTIL)

    def who(e):
        return "A" if e["from"] == "A" else "B"
    return OrderedDict([
        ("path delay (s, each way)", LAT),
        ("INITs (t, from, what, lost)", [[e["t"], who(e), e["what"], e["lost"]] for e in sim.trace if is_init(e["packet"])]),
        ("RESPs (t, from, what, lost)", [[e["t"], who(e), e["what"], e["lost"]] for e in sim.trace if is_resp(e["packet"])]),
        ("what A sent (t, what, lost)", [[e["t"], e["what"], e["lost"]] for e in sim.trace if e["from"] == "A"]),
        ("A's give-ups", [x for x in A.events if "given up" in x]),
        ("the back-off's random bytes at A (each give-up's, in order)", jitter),
        ("the sessions each end holds (index, kind, Established at)", kinds),
        ("A's sessions at the end (index, kind, Established at, erased, role)", sessions(A)),
        ("B's sessions at the end (index, kind, Established at, erased, role)", sessions(B)),
        ("A's lines", [x for x in A.events if any(w in x for w in (
            "Established", "DEAD_AFTER", "given up", "back-off", "INIT", "control-only", "erased", "owes"))]),
        ("B's lines", [x for x in B.events if any(w in x for w in ("Established", "DEAD_AFTER", "INIT", "got INIT"))]),
    ])


def idx(s):
    return s.local_index.hex() if s is not None and not s.erased else None


def sessions(m, live=False):
    return [[s.local_index.hex(), s.kind, round(s.established_at, 3)] + ([] if live else [s.erased, getattr(s, "role", None)])
            for s in sorted(m.sessions.values(), key=lambda s: s.est_order)
            if s.established_at is not None and not (live and s.erased)]


def common(x):
    inits = x["INITs (t, from, what, lost)"]
    a_inits = [i for i in inits if i[1] == "A"]
    # at 21 s DEAD_AFTER has A send an INIT, resent at 22 s and 24 s (all lost), given up at 26 s
    assert [[i[0], i[3]] for i in a_inits[:4]] == [[0.0, False], [21.0, True], [22.0, True], [24.0, True]], x
    assert [g.split()[0] for g in x["A's give-ups"]] == ["t=26"], x
    assert [l.split()[0] for l in x["A's lines"] if "DEAD_AFTER on" in l] == ["t=21"], x
    # A's session of 0 s is its current session, and dead, throughout
    s0 = x["A's sessions at the end (index, kind, Established at, erased, role)"][0]
    assert s0[1] == "normal" and s0[2] == 0.004 and s0[3] is False, x
    assert all(v["A's current"] == s0[0] for v in x["the sessions each end holds (index, kind, Established at)"].values()), x
    return a_inits


def check_a(x):
    a_inits = common(x)
    assert len(a_inits) == 5 and a_inits[4][3] is False, x                 # one more, and no other
    b_ = x["the back-off's random bytes at A (each give-up's, in order)"]
    assert len(b_) == 1, x
    due = 27.0 + (1000 * b_[0] // 1020) / 1000.0                          # §9.1: floor(w * b / 1020) ms, w = 1000 ms
    assert 27.0 <= due <= 27.25 and a_inits[4][0] == round(due, 3), x
    assert [r[0] for r in x["RESPs (t, from, what, lost)"] if r[1] == "B"] == [0.001, round(due + 0.001, 3)], x
    a_end = x["A's sessions at the end (index, kind, Established at, erased, role)"]
    b_end = x["B's sessions at the end (index, kind, Established at, erased, role)"]
    assert [r[1:3] for r in a_end[1:]] == [["control-only", round(due + 0.004, 3)]], x     # control-only at A
    assert [r[1] for r in b_end if r[2] > 1.0] == ["normal"], x                             # normal at B
    assert not [i for i in x["INITs (t, from, what, lost)"] if i[1] == "B"], x


def check_b(x):
    a_inits = common(x)
    b_inits = [i for i in x["INITs (t, from, what, lost)"] if i[1] == "B"]
    assert [i[0] for i in b_inits] == [26.2], x
    a_end = x["A's sessions at the end (index, kind, Established at, erased, role)"]
    given = [r for r in a_end if r[4] == "r" and r[2] > 1.0]
    own = [r for r in a_end if r[4] == "i" and r[2] > 1.0]
    # B's handshake gives A a control-only session; A's owed INIT goes in that instant, not at 27 s
    assert len(given) == 1 and given[0][1] == "control-only", x
    assert len(a_inits) == 5 and a_inits[4][0] == given[0][2] and a_inits[4][3] is False, x
    assert any(l.startswith("t=%g " % given[0][2]) and "due now" in l for l in x["A's lines"]), x
    # it is answered; A's own control-only session takes the place of the one B's handshake gave; no other handshake
    assert len(own) == 1 and own[0][1] == "control-only" and own[0][3] is False and given[0][3] is True, x
    end = x["the sessions each end holds (index, kind, Established at)"]["sessions (60 s)"]["A"]
    assert [e[0] for e in end] == [a_end[0][0], own[0][0]], x


def n86():
    a, b = run(), run(b_at=26.2)
    check_a(a)
    check_b(b)
    return OrderedDict([("id", "N86"), ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                        (HG.KEY, [HG.given(6.0, "A", SC.HEAD, head_body(), "the session K5P draft 76's §5 picks", case=c)
                                  for c in ("(a)", "(b)")]),
                        ("required", "in both: at 21 s DEAD_AFTER has A send an INIT; it is resent at 22 s and 24 s and "
                                     "given up at 26 s. (a) A's next INIT after the back-off's first wait, in [27, 27.25] "
                                     "s (here 27 s + floor(1000 b / 1020) ms, b the random byte recorded); answered; the "
                                     "session control-only at A, normal at B; no other handshake. (b) B's handshake gives "
                                     "A a control-only session, which ends no run: A's INIT goes in the instant that "
                                     "session is Established at A (the back-off starts from nothing); answered; A's own "
                                     "control-only session takes the place of the one B's gave; no other handshake. In "
                                     "both A's session of 0 s is current and dead throughout"),
                        ("(a)", a), ("(b) B starts a handshake at 26.2 s", b)])


def set_n86():
    return OrderedDict([("what", "K5P draft 83: N86 (DEAD_AFTER and a control-only session the peer's handshake gave; "
                                 "clocked)"), ("vectors", [n86()])])


SETS = [("n86-peer-control-only", set_n86)]


def main(out_dir):
    rec = n86()
    with open(os.path.join(out_dir, "n86-peer-control-only.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
