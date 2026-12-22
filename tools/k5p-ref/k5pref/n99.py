"""K5P draft 100's row N99 (§5 KEEP_PREVIOUS: what the peer sends on the newer session in the crossing is no sight of
it there), on the clock (k5pref.clock), with N94's world (n94n97.world, frame_at, observe).

A and B hold a pair key. (a) No session; every packet 10 ms on its way. Each starts a handshake by hand at 0 s, as in
N94, and is given one control frame to send the other at 30 ms (when the one session it holds is the peer's,
Established there in that instant) and one more at 20 s; nothing else. Run to 40 s. (b) Every packet 1 ms on its way.
A starts a handshake by hand at 0 s (S1); B starts one by hand at 1 s (S2). A is given an IP packet for B at 2 s and one
at 6 s. Run to 20 s."""

from collections import OrderedDict

from . import handgiven as HG
from . import n94n97 as N


def run_a():
    sim, A, B = N.world(0.01)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N99 (a))"))
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N99 (a))"))
    for t in (0.03, 20.0):
        N.frame_at(sim, "A", t, did)
        N.frame_at(sim, "B", t, did)
    sim.run(40.0)
    return N.observe(sim, A, B, did)


def run_b():
    sim, A, B = N.world(0.001)
    did = []
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N99 (b)): S1"))
    sim.at(1.0, "B", lambda t: B.start_hs(t, "by hand (N99 (b)): S2"))
    for t in (2.0, 6.0):
        sim.at(t, "A", lambda now: (did.append([now, "A is given an IP packet for B"]), A.send_ip(now))[1])
    sim.run(20.0)
    return N.observe(sim, A, B, did)


def erased(x, who):
    return [e for e in x["%s's ends and DEAD_AFTER (t, what)" % who] if "erased" in e[1]]


def check_a(x):
    # the frames of 30 ms reach the peer at 40 ms on the session it holds; they count for nothing: no limit
    assert x["GET_HELD taken at A (t, on)"][:1] and x["GET_HELD taken at A (t, on)"][0][0] == 0.04, x
    assert x["GET_HELD taken at B (t, on)"][0][0] == 0.04, x
    assert [g[0] for g in x["GET_HELD taken at A (t, on)"]] == [0.04, 20.01], x
    assert [g[0] for g in x["GET_HELD taken at B (t, on)"]] == [0.04, 20.01], x
    assert not erased(x, "A") and not erased(x, "B"), x                 # the peer's session is kept: no limit
    assert not [e for who in "AB" for e in x["%s's ends and DEAD_AFTER (t, what)" % who] if "DEAD_AFTER" in e[1]], x
    assert [i[0] for i in x["INITs (t, by)"]] == [0.0, 0.0], x          # no handshake after 0 s


def check_b(x):
    eb, ea = erased(x, "B"), erased(x, "A")
    assert [e[0] for e in eb] == [16.001], eb       # B ends S1 10 s after A's packet of 6 s (the one of 2 s: too soon)
    assert [e[0] for e in ea] == [11.003], ea       # A ends S1, its own, 10 s after the peer's replaced it


REQUIRED = ("(a) each frame of 30 ms goes on the session the peer initiated and reaches the peer at 40 ms, behind the ACK "
            "that makes that session, the receiver's own, Established and current there; the packet does not count, and "
            "the peer's session has no limit. Each end answers that frame with the empty packet of KEEPALIVE_AFTER at "
            "10.04 s, on its own session; it reaches the peer at 10.05 s on a session the peer still holds, and is "
            "accepted. Each frame of 20 s goes on its sender's own session and is delivered at 20.01 s; the receiver "
            "answers it with an empty packet at 30.01 s on the session it came on. No DEAD_AFTER fires and no handshake "
            "starts in the row's 40 s. (b) at B S1 became Established at 0.003 s and is replaced by B's own S2 at 1.004 s: "
            "it waits. A's packet of 2 s reaches B at 2.001 s, when S1 is 1.998 s old there: it does not count. A's packet "
            "of 6 s reaches B at 6.001 s and counts: B ends S1 at 16.001 s. At A S1 is A's own, replaced by the peer's at "
            "1.003 s: A ends it at 11.003 s")


def n99():
    a, b = run_a(), run_b()
    check_a(a)
    check_b(b)
    return OrderedDict([
        ("id", "N99"), ("rows", "N99 (K5P draft 100; §5 KEEP_PREVIOUS: the 5 s before a newer session's packet counts)"),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        (HG.KEY, [HG.given(t, x, N.FRAME, b"", "the session K5P draft 76's §5 picks", case="N99 (a)")
                  for t in (0.03, 20.0) for x in ("A", "B")]),
        ("required", REQUIRED),
        ("readings", ["a control frame given by hand is N94's (a GET_HELD with an empty body, carried and not read); an "
                      "IP packet is §10's, sealed on the sender's current session (§5)",
                      "the observations are N94's: every packet but IP packets, the sessions at each end, and each end's "
                      "erasures and DEAD_AFTER"]),
        ("(a)", a), ("(b)", b)])


def set_n99():
    return OrderedDict([("what", "K5P draft 100: N99 (a non-empty packet on a newer session counts for a waiting previous "
                                 "session only 5 s or more after that one became Established); clocked"),
                        ("vectors", [n99()])])


SETS = [("n99-five-seconds", set_n99)]
