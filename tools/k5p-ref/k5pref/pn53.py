"""Paths draft 20's row PN53: a hint and a suspension (§9), on pathsrest.Hint.

A member (not a hub) holds a hint for peer B, written 5 minutes before (B's direct address 198.51.100.20:51820, lane 0,
Validated on a normal session), and a pair key with B. At t = 300,000 ms a notice against B takes effect at the member;
at 360,000 ms a reinstate ends it and the member has a packet for B (its INIT goes where §9 says); the handshake goes by
the relayed path through hub H, and at 362,000 ms a direct path to B's address is Validated on the normal session that
follows. A second run in which no hub is reachable when the suspension ends."""

from collections import OrderedDict

from . import pathsrest as PR

B_ADDR = ("198.51.100.20", 51820)
RELAYED = "relayed via H"


def run(hub_reachable):
    log = []
    h = PR.Hint(log)
    keys = {"pair key with B": True}
    h.state(0, B_ADDR, "Probing", "Validated")                       # written 5 minutes before the suspension
    before = h.use(300000 - 1, True)
    h.emit(300000, "a notice against B takes effect at the member")
    keys["pair key with B"] = False                                  # K5P §2: erased at a machine that is not a hub
    h.peer_suspended(300000, at_hub=False)
    after_step = h.addr                                              # read in the suspension's step, before 360,000 ms
    h.emit(360000, "a reinstate ends it; a packet for B")
    init = h.init_to(360000, [RELAYED] if hub_reachable else [])
    if hub_reachable:
        h.state(362000, B_ADDR, "Probing", "Validated")
    return OrderedDict([("the hint usable just before the suspension", before),
                        ("the pair key at the end of the suspension's step", keys["pair key with B"]),
                        ("the hint after the suspension's step", after_step),
                        ("the INIT after the reinstate goes to", init), ("the hint at the run's end", h.addr),
                        ("hint writes (ms)", h.writes), ("lines", log)])


def pn53():
    a, b = run(True), run(False)
    assert a["the hint usable just before the suspension"], a
    assert a["the INIT after the reinstate goes to"] == [RELAYED], a
    assert a["hint writes (ms)"] == [0, 362000], a
    assert b["the INIT after the reinstate goes to"] == [], b
    # the hint is gone in the suspension's step, in both runs; at the end only the run with a hub holds one again
    assert a["the hint after the suspension's step"] is None and b["the hint after the suspension's step"] is None, (a, b)
    assert a["the hint at the run's end"] == B_ADDR and b["the hint at the run's end"] is None, (a, b)
    assert "HINT ERASED" in " ".join(a["lines"]) and "HINT ERASED" in " ".join(b["lines"]), (a, b)
    return OrderedDict([
        ("record", "pn53-hint-suspension"),
        ("spec rows", ["PN53 (paths draft 20, §9: the hint is erased with the pair key at a suspension)"]),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "the hint is erased in the step the suspension takes effect, with the pair key; after the reinstate "
                     "the INIT goes on the relayed path only, nothing to the old address; a hint is written again when a "
                     "direct path is Validated on the normal session that follows. Second run: no INIT anywhere"),
        ("a hub reachable", a), ("no hub reachable", b),
    ])


RECORDS = (pn53,)
