"""Paths draft 22's row PN54: a hint and the machine's own suspension (§9; K5P draft 75's N79), on pathsrest.Hint.

A member M holds a pair key and a hint for a member P that is not a hub (P's direct address 198.51.100.20:51820, lane 0,
Validated on a normal session), and the same for a hub H (198.18.0.10:5000), each hint written at 0 ms; M's normal session
with H, made at 0 ms, is its only session with H. At 300,000 ms
(the hints 5 minutes old) a notice against M comes into force at M; at 360,000 ms a reinstate ends it at M and M has a
packet for P (its INIT goes where §9 says); the handshake goes by the relayed path through H, and at 362,000 ms a direct
path to P's address is Validated on the normal session that follows."""

from collections import OrderedDict

from . import pathsrest as PR

P_ADDR = ("198.51.100.20", 51820)
H_ADDR = ("198.18.0.10", 5000)
RELAYED = "relayed via H"


def suspension_ends(t, sessions, hint, addr):
    """K5P §9.3 (L669) and §2: when the suspension ends at M, every session of M's with a hub, of any kind, is erased and M
    starts a handshake with it at once. Paths §1 (L42): the pair table goes with the last normal session, and §9 (L284):
    the hint is written again when the pair table is erased, with the address of the lane-0 path then Validated."""
    erased = list(sessions)
    del sessions[:]
    hint.emit(t, "the suspension ends at M: M's sessions with H erased (K5P §9.3): %s; M starts a handshake with H at once"
              % (", ".join(erased) or "none"))
    if any(s.startswith("normal") for s in erased) and not sessions:
        hint.emit(t, "the last normal session with H is erased: the pair table with H is erased (paths §1)")
        hint.state(t, addr, "Validated", "erased")
    return erased


def run():
    log_p, log_h = [], []
    hp, hh = PR.Hint(log_p), PR.Hint(log_h)
    keys = {"pair key with P": True, "pair key with H": True}
    hp.state(0, P_ADDR, "Probing", "Validated")
    hh.state(0, H_ADDR, "Probing", "Validated")
    with_h = ["normal session made at 0 ms"]                         # M's sessions with H
    hp.emit(300000, "a notice against M comes into force at M")
    keys["pair key with P"] = False                     # K5P draft 75, §2: erased with every member that is not a hub
    hp.self_suspended(300000, peer_is_hub=False)
    hh.self_suspended(300000, peer_is_hub=True)         # kept with the pair key the door uses
    after = OrderedDict([("pair keys (P, H)", [keys["pair key with P"], keys["pair key with H"]]),
                         ("hint for P", "%s:%d" % hp.addr if hp.addr else None),
                         ("hint for H", "%s:%d" % hh.addr if hh.addr else None),
                         ("M's sessions with H", list(with_h))])
    erased = suspension_ends(360000, with_h, hh, H_ADDR)
    hp.emit(360000, "a reinstate ends it at M; a packet for P")
    init = hp.init_to(360000, [RELAYED])
    hp.state(362000, P_ADDR, "Probing", "Validated")
    return OrderedDict([("after the step the suspension is in force at M (300,000 ms)", after),
                        ("at the reinstate (360,000 ms): M's sessions with H erased", erased),
                        ("M's sessions with H at the end", with_h),
                        ("the hint for H at the end", "%s:%d" % hh.addr if hh.addr else None),
                        ("M's INIT to P after the reinstate goes to", init),
                        ("hint writes for P (ms)", hp.writes), ("hint writes for H (ms)", hh.writes),
                        ("lines for P", log_p), ("lines for H", log_h)])


def pn54():
    r = run()
    a = r["after the step the suspension is in force at M (300,000 ms)"]
    assert a["pair keys (P, H)"] == [False, True], r
    assert a["hint for P"] is None and a["hint for H"] == "%s:%d" % H_ADDR, r
    assert a["M's sessions with H"] == ["normal session made at 0 ms"], r            # kept through the suspension
    assert r["at the reinstate (360,000 ms): M's sessions with H erased"] == ["normal session made at 0 ms"], r
    assert r["M's sessions with H at the end"] == [], r
    assert r["the hint for H at the end"] == "%s:%d" % H_ADDR, r                      # the same address, written again
    assert r["M's INIT to P after the reinstate goes to"] == [RELAYED], r
    assert r["hint writes for P (ms)"] == [0, 362000] and r["hint writes for H (ms)"] == [0, 360000], r
    return OrderedDict([
        ("record", "pn54-hint-own-suspension"),
        ("spec rows", ["PN54 (paths draft 22, §9: the hint is erased with the pair key a machine erases for its own "
                       "suspension; K5P draft 75, N79)"]),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "the hint for P is erased in the step the suspension is in force at M, with M's pair key with P; the "
                     "hint for H is kept, with the pair key with H. After the reinstate M's INIT to P goes on the relayed "
                     "path only, nothing to P's old address; a hint for P is written again when a direct path is "
                     "Validated on the normal session that follows"),
        ("readings", ["K5net's ruling on the k5-net replay (K5P §9.3 L669, paths §1 L42, §9 L284): at the reinstate M "
                      "erases every session with H, the last normal one among them, so the pair table with H is erased "
                      "and the hint for H is written again, with the same address",
                      "the hint for P is erased with the pair key with P at 300,000 ms; the pair table with P goes in "
                      "the same step, and no write is recorded for a hint erased in that step",
                      "the handshake M starts with H at 360,000 ms is not followed here: the row asks nothing of it"]),
        ("the run", r),
    ])


RECORDS = (pn54,)
