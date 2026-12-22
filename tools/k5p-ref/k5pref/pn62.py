"""Paths draft 31's row PN62: the first measurement on a path that is Validated again, and a relayed path's ceiling
(§6, §8; Relay §5), on the clock of §4 to §6 (k5pref.pathsclock) with §8's sizes (k5pref.pathsrest.Pmtu).

M's one path to P is the relayed path through H, with the hub's figure 1232; the pair has traffic. Its round trip is
2 ms. The path has been in Probing since 0 s and nothing on it is answered until 19.998 s; its schedule's request of
19.998 s is answered at T = 20 s. The network on that path would carry 1472 bytes. Run to 26 s."""

from collections import OrderedDict

from . import pathsclock as PC
from . import pathsrest as PR

T = 20000
HUB_FIGURE = 1232
REQ_K5P = 80                    # §2: a request of the smallest size, as a K5P packet
UNTIL = 26000


class World(PC.Sim):
    """pathsclock's machine for M's one path, with each request's K5P size: the schedule's requests are of the smallest
    size (§3); a measurement on the path in use is at the path's size (§6, §8)."""

    def __init__(self, ceiling=HUB_FIGURE):
        super().__init__()
        self.sizes = []
        self.pmtu = PR.Pmtu(self.log, lambda t: 1472, start=HUB_FIGURE, ceiling=ceiling)

    def request(self, t, p, small=True, why=""):
        """As pathsclock's, with the K5P size in its log line: the measurement on the path in use at the path's size."""
        at_size = p is self.in_use and p.state == "Validated" and ("measurement" in why or "path in use" in why)
        size = HUB_FIGURE if at_size else REQ_K5P
        self.sizes.append([t / 1000.0, p.state, size, why.strip("()")])
        self.n += 1
        p.outstanding[self.n] = (t, small)
        p.last_sent = t
        self.emit(t, "REQUEST", p.id, "%d bytes" % size, why)

    def step(self, t):
        super().step(t)
        p = self.paths["relayed"]
        if self.traffic and p.state == "Validated":
            self.pmtu.tick(t)               # §8: probes upward while the session has traffic


def run(cls=World, ceiling=HUB_FIGURE):
    w = cls(ceiling)
    p = w.add(0, "relayed", "relayed", 1, 2, validated=False)
    w.net["relayed"]["up"] = False
    p.next_probe, p.restart_i = T - 2, len(PC.PROBING_RESTART) - 2      # its schedule's gaps have grown
    w.run(0, UNTIL, [(T - 2, lambda t: w.net["relayed"].update(up=True))])
    sizes = [s for s in w.sizes if s[0] >= (T - 2) / 1000.0]
    return OrderedDict([
        ("requests on the path from 19.998 s (t, its state then, K5P bytes, why)", sizes),
        ("Validated at", p.validated_at / 1000.0 if p.validated_at is not None else None),
        ("the next measurement due at the end", p.next_meas / 1000.0),
        ("§8's size at the end", w.pmtu.size),
        ("§8's tries above it", [l for l in w.log if "TRY" in l or "CONFIRMED" in l]),
        ("log", w.log),
    ])


def check(x):
    assert x["Validated at"] == 20.0, x
    after = [s for s in x["requests on the path from 19.998 s (t, its state then, K5P bytes, why)"] if s[0] >= 20.0]
    assert [s[:3] for s in after] == [[20.0, "Validated", 1232], [25.0, "Validated", 1232]], after   # at once, then 5 s
    assert not x["§8's tries above it"] and x["§8's size at the end"] == HUB_FIGURE, x                # nothing above 1232
    assert all(s[2] <= HUB_FIGURE for s in after), after


def pn62():
    x = run()
    check(x)
    return OrderedDict([
        ("record", "pn62-measured-at-once-and-the-ceiling"),
        ("spec rows", ["PN62 (paths draft 31, §6: the 5 seconds of a path's measurement count from its last; §8: a "
                       "relayed path is never probed above the hub's figure)"]),
        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("required (§11)", "at T the path is Validated, and M sends a request on it at once whose K5P packet is 1232 "
                           "bytes: the 5-second measurement, none having gone on that path for 5 seconds, at the path's "
                           "size. The next is due at T + 5 s. No request larger than 1232 bytes goes on that path while "
                           "the hub's figure is 1232"),
        ("readings", [
            "the path is M's only path to P, so it is the path in use once Validated; its measurement is at the path's "
            "size (§6, §8): the hub's figure, 1232. The schedule's requests are of the smallest size, 80 bytes as a K5P "
            "packet (§2, §3)",
            "the schedule's requests before 19.998 s went unanswered and are not listed; its gaps had grown",
            "packets of the pair's traffic authenticate on the path every 100 ms once it is Validated, so the path in "
            "use is not probed for want of them (§6's 1 s probe)",
            "§8's upward probing runs while the session has traffic and the path is Validated; the network would "
            "carry 1472 bytes, so only the ceiling holds it at 1232"]),
        ("the run", x),
    ])


RECORDS = (pn62,)
