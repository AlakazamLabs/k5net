"""Control draft 128, row CN186: a machine that starts as the signer and was not the signer before (§5.2, "At a start";
§6.5; §6.3 rule 4), on KC's signer (signer.Signer) and the time machine (timecase.TimeMachine).

CN179's world (cn179.py): the chain E0 to E5 (epoch 5), hubs ha and hb, K1 the active signer key (generation 1) and K2
its standby. M and S2 are members on E5 that have accepted H0 (K1's heartbeat at 9,000) at top 8,999, so each has top
and est 9,000. R' is CN179's switch: a re-root at epoch 6 on E5 that makes K2 active (generation 2), time 10,000, by
tokA and tokB, co-signed by K2. M and S2 apply it at 0 s: each then has top and est 10,000. S2 is then stopped and
started as the signer with K2 and no saved signer time: at 30 s in (a) and (c), at 1,000 s in (b). Both its hubs answer
its catch-up at once and hold no heartbeat of generation 2. M's lease is 900 s in (b). (c) is (a) with S2's machine
having lost its saved est and top. Each heartbeat S2 signs reaches M from ha at once; each run goes on 130 s past the
start."""

import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .cn179 import World as World179
from .signer import Signer
from .tier1 import H
from .timecase import TimeMachine
from .. import stated as ST
from ..wire import rep

HUBS = ["ha", "hb"]
LEASE_B = 900
AFTER = 130
CASES = OrderedDict([("a", (30, False)), ("b", (1000, False)), ("c", (30, True))])


class World(World179):
    def __init__(self):
        super().__init__()
        self.rp = E.SignedEntry.decode(self.objs["R'"][1])
        self.rr = E.Reroot.decode(self.rp.body.change)
        self.rp_id = E.entry_id(self.rp.body.encode())
        assert self.rr.time == 10000 and self.rr.state.active == self.k2.public and self.rr.state.signer_gen == 2


class FirstSigner(Signer):
    """KC's signer on S2's log (E0 to E5, then R'), with K2, its heartbeats made as bytes so M can judge them."""

    def __init__(self, W, log):
        chain = [(i, W.ids[i]) for i in range(6)] + [(6, W.rp_id)]
        super().__init__(W.nid, chain, W.rr.state, W.rr.state, W.rp_id, None, W.k2, log)
        self.W = W
        self.base_epoch = 6
        self.reroot_time = W.rr.time               # R', the last re-root on its log
        self.made = []                             # (signer time, heartbeat bytes)

    def tick(self):
        n = len(self.log)
        super().tick()
        if "> HEARTBEAT" in self.log[n:]:
            hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, self.time, self.head[0], self.head[1])
            self.made.append((self.time, hb))


def member(W, log):
    m = TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, log)
    m.hubs = list(HUBS)
    m.give_heartbeat(W.objs["H0"][1], "H0", via="ha")
    assert m.top == 9000 and m.est == 9000 and m.last_hb_at is not None
    return m


def run(W, case):
    start_at, lost = CASES[case]
    log, s2_log = [], []
    M, S2m = member(W, log), member(W, s2_log)
    del log[:]
    trace = []

    def row(t, lines, **kw):
        r = OrderedDict([("t", t), ("lines", lines), ("M's top", M.top), ("M's est", M.est),
                         ("M's est - top", M.est - M.top)])
        if case == "b":
            r["M's lease of 900 s holds"] = M.lease_holds(LEASE_B)
        r.update(kw)
        trace.append(r)

    n0 = len(log)
    log.append("GIVE M R' (and S2's machine)")
    M.give_reroot(W.objs["R'"][1], "R'")
    S2m.give_reroot(W.objs["R'"][1], "R'")
    assert (M.top, M.est, S2m.top, S2m.est) == (10000, 10000, 10000, 10000)
    row(0, log[n0:])
    for _ in range(start_at):
        M.tick()
        S2m.tick()
    est = None if lost else S2m.est
    s = FirstSigner(W, log)
    n0 = len(log)
    log.append("START S2 as the signer with K2 (no saved signer time; its machine's est %s; R' at 10000 on its log)"
               % (est if est is not None else "lost, and its top"))
    s.start(False, est=est)
    started = s.time
    for h in HUBS:
        log.append("ANSWER %s S2 HEAD 6 R'; HELD_END (whole, nothing held)" % h)
        s.head_from(h, "same", [], [], None)
    row(start_at, log[n0:], **{"S2's signer time": s.time, "S2 caught up": s.caught_up})
    beats = []
    for t in range(start_at + 1, start_at + AFTER + 1):
        M.tick()
        n0, k = len(log), len(s.made)
        s.tick()
        for issued, hb in s.made[k:]:
            label = "heartbeat %d" % issued
            log.append("GIVE M %s (from ha)" % label)
            M.give_heartbeat(hb, label, via="ha")
            beats.append([t, issued, O.heartbeat_step1(hb, W.nid)["signer_gen"], log[-1].split(" ")[1], H(hb)])
        if len(log) > n0:
            row(t, log[n0:], **{"S2's signer time": s.time})
    return OrderedDict([
        ("S2 starts at (s after R')", start_at),
        ("S2's machine at the start: est, top", [est, S2m.top] if not lost else ["lost", "lost"]),
        ("S2's signer time at its start", started),
        ("trace", trace),
        ("S2's heartbeats (t, issued, signer_gen, at M, bytes)", beats),
        ("M at the end: top, est, est - top", [M.top, M.est, M.est - M.top]),
        ("why M refused (not part of the log)", [OrderedDict([("object", o), ("reason", w)]) for o, w in M.why]),
    ])


def check(x):
    a, b, c = x["(a)"], x["(b)"], x["(c)"]
    for case, t0, want in ((a, 30, 10030), (b, 1000, 11000), (c, 30, 10000)):
        assert case["S2's signer time at its start"] == want, x
        hb = case["S2's heartbeats (t, issued, signer_gen, at M, bytes)"]
        assert [h[:4] for h in hb[:1]] == [[t0 + 1, want + 1, 2, "ACCEPT"]], x       # one second after its catch-up
        assert all(h[3] == "ACCEPT" for h in hb) and len(hb) == 3, x
        first = [r for r in case["trace"] if r["t"] == t0 + 1][0]
        assert first["M's top"] == want + 1, x
    assert a["trace"][1]["S2 caught up"] is True, x
    assert all(r["M's lease of 900 s holds"] and r["M's est - top"] in (0, 1) for r in b["trace"] if r["t"] > 1000), x
    assert b["M at the end: top, est, est - top"][2] <= LEASE_B, x                 # 9 s after the last heartbeat: holds


REQUIRED = (
    "(a) S2's signer time at its start is 10,030; its first heartbeat, one second after its catch-up, has issued 10,031 "
    "and generation 2, and M accepts it at once: top 10,031. (b) signer time 11,000 at the start; the first heartbeat "
    "has issued 11,001, M accepts it, and M's lease holds (est - top is 0 or 1). (c) signer time 10,000, the re-root's "
    "time; the first heartbeat has issued 10,001 and M accepts it. A signer that started from nothing: its heartbeats "
    "carry issued 1, 2, 3 ..., M refuses each, its TIME rounds yield no candidate, and no lease holds again. A signer "
    "that took the re-root's time alone: in (b) its first heartbeat has issued 10,001, M accepts it with est - top 999 "
    "or more, and M's lease of 900 seconds does not hold, then or later")

READINGS = [
    "S2's est at its start is the est its machine has counted to (10,030; 11,000), as the row gives it: the machine's "
    "save every 60 s is not part of the stop. In (c) both est and top are lost, so the est term is absent and the "
    "re-root's time (R', the last re-root on S2's log) is the highest",
    "S2's signer, M and S2's machine count whole seconds together from R' (0 s). Both hubs answer S2's catch-up in the "
    "instant of the start (HEAD 6 R'; HELD_END whole, nothing held), so its first heartbeat is due at the next second "
    "(§5.1), signed from its time then",
    "The TIME asks and their evaluation are not run: no hub holds a heartbeat of generation 2, so no round has a "
    "candidate (§5.2) and none moves S2's time",
    "M's lease is 900 s in (b) only; the trace shows M's est - top in every case. Each run goes 130 s past the start: "
    "three heartbeats, every 60 s",
    "The log is the reference's own: GIVE, START, ANSWER, and the signer's CAUGHTUP and HEARTBEAT and M's ACCEPT, "
    "APPLY and REFUSE (KC's grammar)",
]


def cn186():
    W = World()
    x = OrderedDict(("(%s)" % k, run(W, k)) for k in CASES)
    check(x)
    return OrderedDict([
        ("record", "node-signer-first-start"),
        ("rows", "CN186 (control draft 128, §5.2 'At a start'; §6.5; §6.3 rule 4)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        (ST.KEY, ST.given(("R''s new standby key's seed (32 bytes)", rep(0x2A, 32)))),
        ("objects", OrderedDict((n, W.record_of(n)) for n in ("H0", "R'"))),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn186()
    with open(os.path.join(out_dir, "node-signer-first-start.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
