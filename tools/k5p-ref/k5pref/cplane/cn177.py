"""Control draft 113, row CN177: an INVITE's answer that comes after the invite was withdrawn (§8.1's table, the row
INVITE), as a node record.

CV8's world, as CN176: the issuer I is alpha, its tool makers.Maker (resends at 1, 3 and 7 s while no answer has come;
results.Asker reads each answer); the hub H is join.HubJoin. The clock runs in tenths of a second; each copy has its
own time on the way to H and its answer's time back. (a) I sends an INVITE at 0 s; H holds it and answers 0, which
reaches I at 1.2 s; I's repeat goes at 1 s, H answers it 5, and that answer is 3 s on its way (it reaches I at 4 s). I
sends INVITE_END at 2 s; H ends the invite and answers 7, which reaches I at 2.5 s. (b) As (a), and it is the repeat
that is slow: it reaches H at 2.5 s, after the INVITE_END, and H's 5 reaches I at 4 s. (c) The 0 is the late one: H's 0
is 3 s on its way (it reaches I at 3 s); the repeat of 1 s is answered 5, which reaches I at 1.5 s; I sends INVITE_END
at 2 s, answered 7 at 2.5 s. Each runs to 8 s."""

import json
import os
from collections import OrderedDict

from .cn167 import snapshot
from .join import HubJoin
from .makers import Maker

UNTIL = 80                                           # tenths of a second
# (kind, which copy) -> (tenths on the way to H, tenths of its answer's way back)
WAYS = {
    "a": {("INVITE", 1): (0, 12), ("INVITE", 2): (0, 30), ("INVITE_END", 1): (0, 5)},
    "b": {("INVITE", 1): (0, 12), ("INVITE", 2): (15, 15), ("INVITE_END", 1): (0, 5)},
    "c": {("INVITE", 1): (0, 30), ("INVITE", 2): (0, 5), ("INVITE_END", 1): (0, 5)},
}


def run(W, case):
    ways = WAYS[case]
    hub = HubJoin(W)
    log = []
    M = Maker(log)
    events = []                                      # [tenth, seq, where, what]
    at_hub = []                                      # what H did with each copy, and H after it

    def push(t, where, what):
        events.append([t, len(events), where, what])

    def send(t, k, rid, body):
        n = len([x for x in M.sent if x[1] == k])
        to_h, back = ways[(k, n)]
        T = int(round(t * 10))
        log.append("%4.1f > SEND I H %s%s (%g s to H)" % (t, k, " (again)" if n > 1 else "", to_h / 10.0))
        push(T + to_h, "H", (k, n, body, back))

    def at_h(T, k, n, body, back):
        if k == "INVITE":
            why = hub.invite(W.alpha, body)
        else:
            why = hub.invite_end(W.alpha, body)
        res = hub.out[-1][2]
        log.append("%4.1f > H reads %s copy %d: %s (the answer %g s on its way)" % (T / 10.0, k, n, why, back / 10.0))
        at_hub.append(OrderedDict([("t (s)", T / 10.0), ("copy", "%s %d" % (k, n)), ("answer", res[8]),
                                   ("H after it", snapshot(hub))]))
        push(T + back, "I", res)

    got = []
    for T in range(0, UNTIL + 1):
        t = T / 10.0
        if T == 0:
            M.make(t, "INVITE", W.invite_id, W.inv1 + W.join_psk, send)
        if T == 20:
            M.make(t, "INVITE_END", W.invite_id, W.invite_id, send)
        M.tick(t, send)
        while True:
            due = sorted([e for e in events if e[0] == T], key=lambda e: e[1])
            if not due:
                break
            e = due[0]
            events.remove(e)
            if e[2] == "H":
                at_h(T, *e[3])
            else:
                shown = M.result(t, "INVITE_RESULT", e[3])
                log.append("%4.1f > I INVITE_RESULT %d: %s" % (t, e[3][8], shown))
                got.append([t, e[3][8], shown])
    assert not events, events
    a = M.asker
    return OrderedDict([("I's sends (t, what)", [[x[0], x[1]] for x in M.sent]),
                        ("I's answers (t, code, what its tool shows)", got),
                        ("I's tool shows", list(a.shown)), ("I's counts", OrderedDict(a.counted)),
                        ("at H (each copy as H read it)", at_hub), ("lines", log)])


HELD, WITHDRAWN = "held", "ended by its issuer"


def check(a, b, c):
    for x in (a, b, c):
        assert x["I's sends (t, what)"] == [[0.0, "INVITE"], [1.0, "INVITE"], [2.0, "INVITE_END"]], x
        assert x["I's counts"] == {}, x
        assert not [s for s in x["I's tool shows"] if "refused" in s or "this nonce is held" in s], x
        last = x["at H (each copy as H read it)"][-1]["H after it"]
        assert [v[1] for v in last["invites (id, state, bound)"]] == ["ended"], x
        assert last["withdrawn remembered (invite_id, issuer)"], x
    for x in (a, b):
        assert x["I's answers (t, code, what its tool shows)"] == [[1.2, 0, HELD], [2.5, 7, WITHDRAWN],
                                                                   [4.0, 5, WITHDRAWN]], x
    assert c["I's answers (t, code, what its tool shows)"] == [[1.5, 5, HELD], [2.5, 7, WITHDRAWN], [3.0, 0, WITHDRAWN]], c
    hb = b["at H (each copy as H read it)"]
    assert [h["copy"] for h in hb] == ["INVITE 1", "INVITE_END 1", "INVITE 2"], b
    assert hb[2]["answer"] == 5 and hb[2]["H after it"] == hb[1]["H after it"], b     # the repeat changes nothing


def cn177(W):
    a, b, c = run(W, "a"), run(W, "b"), run(W, "c")
    check(a, b, c)
    return OrderedDict([
        ("record", "node-invite-answer-after-withdrawal"),
        ("rows", "CN177 (control draft 113, §8.1's table, the row INVITE)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) I's tool shows the invite held after the 0, withdrawn after the 7, and still withdrawn after "
                     "the 5: the 5 answers a copy sent before the withdrawal; it is not taken as held, not shown as "
                     "'refused, code 5', not counted as a refusal. I sends no copy of the INVITE after the 0 and none of "
                     "the INVITE_END after the 7. At H the invite is ended and its nonce remembered. (b) the same at I; "
                     "at H the repeat, read after the INVITE_END, is answered 5 (H remembers the withdrawn invite's "
                     "nonce, CN149) and changes nothing. (c) held after the 5 (it answers I's own repeat, §8.1), "
                     "withdrawn after the 7, and still withdrawn after the 0"),
        ("(a)", a), ("(b) the repeat slow", b), ("(c) the 0 late", c)])


def main(out_dir, W=None):
    if W is None:
        from .join import World
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
    rec = cn177(W)
    with open(os.path.join(out_dir, "node-invite-answer-after-withdrawal.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
