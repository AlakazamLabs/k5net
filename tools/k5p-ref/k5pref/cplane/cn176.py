"""Control draft 111, row CN176: a first answer that is late, and the repeat's answer after it (§8.1's table, the rows
INVITE and INVITE_END), as a node record.

CV8's world. The issuer I is alpha, an admin member; the hub H is join.HubJoin. I's tool is makers.Maker: it sends a
request, sends it again 1, 2 and 4 seconds later (at 1, 3 and 7 s) while no answer has come, and reads each answer with
results.Asker. The clock runs in half seconds. (a) I sends an INVITE at 0 s; H holds it and answers 0, and that answer
is 1.5 s on its way; I's repeat goes at 1 s, and H answers it 5, 0.5 s on its way: I receives the 0 at 1.5 s and the 5
after it, in the same half second. (b) H holds alpha's live, unbound invite inv1; I sends INVITE_END at 0 s; H ends the
invite and answers 7, 1.5 s on its way; I's repeat goes at 1 s, and H answers it 7 again, 0.5 s on its way. Both run
to 8 s.

How long a tool remembers that it sent a repeat is not fixed by the text; the row needs it only until the repeat's
answer has come. The reference's tool remembers a request answered while a copy it sent again had no answer until that
copy's answer comes."""

import json
import os
from collections import OrderedDict

from .cn167 import held, snapshot
from .join import HubJoin
from .makers import Maker

FIRST_WAY, REPEAT_WAY = 1.5, 0.5
UNTIL = 8.0


def run(W, kind):
    hub = HubJoin(W) if kind == "INVITE" else held(W)
    log = []
    M = Maker(log)
    on_way = []                                      # [arrives, seq, body]
    hub_after = []                                   # H after each copy it read

    def send(t, k, rid, body):
        n = len([x for x in M.sent if x[1] == k])
        log.append("%4.1f > SEND I H %s%s" % (t, k, " (again)" if n > 1 else ""))
        if k == "INVITE":
            hub.invite(W.alpha, body)
        else:
            hub.invite_end(W.alpha, body)
        res = hub.out[-1][2]
        way = FIRST_WAY if n == 1 else REPEAT_WAY
        log.append("%4.1f > H INVITE_RESULT %d (on its way %g s)" % (t, res[8], way))
        on_way.append([t + way, len(on_way), res])
        hub_after.append(OrderedDict([("t (s)", t), ("H", snapshot(hub))]))

    body = W.inv1 + W.join_psk if kind == "INVITE" else W.invite_id
    got = []
    t = 0.0
    M.make(t, kind, W.invite_id, body, send)
    while t <= UNTIL:
        for a in sorted([x for x in on_way if x[0] <= t], key=lambda x: x[1]):
            on_way.remove(a)
            shown = M.result(t, "INVITE_RESULT", a[2])
            log.append("%4.1f > I INVITE_RESULT %d: %s" % (t, a[2][8], shown))
            got.append([t, a[2][8], shown])
        M.tick(t, send)
        t += 0.5
    a = M.asker
    return OrderedDict([("I's sends (t, what)", [[x[0], x[1]] for x in M.sent]),
                        ("I's answers (t, code, what its tool shows)", got),
                        ("I's tool shows", list(a.shown)), ("I's counts", OrderedDict(a.counted)),
                        ("H after each copy", hub_after), ("lines", log)])


def check(a, b):
    assert a["I's sends (t, what)"] == [[0.0, "INVITE"], [1.0, "INVITE"]], a
    assert a["I's answers (t, code, what its tool shows)"] == [[1.5, 0, "held"], [1.5, 5, "held"]], a
    assert a["I's counts"] == {}, a
    assert not [x for x in a["I's tool shows"] if "refused" in x or "this nonce is held" in x], a
    ha = a["H after each copy"]
    assert ha[0]["H"] == ha[1]["H"] and len(ha[0]["H"]["invites (id, state, bound)"]) == 1, a
    assert ha[0]["H"]["invites (id, state, bound)"][0][1] != "ended", a
    assert b["I's sends (t, what)"] == [[0.0, "INVITE_END"], [1.0, "INVITE_END"]], b
    assert b["I's answers (t, code, what its tool shows)"] == [[1.5, 7, "ended by its issuer"],
                                                               [1.5, 7, "ended by its issuer"]], b
    assert b["I's counts"] == {}, b
    hb = b["H after each copy"]
    assert hb[0]["H"] == hb[1]["H"], b


def cn176(W):
    a, b = run(W, "INVITE"), run(W, "INVITE_END")
    check(a, b)
    return OrderedDict([
        ("record", "node-invite-late-answer"),
        ("rows", "CN176 (control draft 111, §8.1's table, the rows INVITE and INVITE_END)"),
        ("what", __doc__.split("\n\n", 1)[1].split("\n\n")[0].replace("\n", " ")),
        ("readings", [__doc__.split("\n\n")[2].replace("\n", " ")]),
        ("required", "(a) I's tool shows the invite held after the 0 and still after the 5: the 5 answers I's own repeat "
                     "and is taken as held, not shown as 'refused, code 5', not counted as a refusal. I sends no copy "
                     "after the 0 came. H holds the one invite, unchanged by the repeat. (b) I's tool shows the invite "
                     "withdrawn ('ended by its issuer') after the first 7 and still after the second, and counts no "
                     "refusal. Nothing at H changes with the repeat (CN167 (a))"),
        ("(a) INVITE", a), ("(b) INVITE_END", b)])


def main(out_dir, W=None):
    if W is None:
        from .join import World
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
    rec = cn176(W)
    with open(os.path.join(out_dir, "node-invite-late-answer.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
