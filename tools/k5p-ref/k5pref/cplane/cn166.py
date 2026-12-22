"""Control drafts 96 and 97, row CN166: which requests are sent again (§8 and its table, L516).

(a) A joiner's J_REVEAL (§9.2 step 4): sent again 1, 3 and 7 s after it while no J_DONE or J_REFUSED has come (§8);
    the hub passes each on as JOIN_REVEAL, and the CLI acts on the first only.
(b) The signer's TIME ask (§5.2): its own rounds; nothing is sent again inside a round.
(c) A joiner's fetch (§9.2 step 7): its own schedule (64 frames, a joined large entry, 5 s with none taken); not §8's."""

import json
import os
from collections import OrderedDict

from .joinwait import JoinWait


def at_times(log):
    """(time in ms, line) for each line of a ClockSite log ("AT <ms>" lines set the time)."""
    t, out = 0, []
    for l in log:
        if l.startswith("AT "):
            t = int(l.split()[1])
        out.append((t, l))
    return out


def part_a(W):
    from .join import CLI, HubJoin, addr18
    out = OrderedDict()
    for name, done_at in (("no J_DONE, no J_REFUSED", None), ("a J_DONE at t + 2 s", 32)):
        log = []
        jw = JoinWait(log, None, lambda: True)
        jw.start(0)
        jw.reveal(30)
        if done_at is not None:
            jw.done(done_at)
        jw.reveal_resends(100, inclusive=True)
        sends = [int(l.split(">")[0]) for l in log if "SEND joiner hub J_REVEAL" in l]
        out[name] = OrderedDict([("J_REVEAL sent at", sends), ("log", log)])
    assert out["no J_DONE, no J_REFUSED"]["J_REVEAL sent at"] == [30, 31, 33, 37], out
    assert out["a J_DONE at t + 2 s"]["J_REVEAL sent at"] == [30, 31], out
    # the hub passes each J_REVEAL on as a JOIN_REVEAL; the CLI acts on the first only
    J, hub, cli = W.joiner, HubJoin(W), CLI(W)
    hub.invite(W.alpha, W.inv1 + W.join_psk)
    hub.bind(W.invite_id, J.S)
    hub.j_hello(W.invite_id, J.hello(), addr18("198.18.0.200", 40000))
    first_jw = hub.out[-1][2]
    jn1, _w = cli.join_waiting(first_jw)
    jn2, why2 = cli.join_waiting(first_jw)                         # L536: a repeat gets the same JOIN_NONCE again
    at_cli = []
    for k in range(4):                                             # J_REVEAL and its three resends, each passed on
        code, decision, why = cli.join_reveal(W.invite_id + J.n_J)
        at_cli.append(OrderedDict([("JOIN_REVEAL", k + 1), ("the CLI", why), ("check code", (code if isinstance(code, str) else code.hex()) if code else None)]))
    out["at the CLI"] = OrderedDict([("JOIN_NONCE to the repeated JOIN_WAITING", "the same" if jn2 == jn1 else "another"),
                                     ("why", why2), ("the four JOIN_REVEALs", at_cli)])
    assert jn1 is not None and jn2 == jn1, out
    assert at_cli[0]["the CLI"] == "check code computed" and all(x["check code"] is None for x in at_cli[1:]), out
    assert all(x["the CLI"].startswith("a repeat") for x in at_cli[1:]), out
    return out


def part_b():
    from . import noderecs3 as N3
    g = N3._gen()[0]
    W, chain, st, _pids = N3.world(g)
    log = []
    S = N3.new_signer(W, chain, st, 1000, log)
    S.start(False)
    asks = [(S.time, h) for h in ("hub", "h2") if S.ask_time(h)]
    sent = []
    for _ in range(75):
        for kind, x in S.tick(["hub", "h2"]):
            if kind == "TIME":
                sent.append((S.time, x))
    out = OrderedDict([("asked at the start (t, hub)", [list(x) for x in asks]),
                       ("TIME asks sent again (t, hub)", [list(x) for x in sent]),
                       ("the signer's lines", [l for l in log if " TIME " in l or "TIME" in l.split()[:3]])])
    assert asks == [(1000, "hub"), (1000, "h2")], out
    # no hub answers: nothing inside the round; the round evaluated at 1010 with too few; the next asks at 1070
    assert sent == [(1070, "h2"), (1070, "hub")] or sent == [(1070, "hub"), (1070, "h2")], out
    assert any("at 1010 too few" in l for l in log), out
    return out


def part_c(W, comp):
    from .joinfetch import node_fetch
    rec = node_fetch(W, comp, big=False, lose=("p128",))
    timed = at_times(rec["log"])
    asks = [(t, l) for t, l in timed if l.startswith("> SEND") and " joiner hub GET_ENTRIES " in l]
    idle = [t for t, l in timed if l.startswith("> IDLE joiner")]
    takes = [t for t, l in timed if l.startswith("> APPLY joiner ")]
    out = OrderedDict([("asks (ms, frame)", [[t, l.split()[2]] for t, l in asks]), ("idle at (ms)", idle),
                       ("the last entry taken before the idle ask (ms)", max(t for t in takes if t <= idle[0]))])
    # p128 is lost from the third ask's answer: the joiner asks again 5 s after the last entry it took, not 1, 3, 7 s
    # after its ask
    third, fourth = asks[2][0], asks[3][0]
    assert len(asks) == 4 and idle == [fourth], out
    assert fourth == out["the last entry taken before the idle ask (ms)"] + 5000, out
    assert not [t for t, _l in asks if third < t < fourth], out
    return out


def cn166(W, comp):
    return OrderedDict([
        ("record", "node-resends"), ("rows", "CN166 (control drafts 96 and 97, §8 and its table)"),
        ("what", "which requests are sent again. (a) A joiner's J_REVEAL at 30 s: with no J_DONE and no J_REFUSED, again at "
                 "31, 33 and 37 s and not after; with a J_DONE at 32 s, only the one at 31 s. The hub passes each on as "
                 "JOIN_REVEAL; the CLI acts on the first (and answers a repeated JOIN_WAITING with the same JOIN_NONCE, "
                 "L536). (b) A signer whose TIME asks no hub answers: nothing sent again inside the round; the round "
                 "evaluated at 10 s with too few; the next asks 60 s after that. (c) A joiner's fetch with a frame (p128) "
                 "lost: it asks again at its own 5 s after the last entry it took, not at 1, 2 and 4 s (node-fetch's run)"),
        ("(a) J_REVEAL", part_a(W)), ("(b) the signer's TIME", part_b()), ("(c) the joiner's fetch", part_c(W, comp)),
    ])


def main(out_dir, W=None, comp=None):
    if W is None:
        from .join import World, honest_run
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
        comp = honest_run(W)[4]
    rec = cn166(W, comp)
    with open(os.path.join(out_dir, "node-resends.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
