"""Job 88 (control draft 97's table, L529-L533): SUBMIT, INVITE_SIGN and INVITE_END sent again by their makers, on a
clock, as a node record.

A maker M (alpha, an admin member) has a session with a hub H. H carries a SUBMIT or an INVITE_SIGN to the signer S and
its result back (§8.1 "A result goes back the way its request came": carriage.Carriage), and answers an INVITE_END
itself (§9.1 "Withdrawing": join.HubJoin). Draft 97's rows: each is sent again by its maker 1, 2 and 4 seconds later (at
1, 3 and 7 s) while no answer has come, and then abandoned; by its maker only, never by a machine on the way. A body the
signer has co-signed is given the same answer again (its stored co-signature). The clock is whole seconds; a frame
reaches its peer in the second it is sent, unless the case loses it."""

import json
import os
from collections import OrderedDict

from .carriage import Carriage
from .results import Asker

RESENDS = (1, 2, 4)
RESULT_OF = {"SUBMIT": "SUBMIT_RESULT", "INVITE_SIGN": "INVITE_SIGNED", "INVITE_END": "INVITE_RESULT",
             "INVITE": "INVITE_RESULT"}


class Maker:
    """The machine that made a request: it sends it, sends it again at 1, 3 and 7 s with no answer, then gives up."""

    def __init__(self, log):
        self.log, self.asker = log, Asker()
        self.out = OrderedDict()                     # (kind, rid) -> [body, next resend or None, gaps left]
        self.sent = []                               # (t, kind) each send

    def make(self, t, kind, rid, body, send):
        self.out[(kind, rid)] = [body, t + RESENDS[0], list(RESENDS[1:])]
        self.asker.ask(RESULT_OF[kind], rid, kind)
        self.sent.append((t, kind))
        send(t, kind, rid, body)

    def tick(self, t, send):
        for (kind, rid), (body, nxt, gaps) in list(self.out.items()):
            if nxt is not None and t >= nxt:
                self.out[(kind, rid)] = [body, t + gaps[0], gaps[1:]] if gaps else [body, None, []]
                self.asker.ask(RESULT_OF[kind], rid, kind + " (again)", repeat=True)
                self.sent.append((t, kind))
                send(t, kind, rid, body)

    def result(self, t, frame, body):
        shown = self.asker.receive(frame, body)
        for key in [k for k in self.out if RESULT_OF[k[0]] == frame and k[1] == body[:len(k[1])]]:
            del self.out[key]                        # answered: no more resends
        return shown


class Net:
    """M, H and the signer's machine; `lose(t, frm, to, kind)` says which frames are lost; `s_up(t)` whether H has a
    session with the signer's machine at t."""

    def __init__(self, signer_answer, hub_end, lose, s_up=lambda t: True):
        self.log, self.lose, self.s_up = [], lose, s_up
        self.maker = Maker(self.log)
        self.carrier = Carriage("H", True, signer_machine="S")
        self.signer_answer, self.hub_end = signer_answer, hub_end
        self.at_signer = []                           # (t, kind) requests that reached the signer
        self.signer_out = []                          # (t, result body hex) each answer the signer made
        self.hub_sent_on_its_own = []
        self.results = []                             # (t, frame, body hex) results the maker got

    def emit(self, t, *w):
        self.log.append("%5d > %s" % (t, " ".join(str(x) for x in w)))

    def lost(self, t, frm, to, kind):
        if self.lose(t, frm, to, kind):
            self.emit(t, "LOST %s %s %s" % (frm, to, kind))
            return True
        return False

    def send_from_maker(self, t, kind, rid, body):
        self.emit(t, "SEND M H %s %s" % (kind, rid.hex()[:16]))
        if self.lost(t, "M", "H", kind):
            return
        if kind == "INVITE_END":
            res = self.hub_end(body)
            return self.back(t, "INVITE_RESULT", res)
        self.carrier.sessions = {"S"} if self.s_up(t) else set()
        to = self.carrier.request(rid, "M", t)
        if not to:
            self.emit(t, "DROP H %s (no session toward the signer: dropped and counted, nothing remembered)" % kind)
            return
        self.emit(t, "SEND H S %s %s" % (kind, rid.hex()[:16]))
        if self.lost(t, "H", "S", kind):
            return
        self.at_signer.append((t, kind))
        frame, res = self.signer_answer(kind, body)
        self.signer_out.append((t, res.hex()))
        self.emit(t, "SEND S H %s %s code=%d" % (frame, rid.hex()[:16], res[len(rid)]))
        if self.lost(t, "S", "H", frame):
            return
        for _p, b in self.carrier.pass_on(frame, res, "S", t):
            self.back(t, frame, b)

    def back(self, t, frame, body):
        self.emit(t, "SEND H M %s code=%d" % (frame, body[8 if frame != "SUBMIT_RESULT" else 32]))
        if self.lost(t, "H", "M", frame):
            return
        shown = self.maker.result(t, frame, body)
        self.results.append((t, frame, body.hex()))
        self.emit(t, "RECV M %s: %s" % (frame, shown))

    def run(self, kind, rid, body, until):
        self.maker.make(0, kind, rid, body, self.send_from_maker)
        for t in range(1, until + 1):
            self.maker.tick(t, self.send_from_maker)
        return self


def a_signer():
    """Group A's world (part KC's): a running signer at p0, and the network's bodies."""
    from . import groupa78 as A
    from . import noderecs3 as N3
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = A.running_signer(W, chain, st)
    body, _new = N3.ord_body(W, p0_se, p0_st, 1)
    inv = A.inv234(W, p0_st, W.w.tokens["tokA"], pids["alpha"], "delta", "198.18.0.50", "2001:2:0:50::1", S.head[0])
    return W, S, body, inv, A


def signer_answers(S, A):
    from . import entry as E

    def answer(kind, b):
        if kind == "SUBMIT":
            se = E.SignedEntry.decode(b)
            code = A.submit_code(S, "submission", se)
            return "SUBMIT_RESULT", E.entry_id(se.body.encode()) + bytes([code])
        return "INVITE_SIGNED", S.invite_sign(b)
    return answer


def case_submit_result_lost():
    from . import entry as E
    W, S, body, _inv, A = a_signer()
    eid = E.entry_id(body.body.encode())
    n = Net(signer_answers(S, A), None, lose=lambda t, frm, to, k: (t, frm, k) == (0, "H", "SUBMIT_RESULT")).run(
        "SUBMIT", eid, body.encode(), 20)
    out = OrderedDict([("M sent (t)", [t for t, _k in n.maker.sent]), ("at the signer (t)", [t for t, _k in n.at_signer]),
                       ("the signer's codes", [c for _n, c, _w in S.codes]), ("results M got", n.results),
                       ("M shown", n.maker.asker.shown), ("log", n.log)])
    assert out["M sent (t)"] == [0, 1] and out["at the signer (t)"] == [0, 1], out
    assert any("co-signed already" in w for _n, c, w in S.codes), out        # AGAIN: the stored co-signature, code 0
    assert [r[0] for r in n.results] == [1] and n.results[0][2].endswith("00"), out
    return out


def case_submit_signer_out_of_reach():
    from . import entry as E
    W, S, body, _inv, A = a_signer()
    eid = E.entry_id(body.body.encode())
    n = Net(signer_answers(S, A), None, lose=lambda *a: False, s_up=lambda t: t >= 20).run("SUBMIT", eid, body.encode(), 30)
    out = OrderedDict([("M sent (t)", [t for t, _k in n.maker.sent]), ("at the signer (t)", [t for t, _k in n.at_signer]),
                       ("the hub counted", dict(n.carrier.counted)), ("log", n.log)])
    assert out["M sent (t)"] == [0, 1, 3, 7] and out["at the signer (t)"] == [], out      # then abandoned: none at 20
    assert n.carrier.counted.get("a request it cannot pass on") == 4, out
    return out


def case_submit_lost_twice_on_the_way():
    from . import entry as E
    W, S, body, _inv, A = a_signer()
    eid = E.entry_id(body.body.encode())
    n = Net(signer_answers(S, A), None, lose=lambda t, frm, to, k: frm == "M" and t in (0, 1)).run(
        "SUBMIT", eid, body.encode(), 20)
    out = OrderedDict([("M sent (t)", [t for t, _k in n.maker.sent]), ("at the signer (t)", [t for t, _k in n.at_signer]),
                       ("results M got", n.results), ("log", n.log)])
    assert out["M sent (t)"] == [0, 1, 3] and out["at the signer (t)"] == [3] and [r[0] for r in n.results] == [3], out
    return out


def case_invite_sign_result_lost():
    W, S, _body, inv, A = a_signer()
    rid = inv[34:42]
    n = Net(signer_answers(S, A), None, lose=lambda t, frm, to, k: (t, frm, k) == (0, "H", "INVITE_SIGNED")).run(
        "INVITE_SIGN", rid, inv, 20)
    out = OrderedDict([("M sent (t)", [t for t, _k in n.maker.sent]), ("at the signer (t)", [t for t, _k in n.at_signer]),
                       ("the signer's two answers are the same bytes", n.signer_out[0][1] == n.signer_out[1][1]),
                       ("results M got", n.results), ("M shown", n.maker.asker.shown), ("log", n.log)])
    assert out["M sent (t)"] == [0, 1] and out["at the signer (t)"] == [0, 1] and [r[0] for r in n.results] == [1], out
    assert n.results[0][2][16:18] == "00", out                            # INVITE_SIGNED 0, the invite co-signed
    assert out["the signer's two answers are the same bytes"], out        # its signature is deterministic here
    return out


def case_invite_end_result_lost():
    from .join import World, HubJoin
    from .tier1 import Gen
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    g = Gen(os.path.join(here, "cases", "control"))
    W = World(g, g.run())
    hub = HubJoin(W)
    assert hub.invite(W.alpha, W.inv1 + W.join_psk).endswith("INVITE_RESULT 0")

    def hub_end(body):
        hub.invite_end(W.alpha, body)
        return hub.out[-1][2]
    n = Net(None, hub_end, lose=lambda t, frm, to, k: (t, frm, k) == (0, "H", "INVITE_RESULT")).run(
        "INVITE_END", W.invite_id, W.invite_id, 20)
    codes = [int(b[16:18], 16) for _t, _f, b in n.results]
    out = OrderedDict([("M sent (t)", [t for t, _k in n.maker.sent]), ("hub's answers (code)", [
        int(l.split("code=")[1]) for l in n.log if " SEND H M INVITE_RESULT" in l]),
        ("results M got (code)", codes), ("M shown", n.maker.asker.shown), ("log", n.log)])
    # control draft 99, §9.1 "Withdrawing" step 2: the hub remembers the invite its issuer withdrew; the repeat gets 7
    assert out["M sent (t)"] == [0, 1] and out["hub's answers (code)"] == [7, 7] and codes == [7], out
    assert n.maker.asker.shown == ["INVITE_RESULT: ended by its issuer"], out
    return out


def makers():
    return OrderedDict([
        ("record", "node-makers"), ("rows", "draft 97's table (L529-L533): SUBMIT, INVITE_SIGN, INVITE_END"),
        ("what", "a maker M (alpha, an admin) with a session with hub H; H carries SUBMIT and INVITE_SIGN to the signer "
                 "and their results back, and answers INVITE_END itself. Each request is sent again by M at 1, 3 and 7 s "
                 "with no answer, then abandoned; H never sends one again. Group A's world (a running signer at p0, the "
                 "body KC's ord 1, an invite of delta by tokA) for SUBMIT and INVITE_SIGN; CV8's world (alpha's live "
                 "invite inv1 at H) for INVITE_END"),
        ("(a) SUBMIT, its first result lost", case_submit_result_lost()),
        ("(b) SUBMIT, the signer out of reach until 20 s", case_submit_signer_out_of_reach()),
        ("(c) SUBMIT, lost on the way in at 0 and 1 s", case_submit_lost_twice_on_the_way()),
        ("(d) INVITE_SIGN, its first result lost", case_invite_sign_result_lost()),
        ("(e) INVITE_END, its first result lost", case_invite_end_result_lost()),
        ("readings", ["(e), control draft 99 (Q-J88-1's answer): the hub remembers the invite its issuer withdrew, "
                      "with its nonce, and answers that issuer's repeat 7 again; the tool shows it withdrawn"]),
    ])


def main(out_dir):
    rec = makers()
    with open(os.path.join(out_dir, "node-makers.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
