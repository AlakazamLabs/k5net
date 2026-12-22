"""Control draft 99, row CN167: an INVITE_END sent again (§9.1 "Withdrawing", step 2), as a node record.

CV8's world: the hub at e8 holds alpha's live, unbound invite inv1. The issuer I is alpha; its tool is results.Asker,
which reads each INVITE_RESULT it is answered (a repeat is §8's resend, sent when no answer came). At e8 alpha is the only
admin: charlie (role 4) stands in for "another admin member", since step 2 asks only whether this sender withdrew it.
The hub has no clock for an invite's `life`, so (f)'s running out is the hub's own end of the invite at that moment, and
(c)'s 64 other invites are live invites put at the hub and ended there (their nonces distinct): what matters to the row is
that 64 more end after the withdrawal."""

import json
import os
from collections import OrderedDict

from .join import HubJoin
from .results import Asker


def held(W):
    hub = HubJoin(W)
    assert hub.invite(W.alpha, W.inv1 + W.join_psk).endswith("INVITE_RESULT 0")
    return hub


def code_of(hub):
    return hub.out[-1][2][8]


def snapshot(hub):
    return OrderedDict([("invites (id, state, bound)", sorted((k.hex(), v["state"], v["bound"] is not None)
                                                             for k, v in hub.invites.items())),
                        ("live nonces", sorted(n.hex() for n in hub.nonces)),
                        ("ended invites remembered", len(hub.ended)),
                        ("withdrawn remembered (invite_id, issuer)", [[i.hex(), s.hex()] for i, s in hub.withdrawn.values()])])


def tool_shows(W, codes, repeat):
    """I's tool: it asked once, sent it again `repeat` times, and reads the answer it got."""
    a = Asker()
    a.ask("INVITE_RESULT", W.invite_id, "INVITE_END")
    for _ in range(repeat):
        a.ask("INVITE_RESULT", W.invite_id, "INVITE_END (again)", repeat=True)
    a.receive("INVITE_RESULT", W.invite_id + bytes([codes[-1]]))
    return a.shown


def withdraw_and_lose(W):
    """(a)'s start: I's INVITE_END ends the invite (7), and that answer is lost."""
    hub = held(W)
    hub.invite_end(W.alpha, W.invite_id)
    return hub, code_of(hub)


def case_a(W):
    hub, first = withdraw_and_lose(W)
    before = snapshot(hub)
    hub.invite_end(W.alpha, W.invite_id)
    again = code_of(hub)
    out = OrderedDict([("first answer (lost)", first), ("the repeat 1 s later", again),
                       ("the hub before the repeat", before), ("the hub after it", snapshot(hub)),
                       ("I's tool shows", tool_shows(W, [again], 1))])
    assert first == 7 and again == 7 and out["the hub before the repeat"] == out["the hub after it"], out
    assert out["I's tool shows"] == ["INVITE_RESULT: ended by its issuer"], out
    return out


def case_b(W):
    hub, _ = withdraw_and_lose(W)
    hub.invite_end(W.charlie, W.invite_id)
    out = OrderedDict([("charlie's INVITE_END for that invite_id", code_of(hub))])
    assert out["charlie's INVITE_END for that invite_id"] == 8, out
    return out


def case_c(W):
    hub, _ = withdraw_and_lose(W)
    for k in range(64):
        iid, nonce = bytes([0xE0, k]) + bytes(6), bytes([0xE1, k]) + bytes(14)
        inv = bytearray(W.inv1)
        inv[137:153] = nonce
        hub.invites[iid] = {"inv": bytes(inv), "state": "live", "bound": None}
        hub.nonces.add(nonce)
        hub.end_invite(iid, "its life ran out")
    hub.invite_end(W.alpha, W.invite_id)
    out = OrderedDict([("ended invites remembered", len(hub.ended)),
                       ("withdrawn one remembered", hub.withdrawn_by(W.invite_id, W.alpha)),
                       ("I's repeat after 64 others ended", code_of(hub))])
    assert out["ended invites remembered"] == 64 and not out["withdrawn one remembered"], out
    assert out["I's repeat after 64 others ended"] == 8, out
    return out


def case_d(W):
    hub, _ = withdraw_and_lose(W)
    hub.restart()
    hub.invite_end(W.alpha, W.invite_id)
    out = OrderedDict([("I's repeat after the hub's restart", code_of(hub))])
    assert out["I's repeat after the hub's restart"] == 8, out
    return out


def case_e(W):
    hub = held(W)                                         # I's first INVITE_END is lost on the way: the hub never reads it
    hub.bind(W.invite_id, W.joiner.S)                      # a joiner's first frame binds the invite
    hub.invite_end(W.alpha, W.invite_id)
    code = code_of(hub)
    iv = hub.invites[W.invite_id]
    out = OrderedDict([("I's repeat", code), ("the invite at the hub", [iv["state"], iv["bound"] is not None]),
                       ("I's tool shows", tool_shows(W, [code], 1))])
    assert code == 8 and out["the invite at the hub"][0] != "ended" and out["the invite at the hub"][1], out   # the join goes on
    assert out["I's tool shows"] == ["INVITE_RESULT: the hub holds no unbound invite with this invite_id"], out
    return out


def case_f(W):
    hub = held(W)
    hub.end_invite(W.invite_id, "its life ran out")
    hub.invite_end(W.alpha, W.invite_id)
    out = OrderedDict([("I's INVITE_END for an invite that ran out", code_of(hub))])
    assert out["I's INVITE_END for an invite that ran out"] == 8, out
    return out


def cn167(W):
    return OrderedDict([
        ("record", "node-invite-repeat"), ("rows", "CN167 (control draft 99, §9.1 \"Withdrawing\" step 2)"),
        ("what", "a hub holds alpha's live, unbound invite inv1. (a) alpha's INVITE_END is answered 7, the answer lost, "
                 "and sent again 1 s later. (b) after (a), INVITE_END from another member. (c) after (a), 64 other "
                 "invites end at the hub, then alpha's repeat. (d) after (a), the hub restarts, then alpha's repeat. (e) "
                 "alpha's first INVITE_END is lost on the way; a joiner's first frame binds the invite; alpha's repeat "
                 "arrives. (f) an invite that ran out, then INVITE_END from its issuer"),
        ("required", "(a) code 7 again; nothing at the hub changes; the tool shows it withdrawn. (b) 8. (c) 8 (forgotten "
                     "with its nonce). (d) 8. (e) 8; the join goes on; the tool shows 'no unbound invite', not "
                     "'withdrawn'. (f) 8"),
        ("readings", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("(a)", case_a(W)), ("(b)", case_b(W)), ("(c)", case_c(W)), ("(d)", case_d(W)), ("(e)", case_e(W)),
        ("(f)", case_f(W)),
    ])


def main(out_dir, W=None):
    if W is None:
        from .join import World
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
    rec = cn167(W)
    with open(os.path.join(out_dir, "node-invite-repeat.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec if k.startswith("(")]
