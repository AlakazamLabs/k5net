"""K5P draft 77's row N82: a hub under a suspension of its own, and its invite (§4.9), on the clock of §10.

Hub B (H) holds a live invite; the joiner A (J) makes a join session with it at 0 s (no latency; the invite is bound to
J's S_i since that session's CONF; no J_DONE is sent). At 5 s H learns that a notice against H itself is in force. At
10 s J starts a new join handshake (same S_i, same join key). At 30 s the suspension is no longer in force at H. At 40 s
J starts a new join handshake again, and at 45 s sends a J_HELLO on the session it makes. At 50 s another machine, with
a static key of its own and the same code, sends H a join INIT (given to H's machine directly)."""

from collections import OrderedDict

from . import fixtures as F
from . import stated as ST
from . import handgiven as HG
from . import n65n66 as J
from .handshake import Initiator, Identity
from .scenarios import hs_inputs
from .wire import Drop, T_FRAG, T_INIT, parse_addr, rep

OTHER_ADDR = (parse_addr("198.18.0.77"), 51820)


def other_init(sim, H, now):
    """A join INIT from another machine: its own X25519 key, the same code."""
    me = Identity(**ST.keys("the other machine (its device keys are A's)", s=rep(0x6B, 32), kem_seed=rep(0x6C, 64)),
                  ed_pub=sim.A.me.ed_pub, mldsa_pub=sim.A.me.mldsa_pub)
    k = sim.hs_for_new(None)
    inp = hs_inputs(k)
    ini = Initiator(suite=2, network_id=F.network_id, me=me, S_r=H.me.S, e_i=inp["e_i"], kem_seed=inp["kem_seed"],
                    sender_index=inp["index_i"], roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2,
                    join_code=F.join_code)
    try:
        out = H.receive("INIT", ini.init_packet(), now, src=OTHER_ADDR)
        return "answered (%d packets)" % len(out)
    except Drop as d:
        return "dropped at %s (%s)" % (d.step, d.reason)


def run():
    sim, A, B = J.join_sim()
    held, hand = {}, []

    def invite():
        inv = next(iter(B.resp.invites.values()))
        return [inv.live, inv.bound_S == A.me.S]
    sim.at(1.0, "B", lambda t: (held.__setitem__("invite at 1 s: live, bound to J's S_i", invite()), [])[1])
    sim.at(5.0, "B", lambda t: B.hub_learns_suspended(t))
    sim.at(5.0, "B", lambda t: (held.__setitem__("invite after 5 s: live, bound to J's S_i", invite()), [])[1])
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N82, 10 s)"))
    sim.at(30.0, "B", lambda t: B.hub_suspension_ended_here(t))
    sim.at(30.0, "B", lambda t: (held.__setitem__("invite at the end of the suspension (30 s): live, bound to J's S_i",
                                                  invite()), [])[1])
    sim.at(40.0, "A", lambda t: A.start_hs(t, "by hand (N82, 40 s)"))
    J.give(sim, hand, 45.0, A, J.J_HELLO, b"hello")

    def other(t):
        held["the other machine's INIT at 50 s"] = other_init(sim, B, t)
        return []
    sim.at(50.0, "B", other)
    sim.run(55.0)
    s0 = J.joins(B)[0]
    hub_joins = [[s.local_index.hex(), round(s.established_at, 3), s.erased] for s in J.joins(B)]
    inits = [[e["t"], e.get("dropped at the receiver", "answered")] for e in sim.trace
             if e["from"] == "A" and e["packet"][0] == T_INIT]
    out = OrderedDict([
        ("the invite at 1 s: live, bound to J's S_i", held["invite at 1 s: live, bound to J's S_i"]),
        ("H's join session of 0 s: erased at H at (s)", [float(x.split()[0][2:]) for x in B.events
                                                         if ("erased the join session %s" % s0.local_index.hex()) in x][:1]),
        ("the invite after 5 s: live, bound to J's S_i", held["invite after 5 s: live, bound to J's S_i"]),
        ("the invite at the end of the suspension (30 s): live, bound to J's S_i",
         held["invite at the end of the suspension (30 s): live, bound to J's S_i"]),
        ("what H sent from 5 s to 30 s", [[e["t"], e["what"]] for e in sim.trace if e["from"] == "B" and 5.0 <= e["t"] < 30.0]),
        ("what J sent from 10 s to 30 s", [[e["t"], e["what"]] for e in sim.trace if e["from"] == "A" and 10.0 <= e["t"] < 30.0]),
        ("J's INITs (t, at H)", inits),
        ("J's INIT fragments (t, what, at H): the cookie reply of 11 s marked the path small (§9.1)",
         [[e["t"], e["what"], e.get("dropped at the receiver", "taken")] for e in sim.trace
          if e["from"] == "A" and e["packet"][0] == T_FRAG]),
        ("H's join sessions (index, Established at, erased)", hub_joins),
        ("J_HELLO delivered at H at 45 s", any(x.startswith("t=45 ") and " got control frame 0x%02x on " % J.J_HELLO in x
                                               for x in B.events)),
        ("the other machine's INIT at 50 s", held["the other machine's INIT at 50 s"]),
        ("INITs H sent", [e["t"] for e in sim.trace if e["from"] == "B" and e["packet"][0] == T_INIT]),
    ])
    return out, hand


def n82():
    out, hand = run()
    assert out["the invite at 1 s: live, bound to J's S_i"] == [True, True], out
    assert out["H's join session of 0 s: erased at H at (s)"] == [5.0], out
    assert out["the invite after 5 s: live, bound to J's S_i"] == [True, True], out
    assert out["the invite at the end of the suspension (30 s): live, bound to J's S_i"] == [True, True], out
    # nothing on the erased session and no answer to a join INIT; a cookie request (§9.1, sent with the INIT's resend)
    # names no join and is answered by its own rule (K5P draft 77)
    h = out["what H sent from 5 s to 30 s"]
    assert all(x[1] == "cookie reply" for x in h), out
    assert [x[0] for x in h] == [x[0] for x in out["what J sent from 10 s to 30 s"] if x[1].startswith("cookie request")], out
    during = [x for x in out["J's INITs (t, at H)"] if 10.0 <= x[0] < 30.0]
    assert during and all(str(x[1]).startswith("4.1/6") for x in during), out
    frags = out["J's INIT fragments (t, what, at H): the cookie reply of 11 s marked the path small (§9.1)"]
    late = [x for x in frags if x[0] < 30.0]
    assert late and all(x[2] == "taken" or x[2].startswith("4.1/6") for x in late), out     # reassembled, dropped at 6
    assert [x for x in frags if x[0] == 40.0 and x[2] != "taken"] == [], out                 # the INIT of 40 s answered
    js = out["H's join sessions (index, Established at, erased)"]
    assert not any(5.0 <= x[1] < 40.0 for x in js) and [x[1:] for x in js if x[1] >= 40.0] == [[40.0, False]], out
    assert out["J_HELLO delivered at H at 45 s"] is True, out
    assert out["the other machine's INIT at 50 s"].startswith("dropped at 4.1/6"), out
    assert "bound to another S_i" in out["the other machine's INIT at 50 s"], out
    assert out["INITs H sent"] == [], out
    return OrderedDict([("id", "N82"), ("rows", "N82 (K5P draft 77, §4.9)"),
                        ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")), (HG.KEY, hand),
                        ("result", out)])


def set_n82():
    return OrderedDict([("id", "N82"), ("what", "K5P draft 77: a hub under a suspension of its own, and its invite"),
                        ("records", [n82()])])


SETS = [("n82-hub-suspended-invite", set_n82)]
