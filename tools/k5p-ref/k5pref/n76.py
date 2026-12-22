"""K5P draft 73's row N76: a promotion and the pair key (§5, §8.4, §8.5), on the clock of §10.

A is O and B is R; both hold the same pair key, Idle, and no session; A's lease for B is out (admit control-only at A)
and B's is not. B handshakes by hand at 0 s (no latency): the session is control-only at A, made so by the lease. A's
lease is back at 100 s. In (a) and (b) R is made to send no pair-key frame (its machine takes what it is sent and answers
nothing). In (c) a holder of B's X25519 key alone (not its pair key) completes a handshake at A at 50 s, from its own
address: a restricted session beside the other. The record lists every instant at which A was asked what is due."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from . import fixtures as F
from .deadsession import IMPOSTOR_ADDR
from .handshake import Initiator, Identity
from .n69n70 import keyed_sim
from .scenarios import hs_inputs
from .wire import rep

HOUR = 3600.0


def restricted_at(sim, target, victim, now):
    """A handshake by a holder of the victim's X25519 key alone, completed at the target: a restricted session."""
    me = Identity(s=victim.s, kem_seed=ST.state(ST.IMPOSTOR_SEED, rep(0x3E, 64)), ed_pub=victim.ed_pub, mldsa_pub=victim.mldsa_pub)
    k = sim.hs_for_new(None)
    inp = hs_inputs(k)
    ini = Initiator(suite=2, network_id=F.network_id, me=me, S_r=target.me.S, e_i=inp["e_i"], kem_seed=inp["kem_seed"],
                    sender_index=inp["index_i"], roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2)
    (_d, resp), = target.receive("INIT", ini.init_packet(), now, src=IMPOSTOR_ADDR)
    sess, conf = ini.process_resp(resp)
    assert sess.kind == "restricted"
    target.receive("CONF", conf, now, src=IMPOSTOR_ADDR)
    return inp["index_r"]


def run(made_before, silent_r, restricted=False, until=115.0):
    sim, A, B, I = keyed_sim(latency=0.0)
    assert A.role == "O" and B.role == "R"
    _I, R = I, B.me
    A.resp.roster.entries[B.me.peer_id].admit_answer = "control-only"
    A.pk.key_made_at = -made_before
    B.pk.key_made_at = 0.0
    if silent_r:
        B.hold_pk = True
        B.pk.on_frame = lambda sess, ctype, body, now: ([], "the record's R answers nothing")
    calls = []
    orig = A.due

    def due(now):
        calls.append(now)
        return orig(now)
    A.due = due
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (N76)"))
    held = {}
    if restricted:
        def imp(t):
            held["index"] = restricted_at(sim, A, B.me, t)
            return []
        sim.at(50.0, "A", imp)

    def lease_back(t):
        held["kind before"] = A.slot["control-only"].kind if A.slot["control-only"] else None
        A.resp.roster.entries[B.me.peer_id].admit_answer = "yes"
        return A.admit_changed("yes", t)
    sim.at(100.0, "A", lease_back)
    sim.run(until)
    s0 = next(s for s in A.sessions.values() if s.established_at == 0.0)
    req = [[e["t"], e["packet"][4:8] == s0.remote_index] for e in sim.trace if e["from"] == "A" and e["what"] == "PK_REQ"]
    out = OrderedDict([("O's key made (s before 0)", made_before),
                       ("the session of 0 s at O: kind before 100 s, after", [held.get("kind before"), s0.kind]),
                       ("PK_REQ sent by O (t, on the session of 0 s)", req),
                       ("instants O was asked what is due", sorted(set(calls))),
                       ("pair-key frames sent by R", [e["t"] for e in sim.trace if e["from"] == "B"
                                                      and e["what"] in ("PK1", "PK3", "PK_ACK", "PK_REQ")])])
    if restricted:
        rs = A.sessions[held["index"]]
        hit = [t for t, w in A.fired if held["index"].hex() in w] + \
              [float(e.split()[0][2:]) for e in A.events if held["index"].hex() in e and "erased" in e]
        out["the restricted session of 50 s: erased at O, first at"] = min(hit) if (rs.erased and hit) else None
        out["erased at O by 99 s"] = None if not rs.erased else (min(hit) < 100.0 if hit else None)
    return out


def n76():
    a = run(26 * HOUR, True)
    assert a["the session of 0 s at O: kind before 100 s, after"] == ["control-only", "normal"], a
    assert a["PK_REQ sent by O (t, on the session of 0 s)"] == [[5.0, True]], a
    assert a["pair-key frames sent by R"] == [], a
    b = run(26 * HOUR - 60.0, True)
    assert b["PK_REQ sent by O (t, on the session of 0 s)"] == [], b
    assert 105.0 not in b["instants O was asked what is due"] and 5.0 not in b["instants O was asked what is due"], b
    assert b["the session of 0 s at O: kind before 100 s, after"] == ["control-only", "normal"], b
    c = run(1 * HOUR, False, restricted=True)
    assert c["the restricted session of 50 s: erased at O, first at"] == 100.0, c
    return OrderedDict([
        ("id", "N76"), ("rows", "N76 (K5P draft 73; §5, §8.4, §8.5)"),
        ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("(a) O's key 26 h old at 0 s", a), ("(b) 25 h 59 min old at 0 s (26 h from 60 s)", b),
        ("(c) a new key; a restricted session at O from 50 s", c),
    ])


def set_n76():
    return OrderedDict([("id", "N76"), ("what", "K5P draft 73: a promotion and the pair key"), ("records", [n76()])])


SETS = [("n76-promotion-pair-key", set_n76)]
