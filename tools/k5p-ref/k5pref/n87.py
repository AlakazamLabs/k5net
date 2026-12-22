"""K5P draft 84, row N87: a session's age counts from its keys (§5), on the clock.

A member M and a hub H (the reference's clocked machines, k5pref.clock) hold a pair key and no session; every datagram
takes 100 ms. M starts a handshake by hand at 0 s. (a) Nothing is lost; the run goes to 250 s. (b) Every datagram sent
from 100 s on is lost, in both directions; the run goes to 181 s, past H's 180 s. What M starts after 180.2 s, with no
session with its hub, is not the row's; the record holds it and checks none of it."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from . import vectors as V
from .pairkey import pair_key_id
from . import stated as ST
from .wire import T_INIT, T_RESP, T_FRAG, rep

LAT = 0.1
UNTIL_A, UNTIL_B = 250.0, 181.0


def is_init(pkt):
    return pkt[0] == T_INIT or (pkt[0] == T_FRAG and pkt[2] == T_INIT)


def is_resp(pkt):
    return pkt[0] == T_RESP or (pkt[0] == T_FRAG and pkt[2] == T_RESP)


def world():
    sim = CK.Sim(latency=LAT)
    M, H = sim.A, sim.B
    I, R = V.identities()
    M.resp.roster = V.roster_of(I, R, hub=R)
    H.resp.roster = V.roster_of(I, R, hub=R)
    H.resp.is_hub = True
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (M, H):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    return sim, M, H


def run(lose_from=None, until=UNTIL_A):
    sim, M, H = world()
    if lose_from is not None:
        sim.lose = lambda t, frm, desc: t >= lose_from
    jitter = []
    orig_rand = M._rand

    def rand(label, n):
        out = orig_rand(label, n)
        if label == "jitter":
            jitter.append(out[0])
        return out
    M._rand = rand
    sim.at(0.0, "A", lambda t: M.start_hs(t, "by hand (N87)"))
    sim.run(until)

    def who(e):
        return "M" if e["from"] == "A" else "H"

    def sessions(m):
        return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(CK.age0(s), 3), round(s.established_at, 3),
                 s.erased] for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]

    def erasures(m):
        return [x for x in m.events if "erased" in x]
    return OrderedDict([
        ("path delay (s, each way)", LAT),
        ("INITs (t, from, what, lost)", [[e["t"], who(e), e["what"], e["lost"]] for e in sim.trace if is_init(e["packet"])]),
        ("RESPs (t, from, what, lost)", [[e["t"], who(e), e["what"], e["lost"]] for e in sim.trace if is_resp(e["packet"])]),
        ("what M sent (t, what, lost)", [[e["t"], e["what"], e["lost"]] for e in sim.trace if e["from"] == "A"]),
        ("what H sent (t, what, lost)", [[e["t"], e["what"], e["lost"]] for e in sim.trace if e["from"] == "B"]),
        ("M's sessions (index, kind, role, keys derived at, Established at, erased by the end)", sessions(M)),
        ("H's sessions (index, kind, role, keys derived at, Established at, erased by the end)", sessions(H)),
        ("M's handshake lines", [x for x in M.events if any(w in x for w in (
            "got RESP", "got ACK", "REKEY_AFTER", "INIT", "resend", "given up", "back-off", "tried again", "cookie"))]),
        ("M's erasures", erasures(M)), ("H's erasures", erasures(H)),
        ("the back-off's random bytes at M (each give-up's, in order)", jitter),
    ])


def first_two(x):
    m = x["M's sessions (index, kind, role, keys derived at, Established at, erased by the end)"]
    h = x["H's sessions (index, kind, role, keys derived at, Established at, erased by the end)"]
    # S1: M takes the RESP at 0.2 s and its age counts from then; H's end made by the CONF at 0.3 s; Established at M
    # at 0.4 s
    assert m[0][1:5] == ["normal", "i", 0.2, 0.4] and h[0][1:5] == ["normal", "r", 0.3, 0.3], x
    assert [r[0] for r in x["RESPs (t, from, what, lost)"] if r[1] == "H"][:1] == [0.1], x
    return m, h


def m_inits(x, t1=None):
    return sorted({i[0] for i in x["INITs (t, from, what, lost)"] if i[1] == "M" and (t1 is None or i[0] <= t1)})


def check_a(x):
    m, h = first_two(x)
    # REKEY_AFTER's INIT at 120.2 s, not 120.4 s; its RESP taken at 120.4 s; the session it makes renewed at 240.4 s;
    # no other INIT before 250 s
    assert m_inits(x) == [0.0, 120.2, 240.4], x
    assert [l.split()[0] for l in x["M's handshake lines"] if "timer: REKEY_AFTER" in l] == ["t=120.2", "t=240.4"], x
    s2 = [r for r in m if r[4] > 100.0 and r[4] < 200.0]
    assert len(s2) == 1 and s2[0][1:5] == ["normal", "i", 120.4, 120.6], x
    assert [r[0] for r in x["RESPs (t, from, what, lost)"] if r[1] == "H"] == [0.1, 120.3, 240.5], x
    assert not [i for i in x["INITs (t, from, what, lost)"] if i[1] == "H"], x


def check_b(x):
    m, h = first_two(x)
    lines = x["M's handshake lines"]
    # REKEY_AFTER's INIT at 120.2 s, resent, given up, tried again under the back-off; nothing answers
    assert m_inits(x, 180.2)[:2] == [0.0, 120.2], x
    assert [l.split()[0] for l in lines if "timer: REKEY_AFTER" in l][:1] == ["t=120.2"], x
    assert [l for l in lines if "resend" in l] and [l for l in lines if "given up" in l], x
    assert [l for l in lines if "tried again" in l], x
    assert [r for r in x["RESPs (t, from, what, lost)"] if r[1] == "H" and r[0] > 100.0 and not r[3]] == [], x
    # M erases S1 at 180.2 s, H its end at 180.3 s, each at 180 s of its own count
    s1m, s1h = m[0][0], h[0][0]
    em = [l for l in x["M's erasures"] if "REJECT_AFTER: session %s erased" % s1m in l]
    eh = [l for l in x["H's erasures"] if "REJECT_AFTER: session %s erased" % s1h in l]
    assert [l.split()[0] for l in em] == ["t=180.2"] and [l.split()[0] for l in eh] == ["t=180.3"], x
    assert not [l for l in x["M's erasures"] + x["H's erasures"]
                if s1m in l or s1h in l if l not in em + eh and float(l.split()[0][2:]) < 180.2], x


def n87():
    a, b = run(), run(lose_from=100.0, until=UNTIL_B)
    check_a(a)
    check_b(b)
    return OrderedDict([("id", "N87"), ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                        ("required", "M takes the RESP at 0.2 s and S1 is that old from then; H's end made by the CONF at "
                                     "0.3 s; S1 Established at M at 0.4 s. (a) REKEY_AFTER's INIT at 120.2 s, its RESP "
                                     "taken at 120.4 s, the session it makes renewed by an INIT at 240.4 s; no other INIT "
                                     "before 250 s. (b) REKEY_AFTER's INIT at 120.2 s, resent, given up, tried again under "
                                     "the back-off; nothing answers; M erases S1 at 180.2 s and H its end at 180.3 s"),
                        ("(a) nothing lost", a), ("(b) every datagram from 100 s lost", b)])


def set_n87():
    return OrderedDict([("what", "K5P draft 84: N87 (a session's age counts from its keys; clocked, 100 ms a datagram)"),
                        ("vectors", [n87()])])


SETS = [("n87-age-from-keys", set_n87)]


def main(out_dir):
    rec = n87()
    with open(os.path.join(out_dir, "n87-age-from-keys.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
