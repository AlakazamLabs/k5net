"""K5P draft 91, row N93: a first attempt that a normal session overtakes (§9.1), on the clock.

The reference's clocked machines (k5pref.clock): B is R (§8.2: the smaller peer_id) and A is O; every packet takes 1 ms.
They hold no pair key and no session, except in (d). (a) R has something to send O at 0 s and starts a handshake; every
datagram R sends before 100 ms is lost. O has something to send R at 100 ms. To 10 s. (b) As (a), and R is made to start
a handshake by hand at 500 ms. (c) The roles the other way: O starts at 0 s, what O sends before 100 ms is lost, and R
starts at 100 ms. (d) R and O hold a pair key, young at both (made at 0 s), and no session; each has something to send
the other at 0 s; O's RESP of 1 ms is held 5 ms more. (a) to (c) run to 10 s, (d) to 1 s."""

import json
import os
from collections import OrderedDict

from . import clock as CK
from .pairkey import pair_key_id
from . import stated as ST
from .wire import rep

LAT = 0.001
END = {"(a)": 10.0, "(b)": 10.0, "(c)": 10.0, "(d)": 1.0}
PROBE = 0.111                    # just after 110 ms: what restricted sessions exist at each end


def key_d():
    """(d)'s pair key, held at both ends from 0 s (made in the record, which states it)."""
    return rep(0x93, 32)


def watch_starts(m, out):
    """Each handshake the machine starts: (t, its number, the reason, the pair_key_id its INIT names)."""
    orig = m.start_hs

    def start(now, reason, *a, **k):
        before = m.hs
        r = orig(now, reason, *a, **k)
        if m.hs is not None and m.hs is not before:
            out.append([now, m.hs.k, reason, m.hs.pair_key_id.hex()])
        return r
    m.start_hs = start


def normal_sessions(m):
    """Every normal session the machine made, in the order each became Established: (index, Established at, erased)."""
    ss = sorted((s for s in m.sessions.values() if s.kind == "normal" and getattr(s, "established_at", None) is not None),
                key=lambda s: s.established_at)
    return [[s.local_index.hex(), s.established_at, bool(s.erased)] for s in ss]


def live_restricted(m):
    return [s.local_index.hex() for s in m.live() if s.kind == "restricted"]


def sent(sim, frm, kinds=("INIT", "cookie request")):
    """(t, what, lost) for every handshake datagram the machine sent."""
    return [[e["t"], e["what"], e["lost"]] for e in sim.trace if e["from"] == frm and e["what"].startswith(kinds)]


def lines(m, *words):
    return [l for l in (" ".join(str(x) for x in ev) if isinstance(ev, (list, tuple)) else str(ev) for ev in m.events)
            if any(w in l for w in words)]


def run(case):
    sim = CK.Sim(latency=LAT)
    O, R = sim.A, sim.B
    assert R.role == "R" and O.role == "O" and R.me.peer_id < O.me.peer_id
    starts = OrderedDict([("O", []), ("R", [])])
    watch_starts(O, starts["O"])
    watch_starts(R, starts["R"])
    if case in ("(a)", "(b)"):
        sim.lose = lambda t, frm, desc: frm == "B" and t < 0.1
        sim.at(0.0, "B", R.send_ip)
        sim.at(0.1, "A", O.send_ip)
        if case == "(b)":
            sim.at(0.5, "B", lambda t: R.start_hs(t, "by hand (N93 (b))"))
    elif case == "(c)":
        sim.lose = lambda t, frm, desc: frm == "A" and t < 0.1
        sim.at(0.0, "A", O.send_ip)
        sim.at(0.1, "B", R.send_ip)
    else:
        kd = key_d()
        for m in (O, R):
            m.store.current = (kd, pair_key_id(kd))
            m.pk.state, m.pk.key_made_at = "Idle", 0.0
        held = []

        def delay(t, frm, desc):
            if frm == "A" and desc == "RESP" and CK.ms(t) == 1 and not held:
                held.append(t)
                return 0.005
            return 0.0
        sim.delay = delay
        sim.at(0.0, "A", O.send_ip)
        sim.at(0.0, "B", R.send_ip)
    probe = OrderedDict()

    def look(t):
        probe["t"] = t
        probe["restricted sessions alive (O, R)"] = [live_restricted(O), live_restricted(R)]
        probe["R's handshake under way"] = R.hs.k if R.hs is not None else None
        return []
    sim.at(PROBE if case != "(d)" else 0.004, "B", look)
    sim.run(END[case])
    out = OrderedDict()
    if case == "(d)":
        out[ST.KEY] = ST.given((ST.STARTING_PAIR_KEY, key_d()), ("its pair_key_id (8 bytes)", pair_key_id(key_d())))
    out.update([
        ("handshakes started (t, number, reason, the pair_key_id its INIT names)", starts),
        ("handshake datagrams O sent (t, what, lost)", sent(sim, "A")),
        ("handshake datagrams R sent (t, what, lost)", sent(sim, "B")),
        ("normal sessions, in the order Established (index, t, erased by the end): O", normal_sessions(O)),
        ("normal sessions, in the order Established (index, t, erased by the end): R", normal_sessions(R)),
        ("own handshake erased or abandoned (O)", lines(O, "erased own handshake", "abandoned own handshake")),
        ("own handshake erased or abandoned (R)", lines(R, "erased own handshake", "abandoned own handshake")),
        ("give-ups (O, R)", [[l for _t, l in O.fired if "given up" in l], [l for _t, l in R.fired if "given up" in l]]),
        ("back-off at the end (O, R): the next wait, and not before", [[O.backoff, O.not_before], [R.backoff, R.not_before]]),
        ("PK_PING sent (t, from)", [[e["t"], e["from"]] for e in sim.trace if e["what"] == "PK_PING"]),
        ("probe", probe),
        ("pair key at the end (O, R)", [O.store.current[1].hex() if O.store.current else None,
                                        R.store.current[1].hex() if R.store.current else None]),
    ])
    out.update(CK.summary(sim))
    return out


def ts(rows):
    return [r[1] for r in rows]


def check(case, x):
    st = x["handshakes started (t, number, reason, the pair_key_id its INIT names)"]
    so, sr = x["handshake datagrams O sent (t, what, lost)"], x["handshake datagrams R sent (t, what, lost)"]
    no = x["normal sessions, in the order Established (index, t, erased by the end): O"]
    nr = x["normal sessions, in the order Established (index, t, erased by the end): R"]
    eo, er = x["own handshake erased or abandoned (O)"], x["own handshake erased or abandoned (R)"]
    key = x["pair key at the end (O, R)"]
    z = "00" * 8
    assert key[0] == key[1] and key[0] is not None, x["pair key at the end (O, R)"]
    if case in ("(a)", "(b)"):
        # R's first attempt names no key and is lost; O's of 100 ms makes the restricted session O initiated
        assert st["R"][0][:1] == [0.0] and st["R"][0][3] == z, st
        assert st["O"][0][0] == 0.1 and st["O"][0][3] == z, st
        # the exchange commits on it and O starts the handshake §8.5 asks for at 106 ms, naming the new key
        assert [s[0] for s in st["O"]] == [0.1, 0.106] and st["O"][1][2] == "§8.5" and st["O"][1][3] == key[0], st
        assert ts(no)[:1] == [0.11] and ts(nr)[:1] == [0.109], (no, nr)
        # at 109 ms R erases its handshake of 0 s, whose INIT names no key, though R's peer_id is the smaller
        assert len(er) == 1 and er[0].startswith("t=0.109 erased own handshake") and "names no pair key" in er[0], er
        assert eo == [], eo
        # R sends no INIT and no cookie request at 1 s and nothing at 3 s; gives nothing up at 5 s
        r_hs = [r for r in sr if r[0] < 0.5]
        assert r_hs == [[0.0, r_hs[0][1], True]] and r_hs[0][1].startswith("INIT"), sr
        assert x["give-ups (O, R)"] == [[], []], x["give-ups (O, R)"]
        assert x["probe"]["restricted sessions alive (O, R)"] == [[], []], x["probe"]
        assert x["PK_PING sent (t, from)"] == [], x["PK_PING sent (t, from)"]
        if case == "(a)":
            assert sr == r_hs, sr
            # at 10 s each end holds the one normal session
            for v in (x["sessions at the end"]["A"], x["sessions at the end"]["B"]):
                assert len(v["live"]) == 1 and v["live"][0][1] == "normal", v
        else:
            # the start by hand is taken at 500 ms; its INIT names the new key; O answers with the restricted flag
            # clear; a second normal session at O at 503 ms and at R at 504 ms (derived: 1 ms a packet)
            assert [s[0] for s in st["R"]] == [0.0, 0.5] and st["R"][1][3] == key[0], st
            assert [r[0] for r in sr] == [0.0, 0.5] and not sr[1][2], sr
            assert ts(no) == [0.11, 0.503] and ts(nr) == [0.109, 0.504], (no, nr)
    elif case == "(c)":
        assert st["O"][0][:1] == [0.0] and st["O"][0][3] == z, st
        assert [s[0] for s in st["R"]] == [0.1, 0.106] and st["R"][1][2] == "§8.5" and st["R"][1][3] == key[0], st
        # its normal session is Established at O at 109 ms, where O erases its handshake of 0 s, and at R at 110 ms
        assert ts(no)[:1] == [0.109] and ts(nr)[:1] == [0.11], (no, nr)
        assert len(eo) == 1 and eo[0].startswith("t=0.109 "), eo
        assert er == [], er
        # O sends nothing at 1 s
        assert so == [[0.0, so[0][1], True]], so
        assert x["give-ups (O, R)"] == [[], []], x["give-ups (O, R)"]
    else:
        # the starting key is stated (its 32 bytes), and its id is what each INIT of 0 s names
        sk = bytes.fromhex(x[ST.KEY][ST.STARTING_PAIR_KEY])
        assert len(sk) == 32 and pair_key_id(sk).hex() == x[ST.KEY]["its pair_key_id (8 bytes)"] == key[0], x[ST.KEY]
        assert [s[:1] + s[3:] for s in st["O"]] == [[0.0, key[0]]] and [s[:1] + s[3:] for s in st["R"]] == [[0.0, key[0]]], st
        # O's CONF makes a normal session at R at 3 ms, while R's own handshake is in AwaitResp; R keeps it
        assert ts(nr) == [0.003, 0.009] and ts(no) == [0.004, 0.008], (no, nr)
        assert x["probe"]["R's handshake under way"] == st["R"][0][1], x["probe"]
        assert er == [] and eo == [], (eo, er)
        # each end holds both, the newer current and the older previous
        for v, n in ((x["sessions at the end"]["A"], no), (x["sessions at the end"]["B"], nr)):
            assert v["current"].hex() == n[1][0] and [p.hex() for p in v["previous"]] == [n[0][0]], (v, n)


REQUIRED = OrderedDict([
    ("(a)", "O's INIT of 100 ms makes the restricted session O initiated, the exchange commits on it, and O starts the "
            "handshake §8.5 asks for at 106 ms, naming the new key. Its normal session is Established at R at 109 ms and "
            "at O at 110 ms, and the restricted session is erased at each end then. At 109 ms R erases its handshake of "
            "0 s, whose INIT names no key, though R's peer_id is the smaller: R sends no INIT and no cookie request at 1 s "
            "and nothing at 3 s, gives nothing up at 5 s (its count of give-ups is 0), and no restricted session exists at "
            "either end after 110 ms and no PK_PING is sent. At 10 s each end holds the one normal session"),
    ("(b)", "the start by hand is taken at 500 ms: R's INIT of 500 ms names the new key, O answers it with the restricted "
            "flag clear, and a second normal session is Established at O at 503 ms and at R at 504 ms"),
    ("(c)", "R's INIT of 100 ms makes the restricted session, the exchange commits, and R starts the handshake §8.5 asks "
            "for at 106 ms; its normal session is Established at O at 109 ms, where O erases its handshake of 0 s, and at "
            "R at 110 ms; O sends nothing at 1 s"),
    ("(d)", "O's CONF makes a normal session at R at 3 ms, while R's own handshake is in AwaitResp. R keeps it. O's RESP "
            "arrives at 7 ms, R sends its CONF, and the second normal session is Established at O at 8 ms and at R at "
            "9 ms; each end holds both, the newer current and the older previous"),
])


def n93():
    cases = OrderedDict()
    for case in ("(a)", "(b)", "(c)", "(d)"):
        x = run(case)
        check(case, x)
        cases[case] = x
    return OrderedDict([
        ("id", "N93"),
        ("rows", "N93 (K5P draft 91, §9.1: a handshake a normal session has overtaken is erased)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", [
            "(b)'s 503 and 504 ms are derived, not stated by the row's inputs: the start by hand at 500 ms and 1 ms a "
            "packet give O the CONF at 503 ms and R the first packet on the session at 504 ms",
            "'something to send' is §10's IP packet given to the machine (TMachine.send_ip): with no session it is "
            "dropped and a handshake starts; the start by hand is TMachine.start_hs with a reason that begins 'by hand'",
            "(d): 'young at both' is a pair key made at 0 s at each end (no PK_REQ for its age); 'O's RESP of 1 ms is 5 ms "
            "late' is that one packet held 5 ms more on its way",
            "(c): O's handshake of 0 s goes by the row above the new one (O's peer_id is the greater) before the new row "
            "is read, so its line is that row's; the row says the two agree",
            "the machine reads 'the key it would name at that instant' once the CONF's step is done: after a pending key "
            "is committed (O) and after the session's becoming Established takes R out of Done (§8.4), SPEC-QUESTIONS "
            "Q-N93-1. No case of N93 turns on it; N59 under draft 91, the row's stale-key case (draft 92), does"]),
        ("cases", cases),
    ])


def set_n93():
    return OrderedDict([("what", "K5P draft 91: N93 (a first attempt that a normal session overtakes; clocked, 1 ms a "
                                 "packet)"),
                        ("vectors", [n93()])])


SETS = [("n93-overtaken-handshake", set_n93)]


def main(out_dir):
    rec = n93()
    with open(os.path.join(out_dir, "n93-overtaken-handshake.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
