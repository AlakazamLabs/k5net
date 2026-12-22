"""K5P draft 85, row N88: a give-up after DEAD_AFTER's run is over (§9.1, §5), on the clock.

N85's world (k5pref.n85: a member M and a hub H, every packet 1 ms): M's session of 0 s with H is current and dead, and
its run ended with the control-only session of 20 s. Its age counts from the RESP M took at 0.002 s (K5P draft 84), so it
is 120 s old at 120.002 s. (a) Nothing M sends arrives from 120.002 s until 125.502 s. (b) At 40 s M starts a handshake
with H by hand, and nothing M sends from 40 s until 45.5 s arrives. Each runs to 250 s."""

import json
import os
from collections import OrderedDict

from . import handgiven as HG
from . import n85 as N85

UNTIL = N85.UNTIL


def lost_from(t0, t1):
    return lambda t, frm, desc: frm == "A" and t0 <= t < t1


def started(x):
    """Each handshake M starts: [t, its number, the rule that started it] from M's 'INIT (handshake k, why)' lines."""
    out = []
    for l in x["M's lines"]:
        if " INIT (handshake " in l:
            t, rest = l.split(" ", 1)
            k, why = rest.split("(handshake ", 1)[1].rsplit("), names", 1)[0].split(", ", 1)
            out.append([float(t[2:]), int(k), why])
    return out


def inits(x):
    return [[e[0], e[1]] for e in x["what M sent H (t, what)"] if e[1].startswith("INIT")]


def wait_ms(b, w=1000):
    return (w * b) // 1020                       # §9.1: the added part, floor(w × b / 1020) ms


def m_sessions(x):
    return x["M's sessions (index, kind, Established at, erased by the end, role, keys derived at)"]


def check_a(x):
    st = started(x)
    gives = [l.split()[0] for l in x["M's lines"] if "given up" in l]
    assert gives == ["t=125.002"], x
    b = x["the back-off's random bytes at M (each wait's, in order)"]
    assert len(b) == 1, x
    again = round(126.002 + wait_ms(b[0]) / 1000.0, 3)
    assert 126.002 <= again <= 126.252, x
    # the INIT for REKEY_AFTER at 120.002 s, resent 1 s and 3 s later; one handshake when the wait is over, and no
    # second: REKEY_AFTER's, tried again
    assert [i for i in inits(x) if 100 < i[0] < 200] == [[120.002, "INIT (handshake 4)"],
                                                          [121.002, "INIT resend (handshake 4)"],
                                                          [123.002, "INIT resend (handshake 4)"],
                                                          [again, "INIT (handshake 5)"]], x
    assert [s[2] for s in st] == ["by hand (N88)", "control §7: its own notice sent to H", "DEAD_AFTER",
                                  "rekey (hub)", "rekey (hub), again", "rekey (hub)"], st
    assert [s[0] for s in st][3:5] == [120.002, again], st
    assert not [l for l in x["M's lines"] if "DEAD_AFTER retry" in l], x
    # answered with the door; the session of 0 s erased at its REJECT_AFTER; the next handshake is the control-only
    # session's own REKEY_AFTER, 120 s after its keys
    ms = m_sessions(x)
    made = [r for r in ms if again < r[2] < again + 1]
    assert len(made) == 1 and made[0][1] == "control-only", x
    assert [l for l in x["M's lines"] if "REJECT_AFTER: session %s erased" % ms[0][0] in l][0].startswith("t=180.002 "), x
    assert st[5][0] == round(made[0][5] + 120.0, 3), st


def check_b(x):
    st = started(x)
    assert [l.split()[0] for l in x["M's lines"] if "given up" in l] == ["t=45"], x
    # the INIT of 40 s resent at 41 s and 43 s, given up at 45 s; no handshake follows it: M's next INIT is
    # REKEY_AFTER's, when the session of 0 s is 120 s old
    assert [i for i in inits(x) if 30 < i[0] < 200] == [[40.0, "INIT (handshake 4)"], [41.0, "INIT resend (handshake 4)"],
                                                         [43.0, "INIT resend (handshake 4)"],
                                                         [120.002, "INIT (handshake 5)"]], x
    assert [s[2] for s in st] == ["by hand (N88)", "control §7: its own notice sent to H", "DEAD_AFTER",
                                  "by hand (N88)", "rekey (hub)", "rekey (hub)"], st
    assert not [l for l in x["M's lines"] if "DEAD_AFTER retry" in l], x
    ms = m_sessions(x)
    assert [l for l in x["M's lines"] if "REJECT_AFTER: session %s erased" % ms[0][0] in l][0].startswith("t=180.002 "), x


def n88():
    a = N85.run(lose=lost_from(120.002, 125.502), row="N88")
    b = N85.run(lose=lost_from(40.0, 45.5), hand_at=40.0, row="N88")
    check_a(a)
    check_b(b)
    for x in (a, b):
        x["the handshakes M starts (t, number, the rule that started it)"] = started(x)
    return OrderedDict([("id", "N88"), ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                        (HG.KEY, N85.hand("(a)") + N85.hand("(b)")),
                        ("required", "(a) the INIT for REKEY_AFTER resent 1 s and 3 s later, given up 5 s after it started; "
                                     "one handshake 1 s to 1.25 s after the give-up (here 1 s + floor(1000 b / 1020) ms, b "
                                     "the random byte recorded), and no second: REKEY_AFTER's, tried again; answered with "
                                     "the door; no other handshake for that session, which is erased at its REJECT_AFTER. "
                                     "(b) the INIT of 40 s resent at 41 s and 43 s, given up at 45 s; no handshake follows "
                                     "it: M's next INIT is REKEY_AFTER's, at 120.002 s"),
                        ("(a) M's packets lost from 120.002 s to 125.502 s", a),
                        ("(b) a handshake by hand at 40 s, M's packets lost from 40 s to 45.5 s", b)])


def set_n88():
    return OrderedDict([("what", "K5P draft 85: N88 (a give-up after DEAD_AFTER's run is over; clocked)"),
                        ("vectors", [n88()])])


SETS = [("n88-give-up-after-run", set_n88)]


def main(out_dir):
    rec = n88()
    with open(os.path.join(out_dir, "n88-give-up-after-run.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec
