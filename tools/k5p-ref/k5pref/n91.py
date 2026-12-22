"""K5P draft 88, row N91: an INIT in a suite the responder does not list, and one in a suite it lists that is not the
pair's (§4.1 step 1), stepped.

V1's identities and inputs (k5pref.vectors). (a) B lists suite 2 alone and is not under load. It is given V1's INIT of
suite 1, whole, with a good mac1 (and mac2 zero), from V1's initiator address, which holds no cookie; then V1's INIT of
suite 2 from the same address (the same E_i: V1's two suites share e_i). (b) A and B both list both suites; B is given
V1's INIT of suite 2. The two INITs are given 1 ms apart."""

from collections import OrderedDict

from . import fixtures as F
from . import suites as SU
from . import vectors as V
from .wire import Drop, T_RESP, T_COOKIE

H = bytes.hex


def state(resp, E_i):
    """What a dropped INIT must leave unchanged: the budgets, the load meter, the duplicate filter, the answers made."""
    return OrderedDict([
        ("source budget buckets", sum(len(t) for t in resp.source.tables.values())),
        ("INITs counted for the load rule", len(resp.step5_times)),
        ("INITs that began step 5", resp.step5_runs),
        ("duplicate-filter entries", len(resp.filter.entries)),
        ("the filter holds this E_i", E_i in resp.filter.entries),
        ("sessions", len(resp.sessions)),
    ])


def give(resp, pkt, t):
    try:
        out = resp.handle_init(pkt, F.src, t)
    except Drop as d:
        return OrderedDict([("answer", None), ("dropped at", d.step), ("why", str(d))])
    (ans, dst), = out
    kind = {T_RESP: "RESP", T_COOKIE: "cookie reply"}.get(ans[0], "type 0x%02x" % ans[0])
    return OrderedDict([("answer", kind), ("suite of the answer", ans[2] if ans[0] == T_RESP else None),
                        ("to", "V1's initiator address" if dst == F.src else repr(dst)), ("bytes", H(ans))])


def run_a():
    I, R = V.identities()
    b = V.make_responder(R, V.roster_of(I, R), suites=(2,))
    i1, i2 = V.make_initiator(1, I, R.S).init_packet(), V.make_initiator(2, I, R.S).init_packet()
    E_i = i1[8:40]
    assert E_i == i2[8:40] and i1[1384:1400] == bytes(16)
    before = state(b, E_i)
    first = give(b, i1, 0.0)
    between = state(b, E_i)
    second = give(b, i2, 0.001)
    after = state(b, E_i)
    return OrderedDict([
        ("B's list", SU.text(b.suites)),
        ("B under load", b.under_load(0.0)),
        ("the INIT of suite 1 (V1's)", OrderedDict([("suite byte", i1[2]), ("E_i", H(E_i)), ("bytes", H(i1))])),
        ("the INIT of suite 2 (V1's)", OrderedDict([("suite byte", i2[2]), ("E_i", H(i2[8:40])), ("bytes", H(i2))])),
        ("B's state before", before),
        ("0 s: the INIT of suite 1", first),
        ("B's state after the INIT of suite 1", between),
        ("0.001 s: the INIT of suite 2, same E_i", second),
        ("B's state after the INIT of suite 2", after),
    ])


def run_b():
    I, R = V.identities()
    b = V.make_responder(R, V.roster_of(I, R), suites=(1, 2))
    i2 = V.make_initiator(2, I, R.S).init_packet()
    return OrderedDict([
        ("A's list and B's list", [SU.text((1, 2)), SU.text(b.suites)]),
        ("the suite A's rule gives the pair (§4.1)", SU.offer((1, 2), (1, 2))),
        ("0 s: V1's INIT of suite 2", give(b, i2, 0.0)),
    ])


def check_a(x):
    first, second = x["0 s: the INIT of suite 1"], x["0.001 s: the INIT of suite 2, same E_i"]
    # the first dropped at step 1: no RESP and no cookie reply, no budget charged, the filter does not take its E_i
    assert first["answer"] is None and first["dropped at"] == "4.1/1", x
    assert x["B's state after the INIT of suite 1"] == x["B's state before"], x
    assert not x["B's state after the INIT of suite 1"]["the filter holds this E_i"] and not x["B under load"], x
    # the second, with the same E_i, answered as a new INIT
    assert second["answer"] == "RESP" and second["suite of the answer"] == 2, x
    assert x["B's state after the INIT of suite 2"]["the filter holds this E_i"], x
    assert x["B's state after the INIT of suite 2"]["INITs that began step 5"] == 1, x


def check_b(x):
    ans = x["0 s: V1's INIT of suite 2"]
    assert x["the suite A's rule gives the pair (§4.1)"] == 1, x
    assert ans["answer"] == "RESP" and ans["suite of the answer"] == 2, x                # not asked for the pair's suite


def n91():
    a, b = run_a(), run_b()
    check_a(a)
    check_b(b)
    v1_resp_2 = a["0.001 s: the INIT of suite 2, same E_i"]["bytes"] == b["0 s: V1's INIT of suite 2"]["bytes"]
    return OrderedDict([
        ("id", "N91"), ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) the first is dropped at step 1: no RESP and no cookie reply, no budget charged, and the "
                     "duplicate filter does not take its E_i; the second, with the same E_i, is answered as a new INIT. "
                     "(b) answered, with a RESP in suite 2: the responder does not ask for the pair's suite"),
        ("observed", "(a) the INIT of suite 1 dropped at %s (%s): no answer; budgets, load meter, filter and sessions "
                     "unchanged, the E_i not in the filter; the INIT of suite 2 answered with a RESP in suite 2, the E_i "
                     "then in the filter. (b) a RESP in suite 2. The two RESPs of suite 2 are the same bytes: %s"
                     % (a["0 s: the INIT of suite 1"]["dropped at"], a["0 s: the INIT of suite 1"]["why"], v1_resp_2)),
        ("cases", OrderedDict([("(a) B lists suite 2 alone", a), ("(b) both list both suites", b)])),
    ])


def set_n91():
    return OrderedDict([("what", "K5P draft 88: N91 (an INIT in a suite the responder does not list, and one in a suite "
                                 "it lists that is not the pair's; stepped)"), ("vectors", [n91()])])


SETS = [("n91-responder-suites", set_n91)]
