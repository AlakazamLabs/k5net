"""Relay draft 20 (K5P draft 86, §4.8): EN40, a removed path's small_path mark is forgotten; the cookie for its name is
kept (§3, "Another set_no"), stepped.

EN38's world (k5pref.relay18): A holds a set for {A, B} at the hub, its path Validated, send_id S and recv_id R, and a
cookie (made at 1 s) and a small_path mark under S's name, in A's K5P machine (a clocked one, k5pref.clock, whose paths
these are). A grant made by hand arrives at 2 s with another set_no. (a) EN38 (a)'s grant (send_id S, a new recv_id
R'), its size 1440. (b) The same, its size 1232. (c) EN39 (c)'s world and grant (two lanes; lane 1 given S and R, lane 0
a new S' and R'), its size 1440. At 3 s A starts a handshake whose packets go to S's name (K5P's address for that path),
and the record says whether the INIT goes whole or as fragments and whether its mac2 is from the cookie."""

from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from .clock import Sim as KSim
from .handshake import MAC
from .relay18 import next_set_no
from .relay19 import granted_ids
from .wire import T_FRAG, T_INIT, rep

H = bytes.hex
def cookie():
    """The cookie A holds for S's name before the grant (16 bytes), stated in the record."""
    return rep(0xC0, 16)
SIZES = {"a": 1440, "b": 1232, "c": 1440}


def held(A, name, now):
    c = A.cookie_for(name, now)
    return OrderedDict([("the cookie", H(c) if c else None), ("the small_path mark", A.is_small(name, now))])


def run(case):
    NEW_S, NEW_R, _r1 = granted_ids()
    COOKIE = cookie()
    I, R, hub, hub_addr, pa, pb = X._world()
    lanes = 2 if case == "c" else 1
    X._open(I, R, hub, pa, pb, lanes)
    key = (X.HUB, R.peer_id)
    for n in range(lanes):
        pa.paths[key + (n,)] = "Validated"
    old = list(pa.sets[key]["ids"])
    S, Rr = old[0]
    A = KSim().A
    name = RL.source_name(X.HUB, R.peer_id, S)
    A.cookies[name] = (COOKIE, 1.0)
    A.small[name] = 1.0
    pa.k5p = A
    before = held(A, name, 2.0)
    ids = [(S, rep(0x63, 8))] if case in "ab" else [(NEW_S, NEW_R), (S, Rr)]
    n = len(pa.log)
    g = RL.f_grant(0, R.peer_id, lanes, SIZES[case], next_set_no(pa.sets[key]["set_no"]), ids)
    pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g, 2.0)
    under = [k[2] for k, p in pa.path_of.items() if k[:2] == key and (p[1], 0) == name]
    after = held(A, name, 2.0)
    A.peer_addr = name
    out = A.start_hs(3.0, "by hand (EN40)")
    kinds = [p[0] for _d, p in out]
    if kinds == [T_INIT]:
        form = "whole"
    elif kinds and all(k == T_FRAG for k in kinds):
        form = "fragments (%d)" % len(kinds)
    else:
        form = "other: %s" % [d for d, _p in out]
    whole = A.hs.init_packet(A.hs.cookie)            # the INIT sent whole, or the one its fragments carry
    mac2 = whole[-16:]
    return OrderedDict([
        ("the grant's size", SIZES[case]),
        ("under S's name before the grant (2 s)", before),
        ("the old path under S's name (number)", 1),
        ("the lane whose new path sends under S's name, and its path", [under, [pa.path_of[key + (u,)][0] for u in under]]),
        ("under S's name after the grant's step (2 s)", after),
        ("A's relay log for the grant", pa.log[n:]),
        ("the INIT sent under S's name at 3 s", OrderedDict([
            ("packets", [d for d, _p in out]), ("goes", form),
            ("mac2", H(mac2)), ("mac2 from that cookie", mac2 == MAC(COOKIE, whole[:-16])),
            ("mac2 zero", mac2 == bytes(16))])),
    ])


def check(case, x):
    COOKIE = cookie()
    assert x["under S's name before the grant (2 s)"] == OrderedDict([("the cookie", H(COOKIE)),
                                                                       ("the small_path mark", True)]), x
    lane, path = x["the lane whose new path sends under S's name, and its path"]
    assert lane == ([1] if case == "c" else [0]) and path[0] != 1, x               # a new path under S's name
    after = x["under S's name after the grant's step (2 s)"]
    init = x["the INIT sent under S's name at 3 s"]
    assert after["the cookie"] == H(COOKIE) and init["mac2 from that cookie"], x   # the cookie kept, mac2 from it
    if case == "b":
        # the mark set again in that step, from the grant's size (below 1400): the INIT goes as fragments
        assert after["the small_path mark"] is True and init["goes"].startswith("fragments"), x
        assert any("small_path mark set" in l for l in x["A's relay log for the grant"]), x
    else:
        assert after["the small_path mark"] is False and init["goes"] == "whole", x
        assert any("mark under its send name forgotten" in l for l in x["A's relay log for the grant"]), x


def en40():
    cases = OrderedDict()
    for c, title in (("a", "(a) EN38 (a)'s grant, size 1440"), ("b", "(b) the same, size 1232"),
                     ("c", "(c) EN39 (c)'s world and grant, size 1440")):
        x = run(c)
        check(c, x)
        cases[title] = x
    a, b, c = cases.values()
    return RC.rec("EN40", __doc__.split("\n\n", 1)[1].replace("\n", " "),
                  "in each the old path under S's name is removed and a new path sends under that name. (a) no "
                  "small_path mark for S's name from the step the old path is removed, the cookie still held: an INIT "
                  "under that name goes whole, with mac2 from that cookie (younger than 120 s). (b) the mark set again in "
                  "that step from the grant's size (below 1400), the cookie kept: an INIT goes as fragments under it. "
                  "(c) as (a), for lane 1's new path",
                  "(a) path %d under S's name; mark %s, cookie kept; the INIT %s, mac2 from the cookie %s. (b) path %d; "
                  "mark %s (set from size 1232), cookie kept; the INIT %s, mac2 from the cookie %s. (c) lane 1's path "
                  "%d; mark %s, cookie kept; the INIT %s, mac2 from the cookie %s"
                  % tuple(v for x in (a, b, c) for v in (
                      x["the lane whose new path sends under S's name, and its path"][1][0],
                      x["under S's name after the grant's step (2 s)"]["the small_path mark"],
                      x["the INIT sent under S's name at 3 s"]["goes"],
                      x["the INIT sent under S's name at 3 s"]["mac2 from that cookie"])),
                  cases=cases)


RECORDS = (en40,)


def relay_draft_20():
    return OrderedDict([("what", "relay draft 20 (and K5P draft 86, §4.8): EN40"), ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-draft-20", relay_draft_20)]
