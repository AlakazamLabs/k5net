"""Control draft 139, row CN198: a machine that is not in the roster it holds (§6.3 rule 6, §2.4), on the K5P clock
(k5pref.clock) with N94's world (n94n97.world): each run is the removed machine and one peer, every packet 1 ms on its
way; a pair key and a normal session from a handshake the removed machine began at 0 s.

(a) Member M with its hub H; and, a second run, M with a member Q, M also holding a hint for Q (its last address). At
1 s M applies the entry that removes it (0x02); H and Q apply it at 1.5 s. At 1.2 s, before it has applied it, Q starts a
handshake with M by hand. At 2 s M has an IP packet for its peer. (b) As (a) with H, the cause being CN196 (c)'s: a 0x04
replaces M's device key by one M does not hold, with §3.4's alarm. (c) As (a), but the machine removed is a hub G: G with
another hub H, and G with a member Q. (d) After (a)'s run with H: at 3 s M, with a new device key, is given an invite and
starts its join handshake with H (K5P §4.9); at 4 s M holds a roster that lists it (§9.2 step 7). Each run goes to 5 s."""

import json
import os
from collections import OrderedDict

from ..handshake import join_keys
from ..responder import Invite
from .. import fixtures as F
from .. import n94n97 as N
from .. import stated as ST
from ..wire import T_INIT, rep

ADDR_Q = "198.18.0.2:51820"


def run(hubs, peer_starts=False, why="an entry removes it (0x02)", alarm=None, join=False):
    sim, R, P = N.world(0.001, hubs)            # R: the machine removed (A); P: its peer (B)
    if "B" not in hubs:
        R.hint = ADDR_Q                         # its peer is a member: M holds a hint for it
    admits = []
    sim.at(0.0, "A", lambda t: R.start_hs(t, "by hand: the contact of 0 s"))

    def removed(t):
        if alarm:
            R.alarms.append((alarm, None))
        return R.removed_from_roster(t, why)
    sim.at(1.0, "A", removed)
    if peer_starts:
        sim.at(1.2, "B", lambda t: P.start_hs(t, "by hand, before it has applied the removal"))
    sim.at(1.5, "B", lambda t: P.peer_suspended(t, removed=True))
    sim.at(2.0, "A", lambda t: R.send_ip(t))
    sim.at(2.5, "A", lambda t: (admits.append([t, R.resp.roster.admit(R.peer.peer_id, R.resp.is_hub)]), [])[1])
    if join:
        invite_id, join_psk = join_keys(F.network_id, F.join_code)

        def go(t):
            P.resp.invites[invite_id] = Invite(invite_id, join_psk)
            R.join_code = F.join_code
            return R.start_hs(t, "by hand: its join, with a new device key (§9.2)")
        sim.at(3.0, "A", go)
        sim.at(4.0, "A", lambda t: R.listed_again(t))
        sim.at(4.5, "A", lambda t: (admits.append([t, R.resp.roster.admit(R.peer.peer_id, R.resp.is_hub)]), [])[1])
    sim.run(5.0)

    def sessions(m):
        return [[s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: s.est_order) if s.established_at is not None]
    inits = [[round(e["t"], 3), "removed" if e["from"] == "A" else "peer", e["what"].split(" (")[0]]
             + (["dropped: " + e["dropped at the receiver"]] if "dropped at the receiver" in e else [])
             for e in sim.trace if e["packet"][0] == T_INIT]
    return OrderedDict([
        ("INITs (t, by, what, dropped at the receiver)", inits),
        ("the removed machine's sessions (index, kind, Established at, erased by the end)", sessions(R)),
        ("its peer's sessions (index, kind, Established at, erased by the end)", sessions(P)),
        ("the removed machine at the end: pair key, hint", [R.store.current is not None, getattr(R, "hint", None)]),
        ("its peer at the end: pair key", P.store.current is not None),
        ("the removed machine's admit for its peer (t, answer)", admits),
        ("alarms at the removed machine", [str(a[0]) for a in R.alarms]),
        ("the removed machine's lines", [x for x in R.events if "draft 139" in x or "§2.4" in x or "removed" in x]),
        ("its peer's lines", [x for x in P.events if "removed" in x or "erased" in x]),
    ])


def erased_at(x, t):
    return [l for l in x["the removed machine's lines"] if l.startswith("t=%g " % t) and "erased the" in l]


def check(x, join=False, peer_starts=False, alarm=False):
    rs = x["the removed machine's sessions (index, kind, Established at, erased by the end)"]
    ps = x["its peer's sessions (index, kind, Established at, erased by the end)"]
    if not join:
        assert rs and all(s[3] for s in rs), rs                         # every session erased, a hub's as any other
        assert ps and all(s[3] for s in ps), ps                         # and the peer's end too: nothing at one end
    assert erased_at(x, 1) or not rs, x                                 # in the step that removes it
    assert x["the removed machine at the end: pair key, hint"][1] is None, x
    if not join:
        assert x["the removed machine at the end: pair key, hint"] == [False, None], x
    assert [a[1] for a in x["the removed machine's admit for its peer (t, answer)"]][:1] == ["no"], x
    ins = x["INITs (t, by, what, dropped at the receiver)"]
    assert not [i for i in ins if i[1] == "removed" and 1.0 <= i[0] < 3.0], ins          # starts none
    if peer_starts:
        got = [i for i in ins if i[1] == "peer" and i[0] == 1.2]
        assert got and got[0][-1].startswith("dropped"), ins                            # answers none
    if alarm:
        assert x["alarms at the removed machine"], x
    if join:
        assert [i for i in ins if i[1] == "removed" and i[0] == 3.0], ins               # the join is not held back
        assert [s for s in rs if s[1] == "join" and not s[3]], rs                       # H answered it
        assert x["the removed machine's admit for its peer (t, answer)"][-1][1] == "yes", x


CASES = OrderedDict([
    ("(a) M and its hub H", dict(hubs="B")),
    ("(a) M and a member Q", dict(hubs="", peer_starts=True)),
    ("(b) M and its hub H: a 0x04 names a key M does not hold", dict(
        hubs="B", why="a 0x04 replaces its device key by one it does not hold (control §3.4)",
        alarm="an entry replaced its key with one it does not hold")),
    ("(c) a hub G and another hub H", dict(hubs="AB", peer_starts=True)),
    ("(c) a hub G and a member Q", dict(hubs="A", peer_starts=True)),
    ("(d) after (a): M joins again", dict(hubs="B", join=True)),
])

REQUIRED = ("(a) in the step that applies the entry M erases every session, pair key and hint it holds, with H as with Q, "
            "and admit is no at M for every peer; it says once that it is removed and admits no one. From then M starts "
            "no handshake with H or with Q and answers none. H and Q erase theirs with M in their own step (§2.4), so "
            "nothing is left at one end only. (b) the same at M, with §3.4's alarm. (c) G erases every session, pair key "
            "and hint, with H as with Q, starts no handshake and answers none: a removed hub is under the rule as a member "
            "is. (d) M's handshake with H is the invite's (K5P §4.9): it needs no place in the roster, and H answers it. "
            "Once §9.2 step 7's check has passed it holds a roster that lists it, and it admits its hubs and its peers as "
            "any member does. CN162 and CN164 are unchanged")

READINGS = [
    "each run is the removed machine and one peer, on the reference's two-machine K5P clock; (a) and (c) are two runs "
    "each, one per peer; K5P's machines carry no roster bytes, so the removal is applied as the control plane tells K5P "
    "(the removed machine: removed_from_roster; its peer: the peer removed, §2)",
    "the hint is the paths' hint for Q (its last address, paths §9), held beside the pair key and erased with it",
    "(d): K5P sees a join handshake and the invite; the new device key and peer_id are the control plane's; the record "
    "ends with the roster that lists M (its admit for H yes); a member handshake under its new peer_id is §9.2 step 8's, "
    "CN162's and CN164's, unchanged",
]


def cn198():
    cases = OrderedDict()
    for k, kw in CASES.items():
        x = run(**kw)
        check(x, join=kw.get("join", False), peer_starts=kw.get("peer_starts", False), alarm=bool(kw.get("alarm")))
        cases[k] = x
    return OrderedDict([("record", "node-not-in-its-roster"),
                        ("rows", "CN198 (control draft 139, §6.3 rule 6, §2.4)"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS),
                        (ST.KEY, ST.given((ST.STARTING_PAIR_KEY, rep(0x5A, 32)))),
                        ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn198()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
