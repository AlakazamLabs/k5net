"""Every record's sessions against the access policy (policy §2, reference job 58): a SESSION between two members must be
one `may_talk` allows in that record's state. A session with a hub is the control plane's (§2's first row) and is not
judged here.

REGISTRY names, for every record that has SESSION lines, its hubs and how to get the state and the names of its members.
A record whose machines are not members of any state it is built on can't be judged: its member pairs are flagged, and a
flag is a spec question first. There is no exemption (reference job 59: CQ-85-1's three records now name
their machines as members and hubs of their states)."""

import json
import os
import re
from collections import OrderedDict

from . import maytalk as MT


def _ka_world(g, defs, who):
    """A state of the KA world (logcase.World, the README's e0 being CV2's e1) after the DEF lines, and its labels."""
    from ..cplane.logcase import World, build
    W = World(g)
    ent = build(W, {"id": "sessions", "definitions": defs})
    st = ent[list(ent)[-1]]["state"]
    hub0 = W.e0[1].hubs[0].peer_id
    pid = lambda n: hub0 if n == "hub" else (W.hub_record(n).peer_id if n == "hub2" else W.pid(n))
    return st, OrderedDict((label, pid(n)) for label, n in who.items())


def _nodesync_world(g):
    return _ka_world(g, ["DEF e0 - 0 birth:alpha=ka,bravo=kb,charlie=kc ok", "DEF e1 e0 1 addhub:hub2 ok"],
                     OrderedDict([("ha", "hub"), ("hb", "hub2"), ("M", "alpha"), ("P", "bravo")]))


def _return_path_world(g):
    return _ka_world(g, ["DEF e0 - 0 birth:alpha=ka,bravo=kb,charlie=kc ok", "DEF e1 e0 1 add:delta=kd ok"],
                     OrderedDict([("hub", "hub"), ("S", "signer"), ("M", "bravo"), ("N", "alpha"), ("Q", "charlie"),
                                  ("P", "delta")]))


def _pass_holder_world(g):
    from ..cplane.tier2 import World2
    W = World2(g, 1, 2, large=True)
    return W.state1, OrderedDict((n, W.pids[n]) for n in ("alpha", "bravo", "charlie", "w01"))


def _node_pass_world(g):
    from ..cplane.tier2 import World2
    W = World2(g, 1, 2)
    return W.state1, dict(W.pids)


def _frozen_restart_world(g):
    """CN180 (cn180.py): M is alpha, on CV2's chain to e5, whose one hub is ha."""
    st = g.chain["e5"][1]
    assert len(st.hubs) == 1
    return st, OrderedDict([("ha", st.hubs[0].peer_id), ("M", g.pids["alpha"])])


# record -> (its hubs, a function of the tier 1 generator giving (state, {name: peer_id}), or None: no state names them)
REGISTRY = OrderedDict([
    ("audit80-machine", ({"ha", "hb"}, _nodesync_world)),     # job 80: C4.6's node-sync record (node-fork's world)
    ("cn136-site-cut", ({"ha", "hb"}, None)),
    ("node-catch-up", ({"ha", "hb"}, _nodesync_world)),
    ("node-fork", ({"ha", "hb"}, _nodesync_world)),
    ("node-frozen-restart", ({"ha"}, _frozen_restart_world)),
    ("node-hub-heartbeat", ({"ha"}, None)),
    ("node-hub-push", ({"ha"}, None)),
    ("node-invite-withdraw", ({"hub"}, None)),
    ("node-join", ({"hub"}, None)),
    ("node-notice", ({"hub"}, None)),
    ("node-objection-reroot", ({"h"}, None)),
    ("node-pass", (set(), _node_pass_world)),
    ("node-pass-holder", (set(), _pass_holder_world)),
    ("node-return-path", ({"hub"}, _return_path_world)),
    ("node-signer-fork", ({"hub"}, None)),
    ("node-signer-restart", ({"hub", "h2"}, None)),
    ("node-signer-time", ({"hub", "h2"}, None)),
    ("node-signer-window", ({"hub", "h2"}, None)),
    ("node-submission", ({"hub", "h2"}, None)),
])


def sessions_of(rec):
    """Every SESSION a b line anywhere in a record, in order."""
    found = []

    def walk(x):
        if isinstance(x, str):
            m = re.match(r"SESSION (\S+) (\S+)(?: (\S+))?$", x)       # SESSION a b, or SESSION <sid> a b
            if m:
                pair = m.groups()[1:] if m.group(3) else m.groups()[:2]
                if pair not in found:
                    found.append(pair)
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(rec)
    return found


def check(name, rec, g):
    """The flags of one record: (a, b, why) for every SESSION between two members that may_talk does not allow, or that
    can't be judged."""
    if name not in REGISTRY:
        return [(None, None, "a record with SESSION lines that the registry does not name")] if sessions_of(rec) else []
    hubs, world = REGISTRY[name]
    flags = []
    if world is not None:
        # every machine of a session is admitted in the record's state: a hub of its hub list, or a member (job 59)
        st, pids = world(g)
        for x in sorted({n for pair in sessions_of(rec) for n in pair}):
            if x not in pids:
                flags.append((x, None, "not judged: not named in the record's state"))
            elif x in hubs and st.hub(pids[x]) is None:
                flags.append((x, None, "not a hub of the record's state"))
            elif x not in hubs and st.member(pids[x]) is None:
                flags.append((x, None, "not a member of the record's state"))
    judged = None
    for a, b in sessions_of(rec):
        if a in hubs or b in hubs:
            continue
        if world is None:
            flags.append((a, b, "not judged: no state in the record names its members"))
            continue
        if judged is None:
            st, pids = world(g)
            judged = (MT.from_state(st, names={v: k for k, v in pids.items()}), pids)
        PW, pids = judged
        if a not in pids or b not in pids:
            flags.append((a, b, "not judged: not a member of the record's state"))
            continue
        ok, why = MT.may_talk(PW, pids[a], pids[b])
        if not ok:
            flags.append((a, b, "may_talk false: " + "; ".join(why)))
    return flags


def check_dir(node_dir, g):
    out = OrderedDict()
    for f in sorted(os.listdir(node_dir)):
        if f.endswith(".json"):
            with open(os.path.join(node_dir, f)) as fh:
                rec = json.load(fh)
            out[f[:-5]] = check(f[:-5], rec, g)
    return out


# ---------------------------------------------------------------- tier 2 (reference job 59)

# Every tier 2 part is judged (no exemption). Only KD names members of its case's state as the peers of
# sessions; the other parts name hubs, the network, the console, session labels or nobody.
TIER2_PARTS = ("KA", "KB", "KC", "KD", "KH", "KS")


def tier2_sessions(case):
    """The sessions a tier 2 case names, as (receiver, peer) pairs; a peer may be a session label (s1...) or 'net'."""
    part = case["id"][3:5]
    defs = [d.split() for d in case.get("definitions", [])]
    me = next((d[1] for d in defs if d[0] == "MACHINE"), None)
    out = []
    for e in case.get("events", []):
        w = e.split()
        if part == "KD" and w[0] == "GIVE" and w[2] != "file":
            out.append((me, w[2]))              # README: "GIVE <name> file" is a pass taken from a file, no session
        elif part == "KD" and w[0] == "SESSION":
            out.append((me, w[1]))              # README (T2-KD-43 to 53): a session the holder holds with that peer
        elif part == "KC" and w[0] == "HUBGIVE":
            out.append((me or "M", w[2]))
        elif part == "KB" and len(w) >= 3 and w[1] == "ASK":
            out.append((w[0], w[2]))
        elif part == "KH" and w[0] in ("RECV", "LOSE", "FEED"):
            out.append((w[1], w[2]))
        elif part == "KS" and w[0] in ("HEADFROM", "REPORT"):
            out.append(("signer", w[1]))
        elif part == "KS" and w[0] == "SUBMIT":
            out.append(("signer", w[2]))
    return out


def tier2_cases(cases_dir):
    import glob
    for p in sorted(glob.glob(os.path.join(cases_dir, "tier2", "t2-*.json"))):
        with open(p) as fh:
            yield json.load(fh)


def tier2_peers(cases_dir):
    """Per part, every peer a case names for a session (sorted), so a test can pin them."""
    out = OrderedDict((p, set()) for p in TIER2_PARTS)
    for case in tier2_cases(cases_dir):
        for _me, peer in tier2_sessions(case):
            out[case["id"][3:5]].add(peer)
    return OrderedDict((k, sorted(v)) for k, v in out.items())


def tier2_flags(g, cases_dir):
    """Judge every tier 2 case's sessions between members with may_talk, in the case's state (KD: CV2's e1 as its ROOT line
    describes it). Returns [(case id, receiver, peer, why)]."""
    from ..cplane.tier2 import World2, add_rules
    flags = []
    worlds = {}
    for case in tier2_cases(cases_dir):
        if case["id"][3:5] != "KD":
            continue
        root0 = next(d.split() for d in case["definitions"] if d.split()[0] == "ROOT" and d.split()[3] == "-")
        roles = dict(x.split("=") for x in root0[5].split(","))
        pairs = tuple((d.split()[1], d.split()[2]) for d in case["definitions"] if d.split()[0] == "RULE")
        key = (int(root0[8]), int(root0[9]), "w01=member" in root0[5], "spare=signer" in root0[5], pairs)
        for me, peer in tier2_sessions(case):
            if peer not in roles or roles[peer] == "hub" or me not in roles:
                continue                                   # a session label (s1...) or a hub: not a member pair
            if key not in worlds:
                W = World2(g, key[0], key[1], large=key[2], spare=key[3])
                if pairs:
                    add_rules(W, list(pairs))            # README: RULE lines are rules of every state of the case
                worlds[key] = (MT.from_state(W.state1, names={v: k for k, v in W.pids.items()}), W.pids)
            PW, pids = worlds[key]
            ok, why = MT.may_talk(PW, pids[me], pids[peer])
            if not ok and (case["id"], me, peer, "; ".join(why)) not in flags:
                flags.append((case["id"], me, peer, "; ".join(why)))
    return flags
