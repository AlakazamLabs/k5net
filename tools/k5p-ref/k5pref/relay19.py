"""Relay draft 19: EN39, a new set that repeats both ids of a lane (§3, "Another set_no"; the old lane is the one of the
same lane number), stepped, in the form of EN38's record (k5pref.relay18).

A's relay state is a RelayPeer; its K5P cookie and small_path mark are a clocked K5P machine's, held under a path's
send name (the sender's source name, relay §5: "for this responder address"). Every write to A's paths for the pair is
logged, so "at no instant in Probing" is read from every state the path was given, not only from the ends of steps."""

from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from .clock import Sim as KSim
from .relay18 import next_set_no
from .wire import Drop, rep

H = bytes.hex
def granted_ids():
    """S', R' and R1': the ids the grant gives by hand (8 bytes each), stated in the record that uses them."""
    return (ST.state("S', the new send id the grant gives by hand (8 bytes)", rep(0x62, 8)),
            ST.state("R', the new receive id the grant gives by hand (8 bytes)", rep(0x63, 8)),
            ST.state("R1', lane 1's new receive id the grant gives by hand (8 bytes)", rep(0x64, 8)))


class Watched(dict):
    """A's paths, every write and removal logged: [step, lane, state or 'removed']."""

    def __init__(self, src, key):
        super().__init__(src)
        self.key, self.step, self.writes = key, "", []

    def __setitem__(self, k, v):
        if k[:2] == self.key:
            self.writes.append([self.step, k[2], v])
        super().__setitem__(k, v)

    def __delitem__(self, k):
        if k[:2] == self.key:
            self.writes.append([self.step, k[2], "removed"])
        super().__delitem__(k)


def run(case):
    NEW_S, NEW_R, NEW_R1 = granted_ids()
    I, R, hub, hub_addr, pa, pb = X._world()
    lanes = 1 if case == "a" else 2
    X._open(I, R, hub, pa, pb, lanes)
    key = (X.HUB, R.peer_id)
    for lane in range(lanes):
        pa.paths[key + (lane,)] = "Validated"
    old_ids = list(pa.sets[key]["ids"])
    S, Rr = old_ids[0]
    old_set_no = pa.sets[key]["set_no"]
    A = KSim().A
    s_name = RL.source_name(X.HUB, R.peer_id, S)
    A.cookies[s_name] = (rep(0xC0, 16), 1.0)
    A.small[s_name] = 1.0
    pa.k5p = A                                  # its paths use A's cookies and marks
    new_ids = {"a": [(S, Rr)], "b": [(S, Rr), (old_ids[1][0], NEW_R1)] if lanes == 2 else None,
               "c": [(NEW_S, NEW_R), (S, Rr)] if lanes == 2 else None}[case]
    pa.paths = Watched(pa.paths, key)
    steps = OrderedDict()

    def paths_now():
        out = OrderedDict()
        for lane in range(lanes):
            p = pa.path_of.get(key + (lane,))
            if p is None:
                out["lane %d" % lane] = None
                continue
            send = (p[1], 0)
            out["lane %d" % lane] = OrderedDict([
                ("path", p[0]), ("state", pa.paths.get(key + (lane,))), ("send name", H(p[1])), ("recv name", H(p[2])),
                ("K5P: the cookie held under its send name", H(A.cookie_for(send, 2.0)) if A.cookie_for(send, 2.0) else None),
                ("K5P: the small_path mark under its send name", A.is_small(send, 2.0))])
        return out

    def envelope(recv_id):
        try:
            pa.receive(RL.envelope(recv_id, b"\x06" + bytes(31)), hub_addr)
            return "taken"
        except Drop as e:
            return "dropped: %s (%s)" % (e.step, e.reason)
    steps["before the grant"] = OrderedDict([("A's set_no", H(old_set_no)), ("paths", paths_now())])
    new_set_no = next_set_no(old_set_no)
    pa.paths.step = "the grant"
    g = RL.f_grant(0, R.peer_id, lanes, pa.sets[key]["size"], new_set_no, new_ids)
    out = pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g, 2.0)
    env = OrderedDict([("under %s (%s)" % (n, H(i)), envelope(i)) for n, i in
                       {"a": [("R", Rr)],
                        "b": [("R", Rr), ("R1", old_ids[-1][1]), ("R1'", NEW_R1)],
                        "c": [("R", Rr), ("R'", NEW_R), ("R1", old_ids[-1][1])]}[case]])
    steps["after the grant"] = OrderedDict([("A sent", len(out)), ("A's set_no", H(pa.sets[key]["set_no"])),
                                            ("paths", paths_now()), ("envelopes", env)])
    if case == "a":
        for name, sn in (("a RELAY_CLOSE with the first set_no", old_set_no),
                         ("a RELAY_CLOSE with the new set_no", new_set_no)):
            pa.paths.step = name
            n = len(pa.log)
            pa.on_frame(X.HUB, "normal", RL.RELAY_CLOSE, RL.f_close(R.peer_id, sn), 3.0)
            held = pa.sets.get(key)
            steps["after " + name] = OrderedDict([
                ("what it did", pa.log[n:]), ("A's set_no", H(held["set_no"]) if held else None),
                ("A's ids (send, recv)", [[H(s), H(r)] for s, r in held["ids"]] if held else None),
                ("paths", paths_now())])
    return OrderedDict([
        ("old ids (send, recv) by lane", [[H(s), H(r)] for s, r in old_ids]),
        ("new ids (send, recv) by lane", [[H(s), H(r)] for s, r in new_ids]),
        ("steps", steps), ("every write to A's paths for the pair (step, lane, state)", pa.paths.writes),
        ("A's log", pa.log)])


def lane(x, step, n):
    return x["steps"][step]["paths"]["lane %d" % n]


def check_a(x):
    b0, a0 = lane(x, "before the grant", 0), lane(x, "after the grant", 0)
    # the old path with its state: Validated, at no instant in Probing, its two names unchanged, the cookie and the mark
    # under S's name still used for it; an envelope under R taken
    assert a0["path"] == b0["path"] and a0["state"] == "Validated" and a0 == b0, x
    assert a0["K5P: the cookie held under its send name"] and a0["K5P: the small_path mark under its send name"] is True, x
    assert [w for w in x["every write to A's paths for the pair (step, lane, state)"] if w[0] != "a RELAY_CLOSE with the "
            "new set_no"] == [], x
    g = x["steps"]["after the grant"]
    assert g["A sent"] == 0 and list(g["envelopes"].values()) == ["taken"], x
    c1 = x["steps"]["after a RELAY_CLOSE with the first set_no"]
    c2 = x["steps"]["after a RELAY_CLOSE with the new set_no"]
    assert "ignored" in c1["what it did"][0] and c1["A's set_no"] == g["A's set_no"], x
    assert c1["A's ids (send, recv)"] == x["old ids (send, recv) by lane"] and c1["paths"]["lane 0"] == a0, x
    assert any("RELAY_CLOSE: erased" in l for l in c2["what it did"]) and c2["A's set_no"] is None, x
    assert c2["paths"]["lane 0"] is None, x


def check_b(x):
    b0, b1 = lane(x, "before the grant", 0), lane(x, "before the grant", 1)
    a0, a1 = lane(x, "after the grant", 0), lane(x, "after the grant", 1)
    assert a0 == b0 and a0["state"] == "Validated", x                       # lane 0 kept with its state, as in (a)
    assert a1["path"] not in (b0["path"], b1["path"]) and a1["state"] == "Probing", x
    assert a1["send name"] == b1["send name"] and a1["recv name"] != b1["recv name"], x
    w = x["every write to A's paths for the pair (step, lane, state)"]
    assert [v for v in w if v[1] == 0] == [] and [v[2] for v in w if v[1] == 1] == ["removed", "Probing"], x
    env = x["steps"]["after the grant"]["envelopes"]
    assert env["under R1 (%s)" % x["old ids (send, recv) by lane"][1][1]].startswith("dropped: relay 4/2"), x
    assert env["under R1' (%s)" % x["new ids (send, recv) by lane"][1][1]] == "taken", x


def check_c(x):
    b0, b1 = lane(x, "before the grant", 0), lane(x, "before the grant", 1)
    a0, a1 = lane(x, "after the grant", 0), lane(x, "after the grant", 1)
    # both lanes a new path in Probing; no path moves between lanes; both old paths removed with their state
    for a in (a0, a1):
        assert a["path"] not in (b0["path"], b1["path"]) and a["state"] == "Probing", x
    assert a0["path"] != a1["path"], x
    assert a1["send name"] == b0["send name"] and a1["recv name"] == b0["recv name"], x   # the ids lane 0 had
    w = x["every write to A's paths for the pair (step, lane, state)"]
    assert sorted(v[2] for v in w if v[1] == 0) == ["Probing", "removed"], x
    assert sorted(v[2] for v in w if v[1] == 1) == ["Probing", "removed"], x
    # relay draft 20 (EN40 (c)): lane 1's new path sends under S's name; the mark went with the old path, the cookie for
    # the name is kept (the grant's size, 1440, sets no mark)
    assert a1["K5P: the cookie held under its send name"] is not None, x
    assert a1["K5P: the small_path mark under its send name"] is False, x


def not_required(x):
    """What (c) leaves unsaid that no row settles (the second point): an envelope under R after the grant.
    Recorded, and judged only by K5net's word that lane 1 takes it (R is its recv_id in the new set)."""
    env = x["steps"]["after the grant"]["envelopes"]
    got = env["under R (%s)" % x["old ids (send, recv) by lane"][0][1]]
    assert got == "taken", x
    return OrderedDict([("NOT REQUIRED BY THE ROW: an envelope under R after the grant", got)])


def en39():
    a, b, c = run("a"), run("b"), run("c")
    check_a(a)
    check_b(b)
    check_c(c)
    c["lane 1's new path under S's name: the cookie, the small_path mark (relay draft 20, EN40 (c))"] = [
        lane(c, "after the grant", 1)["K5P: the cookie held under its send name"],
        lane(c, "after the grant", 1)["K5P: the small_path mark under its send name"]]
    c["not required by the row"] = not_required(c)
    ap = lane(a, "after the grant", 0)["path"]
    b0, b1 = lane(b, "before the grant", 1)["path"], lane(b, "after the grant", 1)["path"]
    c0, c1 = (lane(c, "before the grant", n)["path"] for n in (0, 1))
    n0, n1 = (lane(c, "after the grant", n)["path"] for n in (0, 1))
    return RC.rec("EN39", "EN38's world: A holds a set for {A, B} at the hub, its paths Validated, lane 0 send_id S (42...) "
                          "and recv_id R (43...), and a cookie and a small_path mark under S's name. A grant made by hand "
                          "arrives on A's normal session with the hub with another set_no (counter larger). (a) One lane, "
                          "S and R; then a RELAY_CLOSE with the first set_no, then one with the new. (b) Two lanes (lane 1: "
                          "S1, R1); the grant gives lane 0 S and R, lane 1 S1 and a new R1' (64...). (c) The same two "
                          "lanes; the grant gives lane 1 S and R, lane 0 a new S' (62...) and R' (63...)",
                  "(a) the lane's path is the old one with its state: Validated, at no instant in Probing, its names "
                  "unchanged, the cookie and small_path mark under S's name still used; an envelope under R taken; the "
                  "RELAY_CLOSE with the first set_no ignored (ids and path kept), the one with the new set_no erases them. "
                  "(b) lane 0 kept as in (a); lane 1 a new path in Probing, the old one removed with its state; an "
                  "envelope under R1 dropped. (c) both lanes new paths in Probing; no path moves between lanes; both old "
                  "paths removed with their state",
                  "(a) path %d kept, Validated, never written; cookie and mark used; envelope under R taken; the first "
                  "close ignored, the second erased the set and its path. (b) lane 0 kept; lane 1's path %d replaced by "
                  "path %d, in Probing; under R1 dropped, under R1' taken. (c) paths %d and %d replaced by %d (lane 0) "
                  "and %d (lane 1), both in Probing; lane 1's names are those lane 0's path had; under S's name the cookie "
                  "kept and no small_path mark (relay draft 20). Not required, recorded: an envelope under R is %s"
                  % (ap, b0, b1, c0, c1, n0, n1, list(c["not required by the row"].values())[0]),
                  cases=OrderedDict([("(a) one lane, both ids repeated; two RELAY_CLOSEs", a),
                                     ("(b) lane 0 both ids, lane 1 a new recv_id", b),
                                     ("(c) lane 1 given lane 0's ids, lane 0 new ids", c)]))


RECORDS = (en39,)


def relay_draft_19():
    return OrderedDict([("what", "relay draft 19: EN39"), ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-draft-19", relay_draft_19)]
