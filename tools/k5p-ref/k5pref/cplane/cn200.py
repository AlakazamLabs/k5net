"""Control draft 141, row CN200: an entry above the head whose prev is not held starts a walk at once (§4.1 step 3, §8.2).

CN199's world (k5pref.cplane.cn199): machines with their heads, sessions with two ends, frames 1 ms on their way; an entry
travels as ENTRY (it names its prev). Member M is Synced at E4 and holds a session with a hub H and with a member Q, which
is at E4 too; H holds E5 and E6, two ordinary entries, and answers what it is asked. (a) At 0 s H sends M the ENTRY of E6
and nothing else: E5's frame was lost, and no HEAD comes. (b) As (a), and H's HEAD naming E6 follows the entry. Each run
goes to 10 s."""

import json
import os
from collections import OrderedDict

from . import cn199 as W199


def run(case, cls=W199.Node):
    W = W199.World({"E5": ("E4", "0x01", None), "E6": ("E5", "0x01", None)}, cls)
    W.hubs = ["H"]
    W.node("H", head="E6", chain=("E4", "E5", "E6"))
    W.node("M", head="E4", chain=("E4",))
    W.node("Q", head="E4", chain=("E4",))
    W.session("H", "M")
    W.session("M", "Q")
    hm = W.sessions[0]

    def give():
        W.send("H", hm, "ENTRY", "E6")
        if case == "b":
            W.send("H", hm, "HEAD", "E6")
    W.at(0.0, give)
    W.run(10.0)
    return W.record()


def check(x, case):
    fr, lines = x["frames (t, from, to, what, entry, fate)"], x["lines (t, machine, what)"]
    heads = x["heads at the end"]
    m = [f for f in fr if f[1] == "M"]
    mline = [l for l in lines if l[1] == "M"]
    assert heads == OrderedDict([("H", "E6"), ("M", "E6"), ("Q", "E6")]), heads
    # at the entry: it keeps E6 and asks H for E5 by name, once (never again)
    assert [f[:5] for f in m if f[3] == "GET_ENTRIES by name"] == [[0.001, "M", "H", "GET_ENTRIES by name", "E5"]], m
    assert [l[0] for l in mline if "is not held: kept; it asks H for E5 by name" in l[2]] == [0.001], mline
    # E5 once, then E6, in one step, each as an entry that extends its head
    applied = [l for l in mline if l[2].startswith("applies ")]
    assert [l[2].split()[1] for l in applied] == ["E5", "E6"] and applied[0][0] == applied[1][0], applied
    assert "kept by the walk" in applied[1][2], applied
    assert not [f for f in fr if f[-1:] and str(f[-1]).startswith("dropped")], fr
    if case == "a":
        assert not [f for f in m if f[3] == "GET_ENTRIES"], m                       # Synced: no catch-up
        assert not [l for l in mline if "Behind" in l[2] or "Synced;" in l[2]], mline
        # Synced: both passed on to Q (every session but the one each came on), E5 then E6
        assert [f[2:5] for f in m if f[3] == "ENTRY"] == [["Q", "ENTRY", "E5"], ["Q", "ENTRY", "E6"]], m
        assert not [f for f in m if f[3] == "HEAD"], m
    if case == "b":
        # at the HEAD: the catch-up from epoch 5, to H (the sender, and every hub); M is Behind
        assert [f[:5] for f in m if f[3] == "GET_ENTRIES"] == [[0.001, "M", "H", "GET_ENTRIES", "E4"]], m  # not resent
        assert [l for l in mline if l[0] == 0.001 and l[2].startswith("Synced: a HEAD from H")], mline
        # whichever answer comes first, a second copy of either is one it holds
        held = [l[2].split()[0] for l in mline if "an entry it holds" in l[2]]
        assert sorted(held) == ["E5", "E6"], mline
        # applied while Behind: neither passed on; Synced at E6, it sends its HEAD to every session
        assert not [f for f in m if f[3] == "ENTRY" and f[0] <= applied[1][0]], m   # (later: its answers to Q's ask)
        assert [f[2:5] for f in m if f[3] == "HEAD"] == [["H", "HEAD", "E6"], ["Q", "HEAD", "E6"]], m
        assert [l for l in mline if "Synced; it sends its HEAD" in l[2] and l[0] == applied[1][0]], mline


REQUIRED = ("the row's own text (control §4.1 step 3 and §8.2, draft 141): given an ENTRY above its head whose prev it "
            "does not hold, M keeps it and asks its sender for that prev by name, once, and stays Synced; where the walk "
            "connects to the head the kept entries are applied in order in that step and passed on as any accepted entry "
            "is (Synced: every session but the sender's; Behind: none); a HEAD showing the higher epoch starts the "
            "catch-up beside the walk, and a copy either brings that it holds is dropped")

READINGS = [
    "CN199's world, as its record states it: names, not bytes; an ENTRY names its entry and the entry's prev; every frame "
    "is 1 ms on its way",
    "an answer to a catch-up GET_ENTRIES is the entries above the head it names, each an ENTRY, in order; an answer to "
    "one by name is that entry",
    "Q is at E4 like M; it takes what M passes on or answers, as any machine does; a machine Synced again sends its HEAD "
    "to every session, and one that sees a HEAD above its head asks by §8.2",
    "(b): the answer by name (E5) comes before the catch-up's answer (E5, E6), for H answers in the order it was asked",
]


def cn200():
    cases = OrderedDict()
    for k, name in (("a", "(a) the ENTRY of E6 alone"), ("b", "(b) the ENTRY of E6, then H's HEAD")):
        x = run(k)
        check(x, k)
        cases[name] = x
    return OrderedDict([("record", "node-walk-at-the-entry"),
                        ("rows", "CN200 (control draft 141, §4.1 step 3, §8.2)"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS),
                        ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn200()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
