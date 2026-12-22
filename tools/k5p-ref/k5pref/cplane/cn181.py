"""Control draft 124, row CN181: a re-root below the epoch a machine was shown (§8.2, the re-root row and "Where a
re-root brings a Behind machine's head"), on part KC's time machine (timecase.TimeMachine) with its roster sync.

Member M is CN179's M (cn179.py): the reference's CV2 chain up to e4, then E5 (epoch 5), which adds hb, so that its hub
list is [ha, hb]; M holds a session with each, and is Synced on E5. ha's HEAD shows epoch 8 and the head E8, which M
does not hold, and names as ha's last re-root R, which M does not hold yet, so M fetches R by name. Then ha gives
M CN179's re-root R (epoch 6 on E5, time 10,000, two tokens, K1 kept active); and, in answer to M's next GET_ENTRIES, the ordinary entries E7 (epoch 7 on R) and E8 (epoch 8 on E7), each setting the
leases (0x07, by tokA and tokB, co-signed by K1)."""

import json
import os
from collections import OrderedDict

from . import entry as E
from .cn179 import World as World179
from .state import encode_leases, le
from .tier1 import H
from .timecase import TimeMachine

HUBS = ["ha", "hb"]
SESSIONS = ["ha", "hb"]
HA_EST = HA_TOP = 10000           # ha's est and top in its HEAD (the reference's choice: R's time, no heartbeat since)


def head_body(epoch, head, reroot, est, top, frozen):
    """§8's table, HEAD (ctype 0x10): epoch[8], head[32], reroot[32] (the sender's last re-root), est[8], top[8],
    frozen[1]."""
    b = le(epoch, 8) + head + reroot + le(est, 8) + le(top, 8) + bytes([frozen])
    assert len(b) == 89
    return b


def get_entries_by_name(want):
    """§8's table, GET_ENTRIES (ctype 0x11) by name: from_epoch[8] 0, count[2] 1, want[32] (draft 58)."""
    b = le(0, 8) + le(1, 2) + want
    assert len(b) == 42
    return b


def head_frame(t, frm, to, epoch, head, reroot, est, top, frozen, names):
    return OrderedDict([("t", t), ("from", frm), ("to", to), ("epoch", epoch), ("head", names[head]),
                        ("reroot", names[reroot]), ("est", est), ("top", top), ("frozen", frozen),
                        ("body", H(head_body(epoch, head, reroot, est, top, frozen)))])


class World(World179):
    def __init__(self):
        super().__init__()
        r = E.SignedEntry.decode(self.objs["R"][1])
        st_r = E.Reroot.decode(r.body.change).state
        self.e7, st7 = self.ordinary(r, st_r, 0x07, self.leases(st_r, 1200), ["tokA", "tokB"])
        self.e8, _st8 = self.ordinary(self.e7, st7, 0x07, self.leases(st7, 1800), ["tokA", "tokB"])
        self.r = r
        assert (r.body.epoch, self.e7.body.epoch, self.e8.body.epoch) == (6, 7, 8)
        self.e8_id = E.entry_id(self.e8.body.encode())

    @staticmethod
    def leases(st, role4):
        ls = list(st.leases)
        ls[3] = role4
        return encode_leases(ls)

    def record_181(self):
        out = OrderedDict()
        for n, se in (("R", self.r), ("E7", self.e7), ("E8", self.e8)):
            r = OrderedDict([("kind", "re-root" if se.body.change_type == E.REROOT else "ordinary entry"),
                             ("epoch", se.body.epoch), ("prev", H(se.body.prev)),
                             ("entry_id", H(E.entry_id(se.body.encode()))), ("signed_entry", H(se.encode()))])
            out[n] = r
        return out


def run(W):
    log = []
    m = TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, log)
    m.hubs, m.sessions = list(HUBS), list(SESSIONS)
    assert m.sync == "Synced" and m.head_epoch == 5
    trace = []

    def at(t, what, fn):
        while m.now + 1 <= t:
            m.tick()
        m.clock_t = t
        a = len(log)
        log.append(what)
        fn()
        trace.append(OrderedDict([("t", t), ("lines", log[a:]), ("head epoch", m.head_epoch), ("roster sync", m.sync)]))
    r_id = E.entry_id(W.r.body.encode())
    at(0, "HEAD M 8 E8 (from ha)", lambda: m.show_head(8, W.e8_id, "ha", reroot=r_id))
    at(0.5, "GIVE M R (from ha, in answer)", lambda: m.give_reroot(W.r.encode(), "R", via="ha"))
    at(1.5, "GIVE M E7 (from ha, in answer)", lambda: m.give_entry(W.e7.encode(), "E7", via="ha"))
    at(1.5, "GIVE M E8 (from ha, in answer)", lambda: m.give_entry(W.e8.encode(), "E8", via="ha"))
    names = {W.e8_id: "E8", r_id: "R"}
    heads = [head_frame(0, "ha", ["M"], 8, W.e8_id, r_id, HA_EST, HA_TOP, 0, names)]
    heads += [head_frame(t, "M", list(SESSIONS), m.head_epoch, m.head, r_id, m.est, m.top, 0, names) for t in m.heads_sent]
    return OrderedDict([
        ("trace", trace),
        ("GET_ENTRIES by name sent (t, want, to, body: from_epoch, count, want)",
         [[t, names.get(w, H(w)), to, H(get_entries_by_name(w))] for t, w, to in m.fetches]),
        ("GET_ENTRIES sent (t, from epoch, to)", [[t, e, list(to)] for t, e, to in m.asks]),
        ("passed on (t, entry, to)", [[t, n, list(to)] for t, n, to in m.passed_on]),
        ("HEAD sent to every session on becoming Synced (t)", list(m.heads_sent)),
        ("HEAD frames (body: epoch, head, reroot, est, top, frozen)", heads),
        ("sessions", list(SESSIONS)),
    ])


def check(x):
    tr = x["trace"]
    asks = x["GET_ENTRIES sent (t, from epoch, to)"]
    fetch = x["GET_ENTRIES by name sent (t, want, to, body: from_epoch, count, want)"]
    assert [f[:3] for f in fetch] == [[0, "R", "ha"]], x                         # §8: R fetched by name, from ha
    assert fetch[0][3].startswith("00" * 8 + "0100") and len(fetch[0][3]) == 84, x
    assert tr[0]["roster sync"] == "Behind" and asks[0] == [0, 6, ["ha", "hb"]], x
    assert tr[1]["lines"] == ["GIVE M R (from ha, in answer)", "> APPLY M R"] and tr[1]["head epoch"] == 6, x
    assert tr[1]["roster sync"] == "Behind", x                                   # still Behind: shown 8
    assert asks[1] == [0.5, 7, ["ha", "hb"]] and len(asks) == 2, x                 # goes on asking: from epoch 7
    assert x["passed on (t, entry, to)"] == [[0.5, "R", ["hb"]]], x                 # R to every other session; E7, E8 none
    assert tr[2]["lines"] == ["GIVE M E7 (from ha, in answer)", "> APPLY M E7"] and tr[2]["roster sync"] == "Behind", x
    assert tr[3]["lines"] == ["GIVE M E8 (from ha, in answer)", "> APPLY M E8"] and tr[3]["roster sync"] == "Synced", x
    assert x["HEAD sent to every session on becoming Synced (t)"] == [1.5], x       # one HEAD, at E8; none at R
    hf = x["HEAD frames (body: epoch, head, reroot, est, top, frozen)"]
    assert [(h["t"], h["from"], h["epoch"], h["head"], h["reroot"], h["frozen"]) for h in hf] == [
        (0, "ha", 8, "E8", "R", 0), (1.5, "M", 8, "E8", "R", 0)], x
    assert hf[1]["to"] == ["ha", "hb"] and hf[1]["top"] == 10000 and all(len(h["body"]) == 178 for h in hf), x


REQUIRED = (
    "at the HEAD: M is Behind and sends GET_ENTRIES from epoch 6 to that hub and to every hub. At R: M applies it and "
    "passes it on to every other session; M is still Behind (its head is at 6, and it was shown 8), sends no HEAD, and "
    "goes on asking: its next GET_ENTRIES is from epoch 7. E7 and E8 are applied and not passed on; at E8 M is Synced "
    "and sends one HEAD to every session. A machine that took the re-root's row as \"Synced\" whatever it had been shown "
    "would ask for nothing after R until the next HEAD or heartbeat, and would pass E7 and E8 on")

READINGS = [
    "M's hub list is [ha, hb] (CN179's E5 adds hb) and M holds a session with each; nothing else. 'To that hub and to "
    "every hub' is one GET_ENTRIES to each of ha and hb (§8.2 counts by peer)",
    "'Goes on asking': at R, M sends GET_ENTRIES from its new head's epoch + 1 (7) to those it has asked since it became "
    "Behind (ha and hb). ha's answer to it is E7 and E8, given at 2 s in that order; hb's answer is not modelled",
    "'Pass it on to every session' leaves out the session it came on (§8.2): R, from ha, goes to hb. A Behind machine "
    "passes on none of the entries it applies; E8, which makes M Synced, is judged before that and is not passed on",
    "The times (0, 0.5 and 1.5 s) only order the events; the row fixes none. R, the answer to the GET_ENTRIES by name, "
    "comes before that ask's resend at 1 s (§8's table), so none is sent; E7 and E8 come in the second after R's (K5net's "
    "ruling: a machine on a whole-second clock asks again at its next second, so they answer the ask from epoch 7 that "
    "the record lists at R's instant). The HEAD names E8's entry_id",
    "§8, after the table: ha's HEAD names R as its last re-root; R is not M's own (M's is on its chain, entry 0's if none) "
    "and M does not hold it, so M fetches it by name from ha (GET_ENTRIES with want, from_epoch 0 and count 1), at the "
    "HEAD with the GET_ENTRIES from epoch 6. ha's answer to either is R; the reference takes it as one delivery",
    "The HEAD frames' bodies are stated whole (§8's table: epoch, head, reroot, est, top, frozen; integers little-endian). "
    "ha is not modelled: its est and top (10,000, R's time, no heartbeat since) and its last re-root (R, under E8) are the "
    "reference's choice, and M reads only the epoch and the head. M's HEAD at 2 s carries its own last re-root (R), est "
    "and top at that moment",
    "The log is KC's grammar (GIVE, APPLY) with the reference's HEAD M <epoch> <head> (from <peer>); frames sent are "
    "listed beside the trace, not as log lines",
]


def cn181():
    W = World()
    x = run(W)
    check(x)
    return OrderedDict([
        ("record", "node-reroot-below-shown"),
        ("rows", "CN181 (control draft 124, §8.2: the re-root row; 'Where a re-root brings a Behind machine's head')"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        ("M's hubs (E5's state)", OrderedDict([("ha", H(W.ha_pid)), ("hb", H(W.hb_rec.peer_id))])),
        ("objects", W.record_181()),
        ("case", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn181()
    with open(os.path.join(out_dir, "node-reroot-below-shown.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
