"""Control draft 136, row CN196: the machine whose device key is replaced (§3.4, "The machine whose device key is
replaced"), on CN192's world (cn192.World: member M, a hub and the signer; one clock).

M holds the device key D (its peer_id is P(D), the hash of its device keys) and, on disk beside it, a next key D' it
made itself; only D' public half left the machine, for the record. M holds a session with its hub H and one with a
member Q, and a pair key with each. Its record's counter is 4. At 100 s M applies an entry 0x04 that replaces its key.
(a) The record the entry carries has the device key D'. (b) As (a), but M stops in the step in which it applies the
entry, before it has taken D' up, and starts again at 110 s. (c) The record has another device key, D''. (d) As (a),
with a binding of M's pending since 0 s (CN192 (b)'s, refused with code 7); at 200 s M begins a new rotation. The
0x04 is the entry E6 on E5; the signer co-signed it, and its head is E6 from 100 s. Each run
goes to 300 s; at 150 s M starts a handshake with Q."""

import json
import os
from collections import OrderedDict

from . import cn192 as C


ENTRY = "E6"                    # the 0x04 that replaces M's key, on E5


def pid(device):
    return "P(%s)" % device


class Device(C.Member):
    """M as CN192's member, with its device key, its next key, its sessions and its pair keys (§3.4). Each rule is a
    method of its own, so a test can put a mutation in its place."""

    def __init__(self, W, chain, counter):
        super().__init__(W, chain, counter)
        self.device, self.next_key = "D", "D'"
        self.peer_id = pid("D")
        self.private = ["D", "D'"]                # private halves on disk
        self.sessions = OrderedDict([("H", "S1"), ("Q", "S2")])
        self.pair_keys = OrderedDict([("H", "k(H)"), ("Q", "k(Q)")])
        self.alarms_raised = []
        self.applied_on_disk = False              # the entry applied in what M kept, not yet taken up

    # ---- the rules
    def takes_up(self, record_device):
        """§3.4: the entry is M's own when the new peer_id is its next key's."""
        return record_device == self.next_key

    def becomes_new(self, now):
        """From the step it applies the entry: the next key is its device key, the old private half erased; every
        session erased; every pair key starts again; a pending rotation ends with the old peer_id."""
        old = self.peer_id
        self.private = [k for k in self.private if k != self.device]
        self.device, self.next_key, self.peer_id = self.next_key, None, pid(self.next_key)
        gone = list(self.sessions.values())
        self.sessions.clear()
        self.pair_keys.clear()
        self.line("applies the 0x04: it is %s; %s is its device key; the old private key erased; sessions %s erased; "
                  "its pair keys start again" % (self.peer_id, self.device, ", ".join(gone) or "none"))
        if self.pending is not None:
            self.end_rotation_for_old_id(old)

    def end_rotation_for_old_id(self, old):
        self.line("its pending rotation names %s, no longer in the roster: dropped; K' erased" % old)
        self.new, self.pending = None, None

    def removed_by_mismatch(self):
        self.alarms_raised.append([self.W.t, "an entry replaced its key with one it does not hold"])
        self.removed = True
        self.sessions.clear()
        self.pair_keys.clear()
        self.new, self.pending = None, None
        self.line("ALARM: a 0x04 names a device key it does not hold: removed, as by a removal (until it joins again)")

    def take_entry(self):
        """The 0x04 is an entry: from the step M applies it, M's head is that entry (§3.4 builds a binding on it)."""
        self.chain.append(ENTRY)

    # ---- events
    def apply_device_entry(self, record_device, stop_in_step=False):
        self.take_entry()
        if self.takes_up(record_device):
            if stop_in_step:
                self.applied_on_disk = True
                self.up = False
                self.line("applies the 0x04 in what it keeps, and stops in that step, before taking %s up" % record_device)
                return
            self.becomes_new(self.W.t)
        else:
            self.removed_by_mismatch()

    def start_after_stop(self):
        self.up = True
        if self.applied_on_disk and self.next_key is not None:
            self.line("starts: its own peer_id %s is no longer in the roster and its next key's is" % self.peer_id)
            self.applied_on_disk = False
            self.becomes_new(self.W.t)

    def handshake_with(self, peer):
        if self.removed:
            self.line("no handshake with %s: removed" % peer)
            return None
        named = self.pair_keys.get(peer)
        kind = "a first contact, naming no pair key" if named is None else "naming %s" % named
        self.line("a handshake with %s as %s: %s" % (peer, self.peer_id, kind))
        return [self.W.t, peer, self.peer_id, named]


def run(case, cls=Device):
    W = C.World(["E5"], ["E5"], -1000 if case == "d" else None, 0, cls)
    M = W.M
    hs = []
    if case == "d":
        W.at(0, M.rotate)
    W.at(100, lambda: W.signer.chain.append(ENTRY))                  # the signer co-signed it: its head too
    W.at(100, lambda: M.apply_device_entry("D''" if case == "c" else "D'", stop_in_step=(case == "b")))
    if case == "b":
        W.at(110, M.start_after_stop)
    W.at(150, lambda: hs.append(M.handshake_with("Q")))
    if case == "d":
        W.at(200, M.rotate)
    W.run(300)
    rec = W.record()
    out = OrderedDict([
        ("M at the end", OrderedDict([("peer_id", M.peer_id), ("device key", M.device), ("next key", M.next_key),
                                      ("private keys held", M.private), ("sessions", list(M.sessions.values())),
                                      ("pair keys", list(M.pair_keys.values())), ("removed", M.removed)])),
        ("the handshake with Q at 150 s (t, peer, as, the pair key it names)", hs[0]),
        ("alarms", M.alarms_raised),
        ("M's chain from E5", rec["M's chain from E5"]),
        ("submissions (t, body, SUBMIT_RESULT)", rec["submissions (t, body, SUBMIT_RESULT)"]),
        ("lines (t, who, what)", rec["lines (t, who, what)"]),
    ])
    return out


def check(x, case):
    end = x["M at the end"]
    hs = x["the handshake with Q at 150 s (t, peer, as, the pair key it names)"]
    if case in ("a", "b", "d"):
        assert end["peer_id"] == "P(D')" and end["device key"] == "D'" and end["next key"] is None, end
        assert "D" not in end["private keys held"] and end["sessions"] == [] and end["pair keys"] == [], end
        assert hs == [150, "Q", "P(D')", None], hs                       # a first contact with no pair key
        assert not x["alarms"], x
    assert x["M's chain from E5"][-1] == ENTRY, x                       # M's head is the 0x04's entry
    if case == "b":
        assert [l for l in x["lines (t, who, what)"] if l[0] == 110 and "applies the 0x04: it is P(D')" in l[2]], x
    if case == "c":
        assert end["removed"] and end["sessions"] == [] and x["alarms"] and x["alarms"][0][0] == 100, x
        assert hs is None, hs
    if case == "d":
        sub = x["submissions (t, body, SUBMIT_RESULT)"]
        # B1 refused with 7 at 0 s and submitted no more (it would have been at 3,600 s); the rotation of 200 s is built
        # on the new record's counter (4, kept by the 0x04) plus one
        assert [s[0] for s in sub][:1] == [0] and 3600 not in [s[0] for s in sub], sub
        # ... built on M's head then, the 0x04's entry (E6), not on E5
        assert [s[1] for s in sub if s[0] == 200] == ["B2 (on %s, counter 5, K')" % ENTRY], sub
        assert [l for l in x["lines (t, who, what)"] if "its pending rotation names P(D)" in l[2]], x


REQUIRED = ("(a) until the step in which it applies the entry M is its old peer_id. From that step it is the new one: D' "
            "is its device key and D's private half is erased, every session it held is erased, and its next handshake "
            "with each peer is a first contact with no pair key. (b) the entry is applied in what M kept; at its start M "
            "finds its own peer_id no longer in the roster and its next key's in it, and takes D' up then, as in (a). (c) M "
            "is removed, as by a removal: it raises an alarm and holds no session. (d) the pending binding is dropped and "
            "submitted no more, and its new static keys are erased; a rotation begun after that, under the new peer_id, is "
            "built with the new record's counter plus one")

READINGS = [
    "names, not bytes: the device keys, peer_ids, sessions and pair keys are named; P(x) is the peer_id made from the "
    "device key x (K5P §2)",
    "a 0x04 keeps everything of the record but the device key, the counter among them (§3.4), so the new record's counter "
    "is 4 and the rotation of (d)'s 200 s names 5",
    "(d): the signer's limit on bindings counts M's last binding at -1,000 s, so a submission at 200 s is refused with 7 "
    "as at 0 s; the row asks only what it is built with",
]


def cn196():
    cases = OrderedDict()
    for k in "abcd":
        x = run(k)
        check(x, k)
        cases["(%s)" % k] = x
    return OrderedDict([("record", "node-device-key-replaced"),
                        ("rows", "CN196 (control draft 136, §3.4 'The machine whose device key is replaced')"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS), ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn196()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
