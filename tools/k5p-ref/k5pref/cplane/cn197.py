"""Control draft 138, row CN197: the signer's limits on bindings across a device-key replacement (§5.1, §3.4), in signer
time, on KC's signer (signer.Signer): its binding limits (binding_check, binding_cosigned) and the move a co-signed 0x04
makes (device_replaced), with peer_ids named.

(a) The signer co-signs member M's binding at 0 s; at 1,000 s it co-signs a 0x04 that replaces M's device key (M's new
peer_id M'); M, as M', submits a binding at 1,200 s, the same body again at 3,599 s and at 3,600 s. (b) Two hubs, H1 and
H2. The signer co-signs H2's binding at 0 s (no other hub has rotated); at 1,000 s a 0x04 that replaces H2's device key
(H2'); H2, as H2', submits a binding at 3,599 s and the same body at 3,600 s. longest_absence is its default."""

import json
import os
from collections import OrderedDict

from .signer import LONGEST_ABSENCE, Signer


class Hubs:
    """What binding_check asks of the state: whether a peer_id is a hub's."""

    def __init__(self, hubs):
        self.names = set(hubs)

    def hub(self, pid):
        return pid if pid in self.names else None


def signer(hubs=()):
    s = Signer.__new__(Signer)
    s.state, s.bindings, s.hub_bindings, s.alarms = Hubs(hubs), {}, {}, []
    s.time, s.longest_absence, s.bindings_lost_at = 0, LONGEST_ABSENCE, None
    return s


def submit(s, t, target, rows):
    s.time = t
    v = s.binding_check(target, "net", "binding of %s at %d s" % (target, t))
    if v is not None and v[0] == "refuse":
        rows.append([t, "a binding of %s" % target, "SUBMIT_RESULT %d" % v[1], v[2], len(s.alarms)])
        return
    s.binding_cosigned(target)
    rows.append([t, "a binding of %s" % target, "co-signed", None, len(s.alarms)])


def replace(s, t, old, new, rows):
    s.time = t
    if old in s.state.names:
        s.state.names.discard(old)
        s.state.names.add(new)
    s.device_replaced(old, new)
    rows.append([t, "a 0x04: %s becomes %s" % (old, new), "co-signed", None, len(s.alarms)])


def run(case, cls=None):
    s = signer(("H1", "H2") if case == "b" else ())
    if cls is not None:
        s.__class__ = cls
    rows = []
    who = "H2" if case == "b" else "M"
    submit(s, 0, who, rows)
    replace(s, 1000, who, who + "'", rows)
    for t in ((1200, 3599, 3600) if case == "a" else (3599, 3600)):
        submit(s, t, who + "'", rows)
    return OrderedDict([("events (t, what, the signer's answer, why, alarms so far)", rows),
                        ("the signer's last binding per peer_id at the end", OrderedDict(sorted(s.bindings.items()))),
                        ("its hubs' last bindings at the end", OrderedDict(sorted(s.hub_bindings.items())))])


def check(x, case):
    ev = x["events (t, what, the signer's answer, why, alarms so far)"]
    got = [(e[0], e[2]) for e in ev if e[1].startswith("a binding") and e[0] > 0]
    if case == "a":
        assert got == [(1200, "SUBMIT_RESULT 7"), (3599, "SUBMIT_RESULT 7"), (3600, "co-signed")], got
        assert [e[4] for e in ev if e[0] in (1200, 3599)] == [1, 2], ev           # the alarm, each time
    else:
        assert got == [(3599, "SUBMIT_RESULT 7"), (3600, "co-signed")], got
        assert [e[4] for e in ev if e[0] == 3599] == [1], ev                    # its own hour: the alarm
        assert "one machine" in [e for e in ev if e[0] == 3599][0][3], ev


REQUIRED = ("(a) the binding of 1,200 s is refused, SUBMIT_RESULT 7, with the alarm: a second binding of that machine "
            "inside 3,600 seconds. At 3,599 s the same; at 3,600 s it is co-signed: the hour is counted from the binding "
            "of 0 s, not from the replacement. (b) at 3,599 s refused with 7 and the alarm (its own hour); at 3,600 s "
            "co-signed: the last binding the signer holds for a hub is H2's own, under its new peer_id, and holds back no "
            "binding of H2's")

READINGS = ["names, not bytes: peer_ids are named (M, M', H1, H2, H2'); the record runs the reference's signer's own "
            "binding limits and the move a co-signed 0x04 makes, at the instants given; the entries' bytes and their "
            "other checks (§2.4) are not run",
            "times are signer time; 'the same body again' is a submission of a body the signer has not co-signed, so it is "
            "judged again (§5.1's stored answer is for a body co-signed)"]


def cn197():
    cases = OrderedDict()
    for k in "ab":
        x = run(k)
        check(x, k)
        cases["(%s)" % k] = x
    return OrderedDict([("record", "node-binding-limits-follow-the-machine"),
                        ("rows", "CN197 (control draft 138, §5.1, §3.4: the binding limits across a 0x04)"),
                        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
                        ("required", REQUIRED), ("readings", READINGS), ("cases", cases)])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn197()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
