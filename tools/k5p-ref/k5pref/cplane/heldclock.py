"""Job 88 (control draft 97's table, L527) and control draft 102 (§8, row CN170): GET_HELD at a hold's end, on a
clock, as node records.

The machine m1 holds a re-root R; R's hold ends at 100 s. When it ends m1 asks each hub GET_HELD (§4.3), and applies R
once more than half of the hub list has answered it whole. Draft 97's row: a GET_HELD with no whole answer is sent again
1, 2 and 4 seconds later (at 1, 3 and 7 s), each time with a new nonce, then abandoned; its next trigger is each HEAD
round. Draft 102 (§8 L534-538): after its repeats a hub is asked again only when a HEAD arrives from that hub, never by
the asker's clock; a HEAD within 7 s after the last GET_HELD sent to that hub (a repeat included) starts nothing; the ask
it starts is a new series with its own repeats. The answers are part KH's (heldcase.Machine and Hub: a whole answer, its
nonce, what it names); this adds the clock, the resends and the HEADs."""

import json
import os
from collections import OrderedDict

from .heldcase import Hub, Machine

RESENDS = (1, 2, 4)
HOLD_END = 100
HEAD_QUIET = 7          # draft 102: a HEAD within 7 s after the last GET_HELD sent to its hub starts nothing


class ClockedHeld:
    def __init__(self, hubs, lost_until, silent, heads, log):
        self.log, self.t = log, 0
        self.hubs = OrderedDict((h, Hub(h, "b0", [])) for h in hubs)
        for h in self.hubs.values():
            h.held = ["R"]                          # each hub holds R too: its answer names it, and m1 holds it
            if h.name in silent:
                h.hostile = "silent"
        self.m = Machine("m1", "b0", [], list(hubs), log)
        self.m.emit = lambda *w: self.emit(*w)      # the machine's own lines (WHOLE, APPLY, ...) at the clock's second
        self.m.hold("R", ["tokA", "tokB"], "two", False)
        self.lost_until = dict(lost_until)          # hub -> its frames to m1 are lost before this second
        self.heads = heads                          # (second, hub): a HEAD from that hub (its 60-second round)
        self.series = {}                            # hub -> [next resend second or None, gaps left]
        self.asked = []                             # (second, hub, nonce) every GET_HELD sent

    def emit(self, *w):
        self.log.append("%5d > %s" % (self.t, " ".join(str(x) for x in w)))

    def send(self, frm, to, frame):
        if frm == "m1":
            if frame[0] == "ASK":
                self.asked.append((self.t, to, int(frame[1])))
                self.emit("SEND m1 %s GET_HELD nonce=%s" % (to, frame[1]))
                for fr in self.hubs[to].answer(int(frame[1])):
                    self.send(to, "m1", fr)
            return
        if self.t < self.lost_until.get(frm, -1):
            self.emit("LOST %s m1 %s" % (frm, frame[0] if frame[0] != "END" else "HELD_END nonce=%s" % frame[1]))
            return
        if frame[0] == "END":
            self.emit("RECV m1 %s HELD_END nonce=%s" % (frm, frame[1]))
        self.m.receive(frm, frame, self.send)

    def waits_for(self, hub):
        """The hold's end still waits for that hub: R not applied, and no whole answer from that hub counted for it."""
        return self.m.applied != "R" and "R" in self.m.held and hub not in self.m.counts.get("R", set())

    def ask(self, hub, why):
        self.emit("ASK m1 %s (%s)" % (hub, why))
        self.m.ask(hub, self.send)                  # a new nonce each time (heldcase: a counter from 1)

    def last_sent(self, hub):
        return max((t for t, h, _n in self.asked if h == hub), default=None)

    def head_starts(self, hub):
        """Draft 102: a HEAD from a hub the hold's end still waits for starts an ask, unless a GET_HELD was sent to that
        hub within the 7 s before it (the repeats still running carry the ask)."""
        last = self.last_sent(hub)
        return self.waits_for(hub) and (last is None or self.t - last > HEAD_QUIET)

    def start_series(self, hub, why):
        self.ask(hub, why)
        self.series[hub] = [self.t + RESENDS[0], list(RESENDS[1:])]

    def second(self):
        if self.t == HOLD_END:
            self.m.hold_ends("R")
            self.emit("HOLDEND m1 R")
            for h in self.hubs:
                self.start_series(h, "the hold ended")
        for hub in list(self.series):
            nxt, gaps = self.series[hub]
            if not self.waits_for(hub):
                del self.series[hub]
            elif nxt is not None and self.t >= nxt:
                self.ask(hub, "no whole answer: §8's resend, a new nonce")
                self.series[hub] = [self.t + gaps[0], gaps[1:]] if gaps else [None, []]
                if not gaps:
                    self.series[hub] = [None, []]
        for at, hub in self.heads:
            if at == self.t:
                self.emit("RECV m1 %s HEAD" % hub)
                if self.head_starts(hub):
                    self.start_series(hub, "a HEAD from that hub, the hold's end still waits for it (draft 102)")

    def run(self, until):
        while self.t <= until:
            self.second()
            self.t += 1


def held_clocked():
    log = []
    x = ClockedHeld(["ha", "hb", "hc"], lost_until={"hb": 160}, silent={"hc"},
                    heads=[(160, "ha"), (160, "hb"), (170, "hc"), (220, "hc")], log=log)
    x.run(230)
    asked = OrderedDict((h, [[t, n] for t, hh, n in x.asked if hh == h]) for h in x.hubs)
    applied_at = next((int(l.split(">")[0]) for l in log if " > APPLY m1 R" in l), None)
    rec = OrderedDict([
        ("record", "node-held-clocked"), ("rows", "CN170 (control draft 102, §8 L534-538); draft 97's table: GET_HELD "
                                                  "when a hold has ended; §4.3"),
        ("what", "m1 holds a re-root R whose hold ends at 100 s; three hubs ha, hb and hc, so R is applied on whole answers "
                 "from two. Each hub holds R. ha answers at once. hb answers every GET_HELD, but its frames to m1 are lost "
                 "until 160 s. hc answers nothing. HEADs come from ha and hb at 160 s and from hc at 170 and 220 s"),
        ("required", "at 100 s m1 asks each hub (nonce 1). ha's whole answer counts at once. To hb and hc, with no whole "
                     "answer, GET_HELD again at 101, 103 and 107 s, each with a new nonce (2, 3, 4), then nothing until a "
                     "HEAD from that hub (never by m1's own clock): hb's HEAD at 160 s starts a new ask (nonce 5), whose whole answer is the second, and R "
                     "is applied at 160 s. ha's HEAD asks nothing (its answer counted). hc's HEADs at 170 and 220 s ask "
                     "nothing: the hold's end no longer waits"),
        ("GET_HELD sent (second, nonce), by hub", asked), ("applied at", applied_at),
        ("log", log),
    ])
    assert asked["ha"] == [[100, 1]], rec
    assert asked["hb"] == [[100, 1], [101, 2], [103, 3], [107, 4], [160, 5]], rec
    assert asked["hc"] == [[100, 1], [101, 2], [103, 3], [107, 4]], rec
    assert applied_at == 160, rec
    return rec


def asked_by_hub(x):
    return OrderedDict((h, [[t, n] for t, hh, n in x.asked if hh == h]) for h in x.hubs)


def applied(log):
    return next((int(l.split(">")[0]) for l in log if " > APPLY m1 R" in l), None)


def cn170_b():
    log = []
    x = ClockedHeld(["ha", "hb", "hc"], lost_until={"hb": 130}, silent={"hc"},
                    heads=[(103, "hb"), (110, "hb"), (114, "hb"), (115, "hb")], log=log)
    x.run(200)
    asked = asked_by_hub(x)
    out = OrderedDict([("GET_HELD sent (second, nonce), by hub", asked), ("applied at", applied(log)), ("log", log)])
    assert asked["ha"] == [[100, 1]], out
    assert asked["hb"] == [[100, 1], [101, 2], [103, 3], [107, 4], [115, 5], [116, 6], [118, 7], [122, 8]], out
    assert asked["hc"] == [[100, 1], [101, 2], [103, 3], [107, 4]], out
    assert out["applied at"] is None, out
    return out


def cn170_c():
    log = []
    x = ClockedHeld(["ha", "hb", "hc"], lost_until={"hb": 160}, silent={"hc"}, heads=[], log=log)
    x.run(HOLD_END + 3600)
    asked = asked_by_hub(x)
    out = OrderedDict([("ran until (s)", HOLD_END + 3600), ("GET_HELD sent (second, nonce), by hub", asked),
                       ("applied at", applied(log)), ("log", log)])
    assert asked["ha"] == [[100, 1]], out
    assert asked["hb"] == asked["hc"] == [[100, 1], [101, 2], [103, 3], [107, 4]], out
    assert out["applied at"] is None, out
    return out


def held_heads():
    return OrderedDict([
        ("record", "node-held-heads"), ("rows", "CN170 (b) and (c) (control draft 102, §8 L534-538)"),
        ("what", "as node-held-clocked (m1 holds R, its hold ends at 100 s; hubs ha, hb, hc; ha answers at once; hb "
                 "answers every ask; hc answers nothing). (b) the same until 107 s; then HEADs from hb arrive at 103, 110, "
                 "114 and 115 s, and hb's frames to m1 are lost until 130 s. (c) as node-held-clocked, with no HEAD from "
                 "any hub after 100 s, for an hour"),
        ("required", "(b) the HEADs at 103, 110 and 114 s start nothing (each within 7 s after the GET_HELD of 103 or "
                     "107 s); the one at 115 s starts a new ask (nonce 5), repeated at 116, 118 and 122 s (6, 7, 8); "
                     "nothing to hb after 122 s, and R is not applied. (c) nothing is sent to hb or hc after 107 s, and R "
                     "is not applied"),
        ("(b) HEADs from hb at 103, 110, 114 and 115 s", cn170_b()),
        ("(c) no HEAD for an hour", cn170_c()),
    ])


def main(out_dir):
    for rec in (held_clocked(), held_heads()):
        with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
    return applied(held_clocked()["log"])
