"""Control draft 131, row CN191: a machine that slept a day (the conventions, "A machine whose timers did not run"), on
KC's signer (CN186's FirstSigner) and the time machine (timecase.TimeMachine).

(a) CN186's signer S, as in its case (a): CN179's world, R' applied, S started 30 s after R' as the signer with K2, its
signer time 10,030, both hubs answering its catch-up at once. Its hubs ha and hb answer no TIME ask, so a TIME round is
owed every 70 seconds: at its start it asks each hub, evaluates 10 s later with too few answers, and asks again 60 s after
that evaluation (§5.2). It holds a session with each hub and sends a HEAD on each when it becomes Established and every
60 s after (§4.1 rule 1); it signs a heartbeat every 60 s (§5.1, §6.1) and saves its signer time at each whole minute of
its running time and before each heartbeat it signs is sent (§5.2, control draft 132). It
runs 200 s from its start; then its timers do not run for 86,400 s of its clock; then they run again, and it runs 130 s
more. (b) CN179's member M, top and est 9,000 after H0, with a session with each hub, a HEAD on each every 60 s, and its
est counted every second and saved at each whole minute of its running time (§6.3): the same 200 s, 86,400 s and 130 s. Times are each machine's own
clock, 0 at S's start and at M's first second."""

import json
import os
from collections import OrderedDict

from .. import stated as ST
from ..wire import rep
from .cn186 import FirstSigner, World, member
from .signer import Signer
from .tier1 import H

HUBS = ["ha", "hb"]
GAP = 86400             # the row's day
AWAKE, AFTER = 200, 130
HEAD_EVERY = SAVE_EVERY = 60
TIME_WAIT, TIME_AGAIN = 10, 60      # §5.2: evaluated 10 s after the first ask; asked again 60 s after the evaluation
START_TIME = 10030      # CN186 (a): S's signer time at its start


class Box:
    """A machine's clock and its timers. Awake, the clock counts a second at a time and what is due is done; asleep, the
    clock counts on and no timer runs; in the second the timers run again, what fell due meanwhile is done once
    (draft 131): each timer that is due fires once, and its next is counted from then."""

    def __init__(self, name):
        self.name = name
        self.t = 0
        self.stamp = None                         # a mutation's: every line of a made-up day stamped at the wake
        self.lines, self.frames = [], []
        self.due = OrderedDict()                  # timer -> the second it is next due (None: not running)
        self.written = None                       # (second, value): the last write to its disk

    def now(self):
        return self.stamp if self.stamp is not None else self.t

    def line(self, *w):
        self.lines.append([self.now(), self.name] + [str(x) for x in w])

    def send(self, to, *frame):
        self.frames.append([self.now(), self.name, to] + list(frame))

    def fire(self):
        for timer in list(self.due):
            d = self.due.get(timer)
            if d is not None and d <= self.t:
                self.due[timer] = None
                getattr(self, "on_" + timer.split()[0])(timer)

    def second(self):
        self.t += 1
        self.count(1)
        self.fire()

    def sleep(self, gap):
        """Its timers do not run for `gap` seconds of its clock; the clock, and every count kept by it, go on."""
        self.t += gap - 1
        self.count(gap - 1)
        self.second()                             # the second its timers run again

    # ---- the timers every machine here has
    def on_HEAD(self, timer):
        hub = timer.split()[1]
        self.send(hub, "HEAD")
        self.due[timer] = self.t + HEAD_EVERY

    def on_save(self, timer):
        """Every 60 s, at the whole minutes of its running time; on waking, at once, and the minutes do not move
        (control draft 132): the next save is at the next whole minute, not 60 s after this one."""
        self.save("a whole minute of its running time" if self.t % SAVE_EVERY == 0 else "at once, on waking")
        self.due[timer] = self.next_minute()

    def next_minute(self):
        return (self.t // SAVE_EVERY + 1) * SAVE_EVERY

    def write(self, value, why):
        """A value already on its disk in this second is not written again (§10: one write serves everything saved)."""
        if self.written == (self.t, value):
            return
        self.written = (self.t, value)
        self.line(self.SAVES, value, "(%s)" % why)

    def sessions_up(self):
        for h in HUBS:
            self.send(h, "HEAD")                  # §4.1 rule 1: when the session becomes Established
            self.due["HEAD %s" % h] = self.t + HEAD_EVERY
        self.due["save"] = self.next_minute()


class SignerBox(Box):
    def __init__(self, W):
        super().__init__("S")
        log, s2_log = [], []
        M, S2m = member(W, log), member(W, s2_log)
        M.give_reroot(W.objs["R'"][1], "R'")
        S2m.give_reroot(W.objs["R'"][1], "R'")
        for _ in range(30):
            S2m.tick()
        self.s = FirstSigner(W, [])
        self.s.start(False, est=S2m.est)
        assert self.s.time == START_TIME, self.s.time
        for h in HUBS:
            self.s.head_from(h, "same", [], [], None)
        assert self.s.caught_up
        self.saved = self.s.time
        self.beats = []                           # [t, issued, signer_gen]
        self.sessions_up()
        self.on_TIME("TIME ask")                  # §5.2: at its start, a TIME ask to every hub, its session up

    def count(self, n):
        if n == 1:
            k = len(self.s.log)
            Signer.tick(self.s)                   # signer time + 1; KC's heartbeat when 60 s have passed (§5.1)
            if "> HEARTBEAT" in self.s.log[k:]:
                issued = self.s.time
                self.beats.append([self.now(), issued, self.s.state.signer_gen])
                self.save("before its heartbeat is sent")     # §5.2 (control draft 132)
                self.line("HEARTBEAT issued", issued)
                for h in HUBS:
                    self.send(h, "HEARTBEAT", issued)
        else:
            self.s.time += n                      # §5.2: signer time is its continuous clock plus an offset

    SAVES = "saves its signer time"

    def save(self, why):
        self.saved = self.s.time
        self.write(self.saved, why)

    def on_TIME(self, timer):
        if timer == "TIME ask":
            for h in HUBS:
                self.send(h, "TIME")
            self.due["TIME evaluation"] = self.t + TIME_WAIT
        else:
            before = self.s.time
            self.s.candidates = {}                # no hub answered
            self.s.evaluate(len(HUBS))
            assert self.s.time == before
            self.line("TIME evaluation: no answer, too few; its time does not move")
            self.due["TIME ask"] = self.t + TIME_AGAIN

    def state(self):
        return OrderedDict([("signer time", self.s.time), ("saved signer time", self.saved)])


class MemberBox(Box):
    def __init__(self, W):
        super().__init__("M")
        self.m = member(W, [])
        assert self.m.top == 9000 and self.m.est == 9000
        self.saved = self.m.est
        self.sessions_up()

    def count(self, n):
        self.m.est += n                           # §6.3 rule 1: est counts the continuous clock

    SAVES = "saves its est"

    def save(self, why):
        self.saved = self.m.est
        self.m.saved_est = self.m.est
        self.write(self.saved, why)

    def state(self):
        return OrderedDict([("top", self.m.top), ("est", self.m.est), ("saved est", self.saved)])


def run(box):
    for _ in range(AWAKE):
        box.second()
    before = box.state()
    last = box.t
    box.sleep(GAP)
    wake = box.t
    at_wake = box.state()
    for _ in range(AFTER):
        box.second()
    sent = OrderedDict()
    for h in HUBS:
        for kind in ("HEAD", "TIME"):
            sent["%s to %s" % (kind, h)] = len([f for f in box.frames if f[0] == wake and f[2] == h and f[3] == kind])
    sent["heartbeats signed"] = len([l for l in box.lines if l[0] == wake and l[2].startswith("HEARTBEAT")])
    sent["TIME evaluations"] = len([l for l in box.lines if l[0] == wake and l[2].startswith("TIME evaluation")])
    sent["saves"] = len([l for l in box.lines if l[0] == wake and l[2].startswith("saves")])
    return OrderedDict([
        ("its timers last ran at", last),
        ("they run again at", wake),
        ("before the sleep", before),
        ("at the end of the second they run again", at_wake),
        ("done in that second", sent),
        ("at the end", box.state()),
        ("lines (t, machine, what)", box.lines),
        ("frames (t, from, to, frame)", box.frames),
    ])


def check_a(x):
    assert x["they run again at"] - x["its timers last ran at"] == GAP, x
    d = x["done in that second"]
    assert all(d["HEAD to %s" % h] == 1 for h in HUBS), d
    asks, evals = [d["TIME to %s" % h] for h in HUBS], d["TIME evaluations"]
    assert (asks == [1, 1] and evals == 0) or (asks == [0, 0] and evals == 1), d       # at most one or the other
    assert d["heartbeats signed"] == 1 and d["saves"] == 1, d
    at = x["at the end of the second they run again"]
    assert at["signer time"] == START_TIME + AWAKE + GAP and at["saved signer time"] == at["signer time"], at
    wake = x["they run again at"]
    beat = [l for l in x["lines (t, machine, what)"] if l[0] == wake and l[2].startswith("HEARTBEAT")]
    assert beat == [[wake, "S", "HEARTBEAT issued", str(at["signer time"])]], beat
    # draft 132: its time is on the disk before each heartbeat is sent, so before the sleep the saved time is the
    # issued of its last heartbeat; after the waking second it saves at the whole minutes of its running time
    lines = x["lines (t, machine, what)"]
    last = [int(l[3]) for l in lines if l[0] < x["its timers last ran at"] + 1 and l[2] == "HEARTBEAT issued"][-1]
    assert x["before the sleep"]["saved signer time"] == last, (x["before the sleep"], last)
    saves = [l for l in lines if l[0] > wake and l[2] == SignerBox.SAVES]
    assert [l[0] for l in saves if l[4] == "(a whole minute of its running time)"] == [86640, 86700], saves
    assert [l[0] for l in saves if l[4] == "(before its heartbeat is sent)"] == [86660, 86720], saves
    beats = [l for l in lines if l[2] == "HEARTBEAT issued"]
    for b in beats:                               # each heartbeat's issued is on the disk before it is sent
        i = lines.index(b)
        assert lines[i - 1][:4] == [b[0], "S", SignerBox.SAVES, b[3]], lines[i - 1:i + 1]


def check_b(x):
    assert x["they run again at"] - x["its timers last ran at"] == GAP, x
    d = x["done in that second"]
    assert all(d["HEAD to %s" % h] == 1 and d["TIME to %s" % h] == 0 for h in HUBS), d
    assert d["heartbeats signed"] == 0 and d["saves"] == 1, d
    at = x["at the end of the second they run again"]
    assert at["est"] == 9000 + AWAKE + GAP and at["saved est"] == at["est"], at
    wake = x["they run again at"]
    saves = [l[0] for l in x["lines (t, machine, what)"] if l[0] > wake and l[2] == MemberBox.SAVES]
    assert saves == [86640, 86700], saves                    # draft 132: the waking save does not move the minutes


REQUIRED = (
    "(a) In the second its timers run again S runs at most one time evaluation or sends one TIME ask to each hub, sends "
    "each hub one HEAD, and signs one heartbeat, whose issued is its signer time then; that time has gone on by the "
    "86,400 seconds and is saved. (b) M sends each hub one HEAD and no more; its est has gone on by the 86,400 seconds "
    "and is saved in that second. The saved values (draft 132): S's time is on the disk before each heartbeat is sent, "
    "so before the sleep its saved time is the issued of its last heartbeat, not the value of the last whole minute; "
    "and after the waking second each machine saves again at the whole minutes of its running time, not 60 seconds "
    "after the save it made on waking. An implementation that runs the day second by second sends about 1,200 TIME "
    "rounds and 1,440 HEADs to each hub in that second, and S signs 1,440 heartbeats")

READINGS = [
    "The 86,400 s are the time between the last second the timers ran (200 s) and the second they run again (86,600 s); "
    "the clock counts every one of them (draft 131: a hold, est and signer time go on by the whole gap)",
    "S's TIME round: an ask to each hub at its start (0 s), the evaluation 10 s later, and the next ask 60 s after the "
    "evaluation, at 70 s, 140 s, 210 s ... (§5.2). At 200 s the next due is the ask of 210 s, so on waking S sends one "
    "TIME ask to each hub and evaluates 10 s later. No hub answers, so no evaluation moves its time",
    "S's heartbeat is KC's signer's own rule (§5.1: due when 60 s of signer time have passed since the last one signed), "
    "so it falls due once however long the gap; S's first was at 1 s, one second after its catch-up, as in CN186",
    "The HEADs go on S's and M's sessions with ha and hb, Established at 0 s; nothing ends them in the sleep (K5P's own "
    "timers are not run here). The saves are of signer time (S) and est (M), at the whole minutes of each machine's "
    "running time (60 s, 120 s, ...), at once on waking (the minutes then unmoved: 86,640 s, 86,700 s), and for S "
    "before each heartbeat is sent (control draft 132). A value already written in that second is not written again "
    "(§10: one write serves everything saved): in S's waking second the heartbeat's save is the waking save",
    "The heartbeats go to both hubs; no hub's answer and no member's judging is part of the row, so their bytes are not "
    "made here (CN186's record has S's heartbeats as bytes, M judging them); each is its signer time as KC signs it",
]


def cn191():
    W = World()
    a, b = run(SignerBox(W)), run(MemberBox(W))
    check_a(a)
    check_b(b)
    return OrderedDict([
        ("record", "node-slept-a-day"),
        ("rows", "CN191 (control draft 131, the conventions: 'A machine whose timers did not run')"),
        ("what", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        (ST.KEY, ST.given(("R''s new standby key's seed (32 bytes)", rep(0x2A, 32)))),
        ("objects", OrderedDict((n, W.record_of(n)) for n in ("H0", "R'"))),
        ("cases", OrderedDict([("(a) S", a), ("(b) M", b)])),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn191()
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
