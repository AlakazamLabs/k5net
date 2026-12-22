#!/usr/bin/env python3
"""The control plane, PART KC (first half): A MACHINE'S TIME AND ITS LEASE
(spec/k5p-control-v1.md draft 27: sections 6.2, 6.3, 6.4, 6.5).

Three parts, kept apart: a MONITOR that judges how `top`, `est` and the lease moved at
each event, from the machine's own lines; a RULE MODEL of one machine, written from 6.2
and 6.3 in their order; MUTATIONS of the rule model, each of which the monitor must catch.

WHAT IS ASKED (the property table's rows): C7x (`top` rises only by an accepted
heartbeat's `issued`; `est` goes back only by the small allowance, by at most the save
interval at a start, or by a re-root with `lower`), C7b1 (a retired signer key moves no
time), C7b2 (no heartbeat of a lower epoch after a re-root), C7b3, C7b4 (a re-root
applied late without `lower` lengthens no lease), C7b6 (an old first heartbeat after a
start is harmless), and the lease rule itself (6.3 rule 4, 6.4).

SCALED NUMBERS (the spec's in brackets): the lease L = 3 ticks; `est` is saved every
SAVE = 2 ticks [60 s]; `est` is lowered by at most 1 for every RATE = 2 ticks since the
last lowering [200 millionths of the time elapsed]. One tick is one second of the
machine's continuous clock. RATE is nothing like 200 millionths: the rule's SHAPE is
checked (a bound that grows with the time since the last lowering, and a mark that is
reset), not its size. C7's arithmetic, the bound after a removal, is by hand.

AT A START (draft 27, the authors' ruling): `est` is its saved value or `top`, whichever is
higher; a machine with no saved `est` yet starts from `top`. Under draft 26 (`est` is the
saved value) a heartbeat that raised `est` between two saves left `est` far behind after
a restart: that rule is kept as a mutation, and the state is shown reachable under it.

JUDGING A REAL IMPLEMENTATION'S LOG: `--monitor <trace> --spec-numbers` judges with the
spec's own numbers in place of the scaled ones (one TICK is then one second).
A line `LEASEFOR <seconds>` among the definitions gives the lease the LEASE lines are about
(86,400 if there is none).

LEFT OUT: who can make a heartbeat (TC4); whether a re-root is valid (KB: here every
re-root given is a valid one above the machine's last); forks; the pass (KD); the
signer's own time (the second half, control_kc_signer.py).

RE-ARMING AFTER A RESTART (control draft 53, §6.3 rule 7):
after a start a machine may be made Fresh again by the heartbeat it ALREADY holds: one
whose `issued` EQUALS its saved `top`, handed to it by MORE THAN HALF of the hubs in its
list (the same heartbeat from each). It does not move `top`. Only after a start,
and only if `top` came from an accepted heartbeat (a re-root's `time` is no heartbeat).
So that a restart can only shorten a lease, the save interval is added to `est` when the
machine is re-armed, and that `est` is saved at once. CONSIDERED AND NOT ADOPTED: adding it
at EVERY start. The recorded run at 7957893 carried both as a switch and showed the cost:
a machine in touch with the signer, restarted a few times, had no lease with no outage at
all. Here that rule is the mutation `penalty-at-every-start`.

Trace lines (`>` = what the machine did):
  HUBS <n>                      how many hubs the machine's list has
  HUBGIVE <m> <hb> <hub>        that hub hands the machine that heartbeat on its session
  > REARM m hb                  Fresh again by the heartbeat it holds
  HB <id> <signer key> <issued> <epoch> <on|below|off>   a heartbeat; `on`: its head is the machine's head;
                                `below`: the entry below it on the chain (as good, and another heartbeat); `off`: not on the chain
  RR <id> <epoch> <time> <lower 0|1> <active signer key>
  MACHINE <name> <signer key> <joined|saved> <top> <est>
  GIVE <m> <id>   TICK <m>   RESTART <m>
  SETTLE <m>                    the operator's `k5net time settle`
  > SETTLED m                   est set down to top
  > ACCEPT m hb   > REFUSE m x   > APPLY m rr
  > TIME m <top> <est>          after every step
  > LEASE m <yes|no>            after every step: the direct-path lease, for one role
"""
import hashlib
import pickle
import sys
from collections import deque

L, SAVE, RATE = 3, 2, 2
MAXISSUED = 2 ** 61  # 6.2 step 1: a heartbeat's `issued` is below this, in every world (it is not scaled)
MAXTIME = 2 ** 61 - 604800   # section 1: a re-root's `time` is below this (so a heartbeat can still be above top for a week)
DEFAULT_L = 3      # the lease a trace has when it gives no LEASEFOR line; every new Monitor starts from it
# How `est` may be lowered (6.3 rule 2, draft 33): by at most 1 for every RATE ticks since
# the latest of the last LOWERING, the last re-root and the start, rounded down, and by at
# most CAP in one heartbeat (scaled: 1 tick for the spec's 121 seconds). THE MARK MOVES ONLY
# WHEN est ACTUALLY COMES DOWN: a heartbeat that lowers by nothing leaves it, so that the
# fractions add up across heartbeats. main sets the other rules only to show them:
#   MARK = "heartbeat": the allowance counts from the last accepted heartbeat (draft 28):
#                       a machine in touch is then never lowered, in whole seconds;
#   CAP = None: no cap (draft 27).
MARK, CAP = "lowering", 1
# The operator's `k5net time settle` (6.3, draft 31) acts only within SETTLE ticks [60 s] of
# an accepted heartbeat.
SETTLE = 2
# With a penalty a restart is no longer a step that repeats to no effect, so the
# explorations bound them: at most this many restarts in one run.
STARTS = 3


def allowance(elapsed):
    a = elapsed // RATE
    return a if CAP is None else min(a, CAP)


class World:
    def __init__(self):
        self.hb, self.rr = {}, {}
        self.hubs = 0

    def define(self, kind, a):
        if kind == "HB":
            self.hb[a[0]] = (a[1], int(a[2]), int(a[3]), a[4] in ("on", "below"))
        elif kind == "RR":
            self.rr[a[0]] = (int(a[1]), int(a[2]), a[3] == "1", a[4])
        elif kind == "HUBS":
            self.hubs = int(a[0])
        elif kind == "LEASEFOR":
            global L
            L = int(a[0])
        else:
            return False
        return True


# ----------------------------------------------------------------------------------------
# 1. THE MONITOR
# ----------------------------------------------------------------------------------------
class Monitor:
    def __init__(self):
        global L
        L = DEFAULT_L                           # a LEASEFOR of an earlier trace in the same file must not carry over a RESET
        self.w = World()
        self.top = self.est = None              # as the machine last said
        self.key, self.epoch = None, 0          # the active signer key and time_epoch, from what it applied
        self.heard = False                      # accepted a heartbeat since its start (or its last re-root)
        self.ever = False                       # has a `top` and an `est` at all
        self.clock = self.mark = 0              # ticks, and the tick of the last lowering
        self.ev = None                          # (kind, id) of this step
        self.did = None                         # ACCEPT / REFUSE / APPLY in this step
        self.owed = None
        self.hb_at = None                       # the tick of the last accepted heartbeat since the start or a re-root
        self.joined_at = None                   # the tick a joined machine first had an est
        self.recent = []                        # (tick, est) as said at the start, at each tick and at a re-root
        self.restarted = False                  # it has started and nothing has made it Fresh since
        self.top_hb = False                     # its top is an accepted heartbeat's issued (not a re-root's time)
        self.handed = {}                        # heartbeat -> the hubs that handed it since the start, issued == top

    def valid(self, h):
        key, issued, epoch, on = self.w.hb[h]
        return key == self.key and on and epoch >= self.epoch and (not self.ever or issued > self.top) and issued < MAXISSUED

    def rearm_ok(self, h):
        """The monitor's own reading of the re-arm rule: after a start and before anything
        has made it Fresh; a top that came from a heartbeat; and a heartbeat by the active
        key, on the chain, of a good epoch, whose issued EQUALS top."""
        key, issued, epoch, on = self.w.hb[h]
        return (self.w.hubs > 0 and self.ever and self.restarted and not self.heard and self.top_hb
                and key == self.key and on and epoch >= self.epoch and issued == self.top)

    def settle_ok(self):
        return self.ever and self.heard and self.hb_at is not None and self.clock - self.hb_at <= SETTLE

    def flush(self):
        bad = []
        if self.owed:
            bad.append({"SETTLED": "6.3: a heartbeat was accepted in the last 60 seconds, est is above top, and the operator's settle did nothing%s",
                        "ACCEPT": "C7b6/6.2: the heartbeat %s is by the active key, on the chain, of a good epoch and above top, and was not accepted",
                        "REARM": "6.3 (re-arm): after a start more than half of the hubs handed the heartbeat %s, whose issued equals the saved top, and the machine was not re-armed",
                        "APPLY": "6.5: the re-root %s was not applied"}[self.owed[0]] % self.owed[1])
        self.owed, self.ev, self.did = None, None, None
        return bad

    def feed(self, line):
        line = line.split("#", 1)[0].strip()
        if not line:
            return []
        out = line.startswith(">")
        w = line.lstrip("> ").split()
        kind, a = w[0], w[1:]
        if not out and self.w.define(kind, a):
            return []
        bad = [] if out else self.flush()
        if kind == "MACHINE":
            self.key = a[1]
            if a[2] == "saved":
                self.top, self.est, self.ever = int(a[3]), int(a[4]), True
                self.recent = [(0, self.est)]
                self.restarted = self.top_hb = True     # a machine with saved values has just started
        elif kind == "GIVE":
            self.ev = ("GIVE", a[1])
            if a[1] in self.w.hb and self.valid(a[1]):
                self.owed = ("ACCEPT", a[1])
            elif a[1] in self.w.rr and self.w.rr[a[1]][0] > self.epoch and self.w.rr[a[1]][1] < MAXTIME:
                self.owed = ("APPLY", a[1])
        elif kind == "HUBGIVE":
            h = a[1]
            self.ev = ("HUBGIVE", h)
            if self.valid(h):
                self.owed = ("ACCEPT", h)
            elif self.rearm_ok(h):
                self.handed.setdefault(h, set()).add(a[2])
                if len(self.handed[h]) > self.w.hubs // 2:
                    self.owed = ("REARM", h)
        elif kind == "REARM":
            h = a[1]
            if not self.restarted or self.heard:
                bad.append("6.3 (re-arm): the machine was re-armed by %s with no start since it was last Fresh: re-arming is for a start only" % h)
            elif not self.top_hb:
                bad.append("6.3 (re-arm): the machine was re-armed by %s, and its top is a re-root's time, not an accepted heartbeat's" % h)
            elif not self.rearm_ok(h):
                bad.append("6.3 (re-arm): the machine was re-armed by %s, which is not a heartbeat by the active key, on its chain, whose issued equals its top" % h)
            elif len(self.handed.get(h, ())) <= self.w.hubs // 2:
                bad.append("6.3 (re-arm): the machine was re-armed by %s, handed by %d of its %d hubs: more than half are needed" % (h, len(self.handed.get(h, ())), self.w.hubs))
            self.did, self.owed = ("REARM", h), None
        elif kind == "TICK":
            self.ev = ("TICK", None)
            self.clock += 1
        elif kind == "RESTART":
            self.ev = ("RESTART", None)
            self.heard = False
            self.hb_at = None                   # the settle's window is of a heartbeat accepted since this start
            self.restarted, self.handed = True, {}
            self.mark = self.clock              # a start is a mark: time before it is not counted
        elif kind == "SETTLE":
            self.ev = ("SETTLE", None)
            if self.settle_ok() and self.est > self.top:
                self.owed = ("SETTLED", "")
        elif kind == "SETTLED":
            if not self.settle_ok():
                bad.append("6.3: est was settled down to top with no heartbeat accepted in the last 60 seconds: on a machine that is cut off that is a fresh lease with no word from the signer")
            self.did, self.owed = ("SETTLED", None), None
            self.mark = self.clock              # a settle sets est: the allowance counts from it
        elif kind == "ACCEPT":
            h = a[1]
            key, issued, epoch, on = self.w.hb[h]
            if issued >= MAXISSUED:
                bad.append("6.2 step 1: the heartbeat %s was accepted, and its issued is 2^61 or more" % h)
            if key != self.key:
                bad.append("C7b1: the heartbeat %s, signed by %s, was accepted; the active signer key is %s" % (h, key, self.key))
            if epoch < self.epoch:
                bad.append("C7b2: the heartbeat %s of epoch %d was accepted after a re-root of epoch %d" % (h, epoch, self.epoch))
            if not on:
                bad.append("6.2 step 3: the heartbeat %s was accepted, and its head is not on the machine's chain" % h)
            if self.ever and issued <= self.top:
                bad.append("C7x/6.2 step 4: the heartbeat %s (issued %d) was accepted, and top is %d" % (h, issued, self.top))
            self.did, self.owed = ("ACCEPT", h), None
        elif kind == "APPLY":
            self.did, self.owed = ("APPLY", a[1]), None
        elif kind == "REFUSE":
            self.did = self.did or ("REFUSE", a[1])
        elif kind == "TIME":
            top, est = int(a[1]), int(a[2])
            ev = self.ev[0] if self.ev else None
            if self.did and self.did[0] == "ACCEPT":
                issued = self.w.hb[self.did[1]][1]
                if top != issued:
                    bad.append("C7x: after accepting a heartbeat issued %d, top is %d: it moves to that value and no further" % (issued, top))
                if not self.ever:
                    self.joined_at = self.clock
                    if est != issued:
                        bad.append("6.3 rule 3: a machine that has just joined takes est from its first heartbeat (%d), and est is %d" % (issued, est))
                elif issued >= self.est:
                    if est != issued:
                        bad.append("6.3 rule 2: a heartbeat issued %d, at or above est %d, leaves est at %d" % (issued, self.est, est))
                else:
                    allowed = allowance(self.clock - self.mark)
                    if est > self.est or est < issued or self.est - est > allowed:
                        bad.append("C7x/C7b3: a heartbeat issued %d lowered est from %d to %d; the allowance is %d" % (issued, self.est, est, allowed))
                    elif est != max(issued, self.est - allowed):
                        bad.append("6.3 rule 2: a heartbeat issued %d left est at %d; it is lowered from %d toward it by the allowance, %d (a clock that runs fast must come back)" % (issued, est, self.est, allowed))
                    if est < self.est:
                        self.mark = self.clock
                if MARK == "heartbeat":
                    self.mark = self.clock
                self.heard = self.ever = True
                self.hb_at = self.clock
                self.restarted, self.top_hb, self.handed = False, True, {}
            elif self.did and self.did[0] == "REARM":
                pen = SAVE
                if top != self.top or est != self.est + pen:
                    bad.append("6.3 (re-arm): a re-arm took (top, est) from (%d, %d) to (%d, %d); it leaves top%s" % (
                        self.top, self.est, top, est, " and adds the save interval to est: a restart may only shorten a lease"))
                self.heard, self.restarted, self.handed = True, False, {}
                self.recent = [(c, e) for c, e in self.recent if c > self.clock - SAVE] + [(self.clock, est)]
            elif self.did and self.did[0] == "SETTLED":
                if top != self.top or est != self.top:
                    bad.append("6.3: a settle took (top, est) from (%d, %d) to (%d, %d); it sets est to top and nothing else" % (self.top, self.est, top, est))
                self.mark = self.clock
                self.recent = [(c, e) for c, e in self.recent if c > self.clock - SAVE] + [(self.clock, est)]
            elif self.did and self.did[0] == "APPLY":
                epoch, time, lower, key = self.w.rr[self.did[1]]
                if time >= MAXTIME:
                    bad.append("section 1: the re-root %s was applied, and its time is 2^61 - 604,800 or more" % self.did[1])
                if top != time:
                    bad.append("6.5: after the re-root, top is %d and its time is %d" % (top, time))
                want = time if (lower or not self.ever) else max(self.est, time)
                if est != want:
                    if self.ever and not lower and est < self.est:
                        bad.append("C7b3/C7b4: a re-root without `lower` took est back from %d to %d: applied late, it would stretch every lease by its age" % (self.est, est))
                    else:
                        bad.append("6.5: after the re-root est is %d; it should be %d" % (est, want))
                self.key, self.epoch, self.heard, self.ever = key, epoch, False, True
                self.mark = self.clock
                self.restarted, self.top_hb, self.handed = False, False, {}
            elif ev == "TICK":
                if self.ever and (top != self.top or est != self.est + 1):
                    bad.append("C7x/6.3 rule 1: a tick took (top, est) from (%d, %d) to (%d, %d)" % (self.top, self.est, top, est))
            elif ev == "RESTART":
                if self.ever and top != self.top:
                    bad.append("C7x/6.3 rule 3: a restart took top from %d to %d (it is saved on every change)" % (self.top, top))
                # est is a SAVED value: one it had at a save in the last SAVE ticks (or at a
                # re-root, which saves). A heartbeat may have raised est since that save; then
                # top was raised with it, and top is saved on every change. So what is never
                # more than the save interval behind is max(est, top), not est.
                saved = {max(e, top) for c, e in self.recent if c > self.clock - SAVE}
                if self.joined_at is not None and self.clock - self.joined_at < SAVE:
                    saved.add(top)              # nothing saved yet: it starts from top
                if self.ever and est < top:
                    bad.append("C7x/6.3 rule 3: after a restart est is %d, below top %d: est is the saved value or top, whichever is higher" % (est, top))
                elif self.ever and est not in saved:
                    bad.append("C7x/6.3 rule 3: a restart took est from %d to %d, which is not a value saved in the last save interval (or top, if higher)" % (self.est, est))
                elif self.ever and est <= self.est - SAVE:
                    bad.append("C7x/6.3 rule 3: after a restart est is %d; it was %d: behind by the save interval or more" % (est, self.est))
            else:
                if self.ever and (top != self.top or est != self.est):
                    bad.append("C7x: (top, est) moved from (%d, %d) to (%d, %d) with no heartbeat accepted, no tick and no re-root" % (self.top, self.est, top, est))
            if ev == "RESTART" and self.ever:
                self.recent = [(self.clock, est)]       # what it starts with is what is saved now
            if self.ever or self.did:
                self.top, self.est = top, est
            if self.ever and (ev == "TICK" or (self.did and self.did[0] == "APPLY")):
                self.recent = [(c, e) for c, e in self.recent if c > self.clock - SAVE] + [(self.clock, est)]
        elif kind == "LEASE":
            holds = self.ever and self.heard and self.est - self.top <= L
            if a[1] == "yes" and not holds:
                why = "it has accepted no heartbeat since its start or its last re-root" if not self.heard else "est - top is %d, over %d" % (self.est - self.top, L)
                bad.append("6.3 rule 4: the lease is said to hold, and %s" % why)
            if a[1] == "no" and holds:
                bad.append("6.4: the lease holds (est - top is %d, a heartbeat accepted since the start) and is said not to" % (self.est - self.top))
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def canon(self):
        return (self.top, self.est, self.key, self.epoch, self.heard, self.ever, self.clock - self.mark,
                None if self.hb_at is None else min(self.clock - self.hb_at, SETTLE + 1),
                None if self.joined_at is None else min(self.clock - self.joined_at, SAVE),
                tuple((self.clock - c, e) for c, e in self.recent),
                self.restarted, self.top_hb, tuple(sorted((h, tuple(sorted(v))) for h, v in self.handed.items())))


# ----------------------------------------------------------------------------------------
# 2. THE RULE MODEL, and 3. its mutations
# ----------------------------------------------------------------------------------------
MUTATIONS = {
    "reroot-time-of-any-size": "a re-root whose time is 2^61 - 604,800 or more is applied",
    "issued-of-any-size-accepted": "a heartbeat by the active key with issued of 2^61 is accepted (est and top would jump there for good)",
    "retired-key-accepted": "a heartbeat by a key that used to be the signer is accepted",
    "lower-epoch-accepted": "a heartbeat of an epoch below time_epoch is accepted",
    "unknown-head-accepted": "a heartbeat whose head is not on the chain is accepted",
    "not-above-top-accepted": "a heartbeat whose issued is not above top is accepted (a replay)",
    "top-jumps-past-issued": "an accepted heartbeat moves top to est",
    "est-follows-a-heartbeat-down": "est is set to an accepted heartbeat's issued when that is lower",
    "lowering-mark-not-reset": "the mark is not moved when est is lowered",
    "allowance-from-the-last-heartbeat": "the allowance counts from the last accepted heartbeat (draft 28): a machine in touch is never lowered",
    "a-zero-lowering-moves-the-mark": "a heartbeat that lowers est by nothing moves the mark all the same",
    "lowering-uncapped-from-the-last-lowering": "est is lowered by the whole allowance since the last lowering, with no cap (draft 27's rule)",
    "reroot-takes-its-time": "a re-root without `lower` sets est to its time (no max)",
    "lower-flag-ignored": "a re-root with `lower` keeps the higher est",
    "reroot-leaves-top": "a re-root does not set top",
    "lease-with-no-heartbeat-since-start": "the lease holds after a restart before any heartbeat",
    "lease-right-after-a-reroot": "the lease holds after a re-root before the next heartbeat",
    "lease-never-expires": "the lease holds whatever est - top is",
    "top-not-saved": "a restart brings back an older top",
    "est-not-saved": "a restart brings back the est of the last start",
    "time-off-is-counted": "a restart adds to est",
    "est-below-top-at-a-start": "at a start est is the saved value even when top is higher (draft 26's rule)",
    "first-heartbeat-after-a-start-resets": "the first heartbeat after a start is taken as a joined machine takes it",
    "old-first-heartbeat-blocks": "the first heartbeat after a start sets top to est, so a newer one is refused",
    "heartbeat-before-reroot-key": "a re-root does not change the active signer key",
    "good-heartbeat-refused-when-old": "a heartbeat whose issued is below est is refused",
    "settle-at-any-time": "the operator's settle sets est to top with no heartbeat accepted in the last 60 seconds",
    "tick-not-counted": "est does not advance with the clock",
    "penalty-at-every-start": "CONSIDERED, NOT ADOPTED: the save interval is added to est at every start, not only at a re-arm",
    "rearm-from-one-hub": "one hub handing the heartbeat it holds re-arms the machine (not more than half)",
    "est-not-shortened": "a restart, or a re-arm, leaves est as saved: restarts can then roll est back for ever",
    "rearm-without-a-restart": "a machine that has not restarted is re-armed, and takes it as a fresh lease (est down to top)",
    "rearm-on-a-reroots-time": "a machine is re-armed by a heartbeat equal to a top that a re-root's time set",
    "rearm-by-any-equal-heartbeat": "a heartbeat equal to top re-arms though it is by a retired key or names a head not on the chain",
    "settle-after-a-rearm": "the settle's window counts a heartbeat accepted before the start, so a settle acts after a re-arm",
    "rearm-counts-hubs-not-heartbeats": "hubs that handed DIFFERENT heartbeats of that issued (another head) are counted together",
    "rearm-not-saved": "the est a re-arm leaves is not saved: the next restart brings back the one before",
}


class Machine:
    def __init__(self, world, key, saved, top, est, mutation=None):
        self.w, self.m = world, mutation
        self.key, self.epoch = key, 0
        self.ever = saved
        self.top, self.est = (top, est) if saved else (0, 0)
        self.saved_est, self.old_top = (self.est if saved else None), self.top
        self.heard = False
        self.clock = self.mark = 0
        self.first = False                      # no heartbeat yet since this start
        self.hb_at = None
        self.watch, self.reached = None, None   # for a goal: the tick at which est first read `watch`
        self.restarted, self.top_hb = saved, saved  # a machine with saved values has just started
        self.pre = None                         # the est it had when it restarted, last Fresh
        self.starts = 0                         # restarts so far (the explorations allow STARTS of them)
        self.handed, self.rearmed_by = {}, 0    # hubs that handed the heartbeat it holds; how many re-armed it last

    def step(self, ev):
        lines, m = [], self.m
        emit = lines.append
        if ev[0] in ("GIVE", "HUBGIVE") and ev[1] in self.w.hb:
            h = ev[1]
            key, issued, epoch, on = self.w.hb[h]
            emit("GIVE M %s" % h if ev[0] == "GIVE" else "HUBGIVE M %s %s" % (h, ev[2]))
            ok = (key == self.key or m == "retired-key-accepted") and (on or m == "unknown-head-accepted") \
                and (epoch >= self.epoch or m == "lower-epoch-accepted") \
                and (not self.ever or issued > self.top or m == "not-above-top-accepted") \
                and (issued < MAXISSUED or m == "issued-of-any-size-accepted")
            if m == "good-heartbeat-refused-when-old" and self.ever and issued < self.est:
                ok = False
            if not ok and ev[0] == "HUBGIVE" and self.rearm(h, ev[2]):
                emit("> REARM M %s" % h)
            elif not ok:
                emit("> REFUSE M %s" % h)
            else:
                emit("> ACCEPT M %s" % h)
                self.restarted, self.top_hb, self.handed = False, True, {}
                fresh = not self.ever or (m == "first-heartbeat-after-a-start-resets" and not self.first)
                self.old_top = self.top
                self.top = issued
                if fresh:
                    self.est = issued
                elif issued > self.est:
                    self.est = issued
                elif issued < self.est:
                    if m == "est-follows-a-heartbeat-down":
                        self.est = issued
                    else:
                        allowed = (self.clock - self.mark) // RATE if m == "lowering-uncapped-from-the-last-lowering" else allowance(self.clock - self.mark)
                        cut = min(self.est - issued, allowed)
                        self.est -= cut
                        if cut and m != "lowering-mark-not-reset":
                            self.mark = self.clock
                if (MARK == "heartbeat" or m == "allowance-from-the-last-heartbeat") and m not in ("lowering-uncapped-from-the-last-lowering", "lowering-mark-not-reset"):
                    self.mark = self.clock
                if m == "a-zero-lowering-moves-the-mark" and self.ever and issued < self.est + 1:
                    self.mark = self.clock
                if m == "top-jumps-past-issued" or (m == "old-first-heartbeat-blocks" and not self.first):
                    self.top = max(self.top, self.est)
                self.heard = self.ever = self.first = True
                self.hb_at = self.clock
        elif ev[0] == "GIVE":
            r = ev[1]
            epoch, time, lower, key = self.w.rr[r]
            emit("GIVE M %s" % r)
            if epoch <= self.epoch or (time >= MAXTIME and m != "reroot-time-of-any-size"):
                emit("> REFUSE M %s" % r)
            else:
                emit("> APPLY M %s" % r)
                if m != "reroot-leaves-top":
                    self.old_top = self.top
                    self.top = time
                if not self.ever or (lower and m != "lower-flag-ignored") or m == "reroot-takes-its-time":
                    self.est = time
                else:
                    self.est = max(self.est, time)
                self.epoch = epoch
                if m != "heartbeat-before-reroot-key":
                    self.key = key
                self.saved_est = self.est
                self.ever = True
                self.mark = self.clock
                if m != "lease-right-after-a-reroot":
                    self.heard = False
                self.restarted, self.top_hb, self.handed = False, False, {}
        elif ev[0] == "TICK":
            emit("TICK M")
            self.clock += 1
            if self.ever and m != "tick-not-counted":
                self.est += 1
            if self.ever and self.clock % SAVE == 0 and m != "est-not-saved":
                self.saved_est = self.est
        elif ev[0] == "SETTLE":
            emit("SETTLE M")
            recent = self.heard and self.hb_at is not None and self.clock - self.hb_at <= SETTLE
            if self.ever and self.est > self.top and (recent or m == "settle-at-any-time"):
                self.est = self.saved_est = self.top
                self.mark = self.clock
                emit("> SETTLED M")
            else:
                emit("> REFUSE M settle")
        elif ev[0] == "RESTART":
            emit("RESTART M")
            if self.ever and self.heard:
                self.pre = self.est
            if self.ever:
                kept = self.top if self.saved_est is None else self.saved_est
                self.est = (kept if m == "est-below-top-at-a-start" else max(kept, self.top)) + (1 if m == "time-off-is-counted" else 0)
                if m == "penalty-at-every-start":
                    self.est += SAVE
                    self.saved_est = self.est
            if m == "top-not-saved":
                self.top = self.old_top
            if m != "lease-with-no-heartbeat-since-start":
                self.heard = False
            self.first = False
            self.mark = self.clock
            if m != "settle-after-a-rearm":
                self.hb_at = None
            self.restarted, self.handed = True, {}
            self.starts += 1
        if self.watch is not None and self.reached is None and self.ever and self.est >= self.watch:
            self.reached = self.clock
        emit("> TIME M %d %d" % (self.top, self.est))
        holds = self.ever and self.heard and (self.est - self.top <= L or m == "lease-never-expires")
        emit("> LEASE M %s" % ("yes" if holds else "no"))
        return lines

    def rearm(self, h, hub):
        """The re-arm rule, in its order. Returns whether the machine is re-armed now."""
        m = self.m
        key, issued, epoch, on = self.w.hb[h]
        if m == "rearm-without-a-restart" and self.ever and self.heard and issued == self.top and key == self.key and on:
            self.est = self.saved_est = self.top
            self.rearmed_by = 0
            return True
        if not (self.w.hubs > 0 and self.ever and self.restarted and not self.heard and issued == self.top):
            return False
        if not (self.top_hb or m == "rearm-on-a-reroots-time"):
            return False
        if not ((key == self.key and on and epoch >= self.epoch) or m == "rearm-by-any-equal-heartbeat"):
            return False
        slot = "any" if m == "rearm-counts-hubs-not-heartbeats" else h
        self.handed.setdefault(slot, set()).add(hub)
        if len(self.handed[slot]) < (1 if m == "rearm-from-one-hub" else self.w.hubs // 2 + 1):
            return False
        self.rearmed_by = len(self.handed[slot])
        self.heard, self.restarted, self.handed = True, False, {}
        if m != "est-not-shortened":
            self.est += SAVE
        if m != "rearm-not-saved":
            self.saved_est = self.est
        return True

    def canon(self):
        return (self.pre, self.starts, self.restarted, self.top_hb, tuple(sorted((h, tuple(sorted(v))) for h, v in self.handed.items())), self.rearmed_by,
                self.key, self.epoch, self.ever, self.top, self.est, self.saved_est, self.old_top, self.heard,
                        self.clock % SAVE, self.clock - self.mark, self.first,
                None if self.hb_at is None else min(self.clock - self.hb_at, SETTLE + 1), self.reached, self.clock if self.watch is not None else 0)


# ----------------------------------------------------------------------------------------
# The configurations
# ----------------------------------------------------------------------------------------
class Config:
    def __init__(self, name, defs, machine, give, ticks, restarts=False, watch=None):
        self.name, self.defs, self.machine, self.give, self.ticks, self.restarts = name, defs, machine, give, ticks, restarts
        self.watch = watch
        self.settle = False
        self.signed_at = {}                     # heartbeat -> the tick the signer signs it at (not listed: there from the start)
        self.hubs, self.hubgive = (), ()        # the hubs that hand heartbeats, and which ones they hand


T1 = Config("T1: a running machine: heartbeats new, old, replayed, from a retired key, on an unknown head",
            ["HB h12 s1 12 0 on", "HB h15 s1 15 0 on", "HB h9 s1 9 0 on", "HB hold s0 30 0 on", "HB hoff s1 20 0 off"],
            "MACHINE M s1 saved 10 10", ["h12", "h15", "h9", "hold", "hoff"], 6)
T2 = Config("T2: restarts: est from the saved value, top kept, no lease before a heartbeat; an old heartbeat first",
            ["HB h11 s1 11 0 on", "HB h14 s1 14 0 on", "HB h17 s1 17 0 on"],
            "MACHINE M s1 saved 10 10", ["h11", "h14", "h17"], 5, restarts=True)
T3 = Config("T3: a machine that has just joined takes top and est from its first heartbeat, however old",
            ["HB h5 s1 5 0 on", "HB h20 s1 20 0 on", "HB h8 s1 8 0 on"],
            "MACHINE M s1 joined 0 0", ["h5", "h20", "h8"], 4, restarts=True)
T4 = Config("T4: a re-root sets time: applied late without `lower`; with `lower`; a new signer key; heartbeats of both epochs",
            ["RR r1 5 8 0 s2", "RR r2 9 4 1 s2", "HB a1 s1 12 0 on", "HB a2 s1 16 0 on", "HB b1 s2 9 5 on", "HB b2 s2 13 5 on",
             "HB c1 s2 5 9 on", "HB old s2 14 0 on"],
            "MACHINE M s1 saved 10 10", ["r1", "r2", "a1", "a2", "b1", "b2", "c1", "old"], 4)
T5 = Config("T5: est ahead of the signer: heartbeats below est lower it only by the allowance; the operator's settle",
            ["HB h11 s1 11 0 on", "HB h12 s1 12 0 on", "HB h13 s1 13 0 on", "HB h14 s1 14 0 on"],
            "MACHINE M s1 saved 10 16", ["h11", "h12", "h13", "h14"], 6)
T5.settle = True
# H2 (the final reading): a removed peer holds recorded heartbeats up to issued = R = 12.
# The honest bound: the lease holds for at most L ticks of running time after est reads R.
# UNDER THE ADOPTED RULE the run gives L + 2, and here is where the 2 comes from (the
# shortest trace): est first reads 12 at tick 2. The peer feeds issued 11 there: the
# allowance since the start is (2 - 0) // RATE = 1, the cap is 1, so est comes down to 11.
# Two ticks later est reads 13 and the peer feeds issued 12: the allowance since the last
# lowering (tick 2) is (4 - 2) // RATE = 1, so est comes down to 12. The lease then holds until est
# reads 15, at tick 7: five ticks after tick 2, which is L + 2. The FIRST of the two is the
# cap (the spec's 121 s). The SECOND is 200 millionths of the time since the first lowering,
# which is a fraction of a second in the spec's numbers and a whole tick here only because
# RATE is 2. If a change makes this 3, read the trace before changing the expected value.
T6 = Config("T6: a machine long up and never lowered; a removed peer feeds an old heartbeat, waits, then feeds its newest (issued 12)",
            ["HB h11 s1 11 0 on", "HB h12 s1 12 0 on"], "MACHINE M s1 saved 10 10", ["h11", "h12"], 14, watch=12)
# A machine in touch whose clock ran fast: est 3 ahead, a heartbeat at every tick. The
# allowance must add up across them (1 for every RATE ticks) and bring est back.
T7 = Config("T7: a machine in touch, its est ahead, a heartbeat every tick: est comes back by the allowance",
            ["HB h%d s1 %d 0 on" % (i, i) for i in range(11, 19)], "MACHINE M s1 saved 10 13", ["h%d" % i for i in range(11, 19)], 8)
# 6.2 step 1: a heartbeat by the ACTIVE key, on the chain, with issued = 2^61, at a running
# machine and at one that has just joined: refused; an ordinary one after it is accepted.
T8 = Config("T8: a heartbeat by the active key with issued = 2^61, at a running machine",
            ["HB hbig s1 %d 0 on" % MAXISSUED, "HB h11 s1 11 0 on"], "MACHINE M s1 saved 10 10", ["hbig", "h11"], 2)
T9 = Config("T9: a re-root whose time is exactly 2^61 - 604,800 (refused), and one a second below it (applied)",
            ["RR rbig 5 %d 0 s1" % MAXTIME, "RR rok 9 %d 0 s1" % (MAXTIME - 1), "HB hnext s1 %d 9 on" % MAXTIME], "MACHINE M s1 saved 10 10", ["rbig", "rok", "hnext"], 2)
# h10b is a second good heartbeat of the same issued that names another head on the chain
# (a signer that crashed can sign one): hubs split between the two are not a majority for either.
# Re-arming after a restart (decision 60). The machine holds h10 (its top is 10). Three
# hubs can each hand it h10 again, an older one, one by a retired key, one that names a head
# it lacks. h12 is a new heartbeat, for when the signer is back.
T10 = Config("T10: after a restart, three hubs: the heartbeat it holds from more than half of them re-arms it; nothing else does",
             ["HUBS 3", "HB h10 s1 10 0 on", "HB h10b s1 10 0 on", "HB h9 s1 9 0 on", "HB h10r s0 10 0 on", "HB h10f s1 10 0 off", "HB h12 s1 12 0 on"],
             "MACHINE M s1 saved 10 10", ["h12"], 5, restarts=True)
T10.hubs, T10.hubgive = ("ha", "hb", "hc"), ("h10", "h10b", "h9", "h10r", "h10f", "h12")    # h12 too: a re-arm on a heartbeat accepted before the start
T10.settle = True
T11 = Config("T11: two hubs: both must hand it", ["HUBS 2", "HB h10 s1 10 0 on", "HB h11 s1 11 0 on"],
             "MACHINE M s1 saved 10 10", ["h11"], 5, restarts=True)
T11.hubs, T11.hubgive = ("ha", "hb"), ("h10",)
T12 = Config("T12: a re-root sets top to its time; a restart; hubs hand a heartbeat of the new key whose issued equals that time",
             ["HUBS 3", "RR r1 5 20 0 s2", "HB n20 s2 20 5 on", "HB n22 s2 22 5 on", "HB h10 s1 10 0 on"],
             "MACHINE M s1 saved 10 10", ["r1", "n22"], 3, restarts=True)
T12.hubs, T12.hubgive = ("ha", "hb", "hc"), ("n20", "h10")
# A machine in touch: a heartbeat every tick whose issued is the signer's time now (10 + the
# tick), and restarts. No hubs, no re-arming: this world is for what a restart costs.
T13 = Config("T13: a machine in touch that restarts: a heartbeat at every tick, issued the signer's time",
             ["HB c%d s1 %d 0 on" % (i, 10 + i) for i in range(1, 7)], "MACHINE M s1 saved 10 10", ["c%d" % i for i in range(1, 7)], 6, restarts=True)
T13.signed_at = {"c%d" % i: i for i in range(1, 7)}     # nobody holds a heartbeat before the signer signs it
CONFIGS = [T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13]


def start(cfg, mutation=None):
    mon, lines = Monitor(), list(cfg.defs) + [cfg.machine]
    w = World()
    for line in lines:
        assert not mon.feed(line), line
        a = line.split()
        w.define(a[0], a[1:])
    a = cfg.machine.split()
    mach = Machine(w, a[2], a[3] == "saved", int(a[4]), int(a[5]), mutation)
    mach.watch = cfg.watch
    return mach, mon, lines


def events_of(cfg, a):
    return [("GIVE", g) for g in cfg.give if a.clock >= cfg.signed_at.get(g, 0)] + [("HUBGIVE", h, hub) for h in cfg.hubgive for hub in cfg.hubs] \
        + ([("TICK",)] if a.clock < cfg.ticks else []) + ([("RESTART",)] if cfg.restarts and a.starts < STARTS else []) \
        + ([("SETTLE",)] if cfg.settle else [])


def explore(cfg, mutation=None, limit=400000, goal=None):
    mach, mon, _ = start(cfg, mutation)
    digest = lambda a, o: hashlib.blake2b(repr((a.canon(), o.canon())).encode(), digest_size=16).digest()
    first = digest(mach, mon)
    parent = {first: None}
    queue = deque([(first, pickle.dumps((mach, mon)))])
    transitions = 0

    def trace(key, last):
        evs = []
        while parent[key] is not None:
            key, ev = parent[key]
            evs.append(ev)
        a, _, lines = start(cfg, mutation)
        for ev in reversed(evs):
            lines += a.step(ev)
        return lines + last

    while queue:
        here, blob = queue.popleft()
        evs = events_of(cfg, pickle.loads(blob)[0])
        for ev in evs:
            a, o = pickle.loads(blob)
            before = (a.top, a.est, a.heard, a.clock - a.mark, None if a.hb_at is None else a.clock - a.hb_at)
            lines = a.step(ev)
            transitions += 1
            for n, line in enumerate(lines):
                bad = o.feed(line)
                if bad:
                    return len(parent), transitions, (bad[0], trace(here, lines[:n + 1]))
            bad = o.flush()
            if bad:
                return len(parent), transitions, (bad[0], trace(here, lines))
            if goal is not None and goal(a, before, ev, lines):
                return len(parent), transitions, ("GOAL REACHED", trace(here, lines))
            key = digest(a, o)
            if key not in parent:
                if len(parent) >= limit:
                    return len(parent), transitions, ("STATE LIMIT REACHED: not exhaustive", [])
                parent[key] = (here, ev)
                queue.append((key, pickle.dumps((a, o))))
    return len(parent), transitions, None


leased = lambda lines: lines[-1].endswith("yes")
# What a restart costs a machine IN TOUCH: it has just accepted the signer's heartbeat of
# this very tick, and has no lease.
in_touch_no_lease = lambda a, b, ev, ls: ev[0] == "GIVE" and any(l.startswith("> ACCEPT") for l in ls) and a.top == 10 + a.clock and not leased(ls)
GOALS = [
    ("T1: the lease holds", T1, lambda a, b, ev, ls: leased(ls), True),
    ("T1: the lease runs out by the clock alone", T1, lambda a, b, ev, ls: ev[0] == "TICK" and a.heard and not leased(ls), True),
    ("T1: a heartbeat brings an expired lease back", T1, lambda a, b, ev, ls: ev[0] == "GIVE" and b[2] and b[1] - b[0] > L and leased(ls), True),
    ("T1: a heartbeat not above top changes top or est (a replay extends a lease)", T1,
     lambda a, b, ev, ls: ev[0] == "GIVE" and a.w.hb[ev[1]][1] <= b[0] and (a.top, a.est) != b[:2], False),
    ("T1: the retired key's heartbeat changes top or est (C7b1)", T1,
     lambda a, b, ev, ls: ev == ("GIVE", "hold") and (a.top, a.est) != b[:2], False),
    ("T2: after a restart, an old heartbeat first and then a newer one are both accepted (C7b6)", T2,
     lambda a, b, ev, ls: ev == ("GIVE", "h17") and "> ACCEPT M h17" in ls and a.clock == 0, True),
    ("T2: the lease holds after a restart with no heartbeat since", T2, lambda a, b, ev, ls: ev[0] == "RESTART" and leased(ls), False),
    ("T3: a joined machine takes an old heartbeat, then moves up to a newer one", T3, lambda a, b, ev, ls: a.top == 20 and a.est >= 20, True),
    ("T4 (C7b4): est lower after the late re-root without `lower` than before it", T4,
     lambda a, b, ev, ls: ev == ("GIVE", "r1") and "> APPLY M r1" in ls and a.est < b[1], False),
    ("T4 (LIMIT, 6.5): est lower after the re-root WITH `lower` than before it", T4,
     lambda a, b, ev, ls: ev == ("GIVE", "r2") and "> APPLY M r2" in ls and a.est < b[1], True),
    ("T4 (C7b2): a heartbeat of epoch 0 accepted after the first re-root", T4,
     lambda a, b, ev, ls: a.epoch >= 5 and ev[0] == "GIVE" and ev[1] in ("a1", "a2", "old") and any(l.startswith("> ACCEPT") for l in ls), False),
    ("T4: the lease holds again after the re-root, by the new key's heartbeat", T4, lambda a, b, ev, ls: a.epoch == 5 and leased(ls), True),
    ("T7: a machine in touch with est ahead has est brought back to the heartbeats", T7, lambda a, b, ev, ls: a.est == a.top and a.top >= 14, True),
    ("T5: est comes down by the allowance", T5, lambda a, b, ev, ls: ev[0] == "GIVE" and a.est < b[1], True),
    ("T5: the operator's settle, within the window after a heartbeat, takes est down to top by more than the cap", T5,
     lambda a, b, ev, ls: ev[0] == "SETTLE" and a.est == a.top and b[1] - a.est > 1, True),
    ("T5: a settle changes est with no heartbeat accepted in the window", T5,
     lambda a, b, ev, ls: ev[0] == "SETTLE" and a.est != b[1] and (a.hb_at is None or a.clock - a.hb_at > SETTLE), False),
    ("T5: est comes down again before the rate allows (the mark is reset)", T5, lambda a, b, ev, ls: ev[0] == "GIVE" and a.est < b[1] and b[3] < RATE, False),
    ("T2 (draft 27): after a restart est is behind what it was by the save interval or more", T2,
     lambda a, b, ev, ls: ev[0] == "RESTART" and a.est <= b[1] - SAVE, False),
    ("T3: a machine that has just joined and restarts at once starts with est at top", T3,
     lambda a, b, ev, ls: ev[0] == "RESTART" and a.ever and a.est == a.top and a.clock == 0 and a.starts == 1, True),
    ("T13: a machine in touch (it has just accepted the signer's heartbeat of this tick) has no lease after restarts", T13, in_touch_no_lease, False),
    ("T10: re-armed with est below the est it had when it restarted (a restart lengthens a lease)", T10,
     lambda a, b, ev, ls: rearmed(ls) and a.pre is not None and a.est < a.pre, False),
    ("T10: a settle acts after a re-arm, with no heartbeat accepted since the start", T10,
     lambda a, b, ev, ls: ev[0] == "SETTLE" and "> SETTLED M" in ls and a.hb_at is None, False),
    ("T10: a settle acts after a restart, a re-arm, and then a new heartbeat", T10,
     lambda a, b, ev, ls: ev[0] == "SETTLE" and "> SETTLED M" in ls and a.rearmed_by >= 2 and a.starts >= 1, True),
    ("T10: re-armed by the heartbeat it holds, the lease holds again with the signer silent", T10,
     lambda a, b, ev, ls: rearmed(ls) and leased(ls) and a.top == 10, True),
    ("T10: re-armed by a heartbeat it accepted before the restart (its top moved to 12, then a start)", T10,
     lambda a, b, ev, ls: rearmed(ls) and a.top == 12, True),
    ("T10: re-armed with fewer than two of three hubs", T10, lambda a, b, ev, ls: rearmed(ls) and a.rearmed_by < 2, False),
    ("T10: re-armed by an older heartbeat, a retired key's, or one that names a head it lacks", T10,
     lambda a, b, ev, ls: rearmed(ls) and ev[1] not in ("h10", "h10b", "h12"), False),
    ("T10: a re-arm moves top, or moves est back", T10, lambda a, b, ev, ls: rearmed(ls) and (a.top != b[0] or a.est < b[1]), False),
    ("T10: re-armed twice with no restart between", T10, lambda a, b, ev, ls: rearmed(ls) and b[2], False),
    ("T10: after a re-arm a new heartbeat is accepted as ever", T10,
     lambda a, b, ev, ls: ev == ("GIVE", "h12") and "> ACCEPT M h12" in ls and a.rearmed_by >= 2, True),
    ("T11: with two hubs, one alone re-arms", T11, lambda a, b, ev, ls: rearmed(ls) and a.rearmed_by < 2, False),
    ("T11: with two hubs, both re-arm", T11, lambda a, b, ev, ls: rearmed(ls) and a.rearmed_by == 2 and leased(ls), True),
    ("T12: re-armed on a top that is a re-root's time", T12, lambda a, b, ev, ls: rearmed(ls) and a.epoch == 5, False),
    ("T12: before the re-root, the old key's heartbeat it holds re-arms it", T12, lambda a, b, ev, ls: rearmed(ls) and a.epoch == 0, True),
    ("T12: after the re-root and a restart, only a new heartbeat brings the lease back", T12,
     lambda a, b, ev, ls: a.epoch == 5 and ev == ("GIVE", "n22") and leased(ls), True),
]
rearmed = lambda lines: any(l.startswith("> REARM") for l in lines)


def main(argv):
    global L, SAVE, RATE, CAP, MARK
    import control_trace
    if "--spec-numbers" in argv:
        global DEFAULT_L, SETTLE
        L, SAVE, RATE, CAP = 86400, 60, 5000, 121      # 1 for every 5,000 s is 200 millionths
        DEFAULT_L, SETTLE = 86400, 60
        argv = [a for a in argv if a != "--spec-numbers"]
        if not argv or argv[0] != "--monitor":
            raise SystemExit("--spec-numbers is for --monitor: the explorations are sized for the scaled numbers")
    if len(argv) >= 2 and argv[0] == "--monitor":
        return control_trace.judge(Monitor, argv[1], "KC (time)")
    if len(argv) >= 2 and argv[0] == "--walks":       # --walks <file> [count] [steps] [seed]
        n = [int(x) for x in argv[2:5]] + [20, 40, 1][len(argv[2:5]):]
        return control_trace.walks(lambda cfg: start(cfg), events_of, CONFIGS, n[0], n[1], n[2], argv[1])
    ok = True
    print("WORK: %d configurations, %d goals, %d mutations (each tried on the configurations in order)" % (len(CONFIGS), len(GOALS), len(MUTATIONS)), flush=True)
    for cfg in CONFIGS:
        states, transitions, found = explore(cfg)
        print("config %s\n    states=%d transitions=%d %s" % (cfg.name, states, transitions,
              "VIOLATION: " + found[0] if found else "every property holds on every transition"), flush=True)
        if found:
            ok = False
            for line in found[1][-14:]:
                print("      " + line)
    for label, cfg, goal, expected in GOALS:
        _, _, found = explore(cfg, goal=goal)
        if found and found[0] != "GOAL REACHED":
            ok = False
            print("goal %s: NO ANSWER: %s" % (label, found[0]), flush=True)
            continue
        got = bool(found)
        print("goal %s: %s%s" % (label, "REACHABLE" if got else "not reachable", "" if got == expected else "   UNEXPECTED"), flush=True)
        ok = ok and got == expected
    for name in MUTATIONS:
        hit = None
        for cfg in CONFIGS:
            _, _, found = explore(cfg, name, limit=60000)
            if found and not found[0].startswith("STATE LIMIT"):
                hit = (cfg.name.split(":")[0], found[0])
                break
        if hit is None:
            ok = False
            print("mutation %-38s NOT CAUGHT" % name, flush=True)
        else:
            print("mutation %-38s caught in %s: %s" % (name, hit[0], hit[1]), flush=True)
    _, _, found = explore(T2, "est-below-top-at-a-start")
    shown = bool(found) and "below top" in found[0]
    print("DRAFT 26's RULE (est at a start is the saved value): after a restart est is below top, behind by more than the save interval: %s"
          % ("it is; draft 27's rule calls it a violation" if shown else "NOT SHOWN"), flush=True)
    ok = ok and shown
    # H2: how long after est first read R = 12 can the lease still hold, with no heartbeat
    # above 12 in the world? The honest bound is L ticks.
    for label, mark, cap, want in (("draft 27: the allowance counts from the last lowering, no cap", "lowering", None, 5),
                                   ("draft 28: from the last accepted heartbeat, and one heartbeat lowers est by at most 1", "heartbeat", 1, 2),
                                   ("DRAFT 33: from the last lowering, and one heartbeat lowers est by at most 1", "lowering", 1, 2)):
        MARK, CAP = mark, cap
        _, _, bad = explore(T6)
        most = 0
        for k in range(1, 12):
            _, _, found = explore(T6, goal=lambda a, b, ev, ls, k=k: leased(ls) and a.reached is not None and a.clock - a.reached >= L + k)
            if found and found[0] == "GOAL REACHED":
                most = k
        print("H2 (%s): the lease still holds up to %d tick(s) past its %d after est first read R%s%s"
              % (label, most, L, "  (the cap once, and one more from the scaled rate's coarseness: two heartbeats two ticks apart)" if cap else "", "" if not bad else "   [T6 itself: " + bad[0] + "]"), flush=True)
        ok = ok and not bad and most == want
    # A machine in touch (T7: a heartbeat every tick, est 3 ahead): is est ever brought back?
    for label, mark, want in (("draft 28: the allowance counts from the last accepted heartbeat", "heartbeat", False),
                              ("DRAFT 33: from the last lowering", "lowering", True)):
        MARK, CAP = mark, 1
        _, _, found = explore(T7, goal=lambda a, b, ev, ls: ev[0] == "GIVE" and a.est < b[1] and b[4] is not None and b[4] <= 1)
        got = bool(found) and found[0] == "GOAL REACHED"
        print("IN TOUCH (%s): est is lowered by a heartbeat that comes within one tick of the one before it: %s%s"
              % (label, "REACHABLE" if got else "not reachable: a clock that ran fast never comes back", "" if got == want else "   UNEXPECTED"), flush=True)
        ok = ok and got == want
    MARK, CAP = "lowering", 1
    print("RESULT: %s" % ("every configuration holds, every goal is as expected, every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
