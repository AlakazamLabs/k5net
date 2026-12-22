#!/usr/bin/env python3
"""The control plane, PART KC (second half): THE SIGNER'S OWN RULES
(spec/k5p-control-v1.md draft 27: sections 2.3 "And only a few", 4.3's last paragraph,
5.1 and 5.2).

Three parts, kept apart: a MONITOR that judges the signer's lines; a RULE MODEL of the
signer written from 5.1 and 5.2; MUTATIONS of the rule model, each of which the monitor
must catch.

WHAT IS ASKED (the property table's rows):
  C17   one token key gets a few one-token removals co-signed in any window of signer
        time; a signer that starts without its count treats every key as at its limit;
  C16a  a signer that has caught up with a hub holding the true head never co-signs at a
        position that head or its ancestors occupy;
  C16b  no member can keep a started signer from signing;
  C16c  no hub that names a head it won't deliver can, for more than three waits;
  C16d  no second re-root for one prev, unless every earlier one was a held form made
        void by a veto the signer holds;
  5.1   never two different ordinary bodies for one prev; nothing signed after a start
        before the catch-up;
  C7b5  one hub alone can't move the signer's time (5.2).

SCALED NUMBERS (the spec's in brackets): LIM = 2 removals [3] in W = 3 ticks [86,400 s];
a named head with no progress fails after FAILT = 2 ticks [10 s] (a hub may name a new head at every tick); 3 failures [3] and the
hub is ignored for IGN = 5 ticks [600 s]; a HEAD counts for a network submission for
FRESH = 2 ticks [150 s, inclusive: the first age refused is 151]; a time candidate is capped at CAP = 4 above `issued` [604,800].

JUDGING A REAL IMPLEMENTATION'S LOG: `--monitor <trace> --spec-numbers` judges with the
spec's own numbers in place of the scaled ones (one TICK is then one second).

LEFT OUT: whether an entry is otherwise valid (TC1, KA, KD); the standby key's own record
(the same rule as C16d, on another medium); invites; `lower`.

Trace lines (`>` = what the signer did). Definitions:
  BODY <id> <prev> <ord|remove1|rr2|rrh|bindhub|bind> <key|-> [<key,...|-> [<lift,...>]]    a body, its position, its kind, the one approving key
                                (for `bindhub`, a hub's binding, 0x03: the HUB it is of, in place of a key;
                                for `bind`, a member's binding, 0x03: the MACHINE it is of, in place of a key);
                                for a re-root, the keys whose vetoes its change lists (4.3, draft 46; none if absent or `-`),
                                then the lifted notice ids its state lists (3.6; none if absent)
  LIFTED <lift,...>             the lifted notice ids in the state at the signer's starting head
  ABSENCE <n>                   the signer's setting longest_absence for this trace (3.4); without the line it is ABS
  TRUE <id>                     that body is already on the true chain, at its prev
  HUB <h> <true|behind|fail>    what a hub does when asked HEAD: delivers the true chain;
                                has nothing above the signer; names a head and never delivers it
  NHUBS <n>                     the size of the hub list
  HUBHELD <h> <id>              that hub holds the held re-root <id> (a BODY of kind rrh)
  REPORTDEF <h> <signer key> <issued> <est>          a hub's TIME report
  SIGNER <head position> <time> <key>
Events:
  START <clean|lost>            a start; `lost`: without its saved records and counts
  HEADFROM <h>   MEMBERHEAD     a hub answers HEAD; a member names a head
  TICK
  SUBMIT <body> <net|console|force>      (`force`: at the console, with the explicit confirmation of 3.4)
  PREPARE <body>                the signer saves the body's id for its position and stops before it signs (5.1)
  VETO <key>                    the signer is given a veto of that key
  REPORT <h>   EVAL             a TIME report arrives; the 10 seconds of waiting end
  > HOLD r                      the signer holds a held re-root a hub gave it (GET_HELD, 5.1)
  > APPLY b   > CAUGHTUP   > COSIGN b   > REFUSE b   > HEARTBEAT   > IGNORE h   > TIMESET t
  > AGAIN b                     a body it has co-signed is submitted again: the stored co-signature (code 0)
A two-token re-root (rr2) in these worlds keeps the signer's key as active: on co-signing
one the signer has accepted it, and signs a heartbeat at once (5.2, 6.5).
"""
import hashlib
import pickle
import sys
from collections import deque

LIM, W, FAILT, FAILS, IGN, FRESH, CAP = 2, 3, 2, 3, 5, 2, 4
ABS = 3         # longest_absence, in ticks of signer time [2,592,000 s]: one hub's binding after another's (3.4, draft 49)
HB = 1          # a heartbeat every HB ticks once caught up [60 s]
BW = 2          # one binding of a machine in this many ticks of signer time [3,600 s] (5.1; draft 56: and none in the
                # first BW after a start without its records)


class World:
    def __init__(self):
        self.body, self.true, self.hub, self.report = {}, {}, {}, {}
        self.hubheld = {}
        self.nhubs = 0
        self.signer = None
        self.carries = {}                       # re-root body -> the vetoed keys its change lists
        self.absence = None                     # the signer's longest_absence, if the trace sets it
        self.lifts, self.lifted0 = {}, frozenset()  # re-root body -> the lifted ids its state lists; those of the starting state

    def lifted(self, head):
        """The lifted list of the state at `head`: the last two-token re-root's below it,
        or the starting state's. (No body of these worlds is a reinstate.)"""
        while head in self.body:
            if self.body[head][1] == "rr2":
                return self.lifts[head]
            head = self.body[head][0]
        return self.lifted0

    def define(self, kind, a):
        if kind == "BODY":
            self.body[a[0]] = (a[1], a[2], a[3])
            self.carries[a[0]] = frozenset(a[4].split(",")) if len(a) > 4 and a[4] != "-" else frozenset()
            self.lifts[a[0]] = frozenset(a[5].split(",")) if len(a) > 5 else frozenset()
        elif kind == "LIFTED":
            self.lifted0 = frozenset(a[0].split(","))
        elif kind == "ABSENCE":
            self.absence = int(a[0])
        elif kind == "TRUE":
            self.true[self.body[a[0]][0]] = a[0]
        elif kind == "HUB":
            self.hub[a[0]] = a[1]
        elif kind == "NHUBS":
            self.nhubs = int(a[0])
        elif kind == "HUBHELD":
            self.hubheld.setdefault(a[0], []).append(a[1])
        elif kind == "REPORTDEF":
            self.report[a[0]] = (a[1], int(a[2]), int(a[3]))
        elif kind == "SIGNER":
            self.signer = (a[0], int(a[1]), a[2])
        else:
            return False
        return True

    def candidate(self, h, key):
        """5.2: a report yields a candidate only if the heartbeat is by the signer's own
        current key: issued + min(est - issued, the cap); nothing if est < issued."""
        k, issued, est = self.report[h]
        if k != key or est < issued:
            return None
        return issued + min(est - issued, CAP)


# ----------------------------------------------------------------------------------------
# 1. THE MONITOR
# ----------------------------------------------------------------------------------------
class Monitor:
    def __init__(self):
        self.w = World()
        self.clock = 0
        self.started = False
        self.caught = False
        self.answered, self.saw_true = set(), False
        self.pending, self.fails, self.ignored = {}, {}, {}
        self.delivered, self.applied = set(), set()
        self.cosigned = {}                      # prev -> ordinary body, since the last `lost` start
        self.done = set()                       # bodies whose co-signature it has stored (since the last `lost` start)
        self.rr = {}                            # prev -> re-roots co-signed there (for ever: C16d has no such excuse)
        self.vetoes = set()
        self.hb_at = None                       # the tick of its last heartbeat since the start
        self.held, self.dead = set(), set()     # held re-roots the signer holds; those another re-root ended
        self.removals = {}                      # key -> the SIGNER TIMES of its one-token removals co-signed (2.3: "of signer time")
        self.lost_at = None
        self.hubbind = {}                       # hub -> signer time of the last binding of it that the signer co-signed
        self.bind = {}                          # machine -> signer time of the last binding of it that the signer co-signed (5.1)
        self.fresh = None                       # tick of the last HEAD from a hub with nothing above
        self.reports = set()
        self.time = None
        self.ev = None
        self.owed = set()

    def ready(self):
        """5.1: caught up when at least one hub has answered and everything delivered is applied;
        a named head is waited for unless its hub is ignored."""
        return bool(self.answered) and self.delivered <= self.applied and not [h for h in self.pending if h not in self.ignored]

    def live(self):
        """4.3: a held re-root the signer holds, not void by a veto it holds, not ended by another re-root."""
        return [r for r in sorted(self.held) if r not in self.dead and self.w.body[r][2] not in self.vetoes]

    def flush(self):
        bad = []
        if self.started and not self.caught and self.ready():
            bad.append("C16c: a hub has answered, everything delivered is applied, no head is being waited for, and the signer is not caught up")
        for kind, x in sorted(self.owed):
            bad.append({"COSIGN": "5.1/C17: the body %s would pass on the signer's head, nothing forbids it, and it was not co-signed",
                        "AGAIN": "5.1: the body %s, which the signer has co-signed, was submitted again and was not answered with the stored co-signature (a retry after a lost reply must be harmless)",
                        "IGNORE": "C16c: the hub %s has failed three times and is not ignored",
                        "HOLD": "5.1: a hub answered and holds the held re-root %s, and the signer does not hold it (GET_HELD before its first signature)",
                        "HEARTBEAT": "5.1: the signer is caught up and a heartbeat is due at this tick, and it signed none%s",
                        "HEARTBEAT-NOW": "6.5: the signer co-signed the two-token re-root %s, which names its key as active, and signed no heartbeat at once",
                        "TIMESET": "5.2: more than half of the hubs gave a candidate above its time and the signer's time did not move to %s"}[kind] % x)
        self.owed, self.ev = set(), None
        return bad

    def allowed(self, b, via):
        """Would the spec have the signer co-sign this body now? (The monitor's own reading.)"""
        prev, kind, key = self.w.body[b]
        if via == "net" and not (self.caught and self.fresh is not None and self.clock - self.fresh < FRESH):
            return False
        if prev != self.head:
            return False
        if kind in ("rr2", "rrh"):
            return all(self.w.body[r][1] == "rrh" and self.w.body[r][2] in self.vetoes for r in self.rr.get(prev, []) if r != b) \
                and b not in self.rr.get(prev, []) and self.vetoes <= self.w.carries[b] \
                and self.w.lifted(self.head) <= self.w.lifts[b]
        if self.cosigned.get(prev) not in (None, b):
            return False                        # another body's id is saved for this position
        if self.live():
            return False                        # a live held re-root: no ordinary entry (4.3), whatever its prev
        if kind == "remove1":
            if self.lost_at is not None and self.time < self.lost_at + W:
                return False
            return len([t for t in self.removals.get(key, []) if t > self.time - W]) < LIM
        if kind == "bindhub":
            if self.lost_at is not None and self.time < self.lost_at + BW:
                return False                    # 5.1 (draft 56): no binding at all, a hub's too; the console's confirmation lifts 3.4's guard only
            return via == "force" or self.hub_guard(key) is None
        if kind == "bind":
            return self.bind_guard(key) is None    # the console overrides nothing here (5.1: every other check is the same)
        return True

    def bind_guard(self, machine):
        """5.1: why the signer must not co-sign a binding of `machine` now, or None. One
        binding of a machine in BW of signer time; a signer that lost its records counts
        every machine's last binding as made at its start (draft 56)."""
        if self.lost_at is not None and self.time < self.lost_at + BW:
            return "the signer lost its records less than 3,600 s of signer time ago"
        if machine in self.bind and self.bind[machine] > self.time - BW:
            return "the last binding of %s is younger than 3,600 s of signer time" % machine
        return None

    def hub_guard(self, hub):
        """3.4 (draft 49): why the signer must not co-sign a binding of `hub` now, or None.
        Another hub's last binding it co-signed is younger than longest_absence in signer
        time; a signer that lost its records counts every hub's as made at its start."""
        absence = self.w.absence or ABS
        if self.lost_at is not None and self.time < self.lost_at + absence:
            return "the signer lost its records less than longest_absence ago"
        for other, t in sorted(self.hubbind.items()):
            if other != hub and t > self.time - absence:
                return "the last binding of hub %s is younger than longest_absence" % other
        return None

    def feed(self, line):
        line = line.split("#", 1)[0].strip()
        if not line:
            return []
        out = line.startswith(">")
        w = line.lstrip("> ").split()
        kind, a = w[0], w[1:]
        if not out and self.w.define(kind, a):
            if kind == "SIGNER":
                self.head, self.time, self.key = self.w.signer
            return []
        bad = [] if out else self.flush()
        W_ = self.w
        if kind == "START":
            self.started, self.caught = True, False
            self.hb_at = None
            self.answered, self.saw_true, self.pending, self.fails, self.ignored = set(), False, {}, {}, {}
            self.fresh, self.reports = None, set()
            if a[0] == "lost":
                self.hubbind = {}
                self.bind = {}
                self.cosigned, self.lost_at = {}, self.time
                self.done = set()
                self.held, self.rr = set(), {}      # its records are gone; what the hubs hold restores them
        elif kind == "HEADFROM":
            h = a[0]
            if h not in self.ignored:
                self.answered.add(h)
                if W_.hub[h] != "fail":
                    self.owed |= {("HOLD", r) for r in W_.hubheld.get(h, []) if r not in self.held}
                if W_.hub[h] == "true":
                    self.saw_true = True
                    p = self.head
                    while p in W_.true:
                        self.delivered.add(W_.true[p])
                        p = W_.true[p]
                    self.fresh = self.clock
                elif W_.hub[h] == "behind":
                    self.fresh = self.clock
                elif self.clock not in self.pending.get(h, ()) and len(self.pending.get(h, ())) < FAILS:
                    self.pending[h] = self.pending.get(h, ()) + (self.clock,)     # one more head named
        elif kind == "MEMBERHEAD":
            pass
        elif kind == "PREPARE":
            self.cosigned[W_.body[a[0]][0]] = a[0]
            self.started = self.caught = False
        elif kind == "TICK":
            self.clock += 1
            for h in list(self.pending):
                keep = tuple(t for t in self.pending[h] if self.clock - t < FAILT)
                self.fails[h] = self.fails.get(h, 0) + len(self.pending[h]) - len(keep)
                if self.fails[h] >= FAILS:
                    self.fails[h], keep = 0, ()
                    self.ignored[h] = self.clock
                    self.owed.add(("IGNORE", h))
                if keep:
                    self.pending[h] = keep
                else:
                    del self.pending[h]
            for h in list(self.ignored):
                if self.clock - self.ignored[h] >= IGN and ("IGNORE", h) not in self.owed:
                    del self.ignored[h]
            if self.time is not None:
                self.time += 1
            if self.caught and (self.hb_at is None or self.clock - self.hb_at >= HB):
                self.owed.add(("HEARTBEAT", ""))
        elif kind == "SUBMIT":
            self.ev = ("SUBMIT", a[0], a[1])
            if a[0] in self.done:               # 5.1 (draft 36): the same body again gets the stored co-signature; checked first
                self.owed.add(("AGAIN", a[0]))
            elif self.allowed(a[0], a[1]):
                self.owed.add(("COSIGN", a[0]))
        elif kind == "AGAIN":
            if a[0] not in self.done:
                bad.append("5.1: the signer answered %s with a stored co-signature, and it has co-signed no such body since it last lost its records" % a[0])
            self.owed.discard(("AGAIN", a[0]))
        elif kind == "VETO":
            self.vetoes.add(a[0])
        elif kind == "REPORT":
            self.reports.add(a[0])
        elif kind == "EVAL":
            cands = [c for c in (W_.candidate(h, self.key) for h in sorted(self.reports)) if c is not None]
            if len(cands) > W_.nhubs / 2 and min(cands) > self.time:
                self.owed.add(("TIMESET", str(min(cands))))
        # ---- what the signer did
        elif kind == "APPLY":
            self.applied.add(a[0])
            self.head = a[0]
        elif kind == "HOLD":
            r = a[0]
            self.held.add(r)
            if r not in self.rr.get(W_.body[r][0], []):
                self.rr.setdefault(W_.body[r][0], []).append(r)     # a re-root for that prev exists: its record is restored
            self.owed.discard(("HOLD", r))
        elif kind == "CAUGHTUP":
            if not self.ready():
                bad.append("5.1: the signer says it is caught up, and %s" % (
                    "no hub has answered" if not self.answered else
                    "an entry a hub delivered is not applied" if not self.delivered <= self.applied else
                    "a head a hub named is still being waited for"))
            self.caught = True
        elif kind == "HEARTBEAT":
            if not self.caught:
                bad.append("5.1: the signer signed a heartbeat after a start, before it had caught up")
            self.hb_at = self.clock
            self.owed = {o for o in self.owed if o[0] not in ("HEARTBEAT", "HEARTBEAT-NOW")}
        elif kind == "IGNORE":
            self.owed.discard(("IGNORE", a[0]))
        elif kind == "COSIGN":
            b = a[0]
            self.done.add(b)
            prev, bkind, key = W_.body[b]
            via = self.ev[2] if self.ev else "net"
            if via == "net" and not self.caught:
                bad.append("5.1: the signer co-signed %s from the network after a start, before it had caught up" % b)
            elif via == "net" and not (self.fresh is not None and self.clock - self.fresh < FRESH):
                bad.append("5.1: the signer co-signed %s from the network with no HEAD from a hub in the last 150 seconds" % b)
            if prev != self.head:
                bad.append("5.1: the signer co-signed %s, whose prev is not its own head" % b)
            if self.saw_true and prev in W_.true and W_.true[prev] != b:
                bad.append("C16a: the signer caught up with a hub holding the true head, and co-signed %s at the position %s occupies" % (b, W_.true[prev]))
            if bkind in ("rr2", "rrh"):
                earlier = [r for r in self.rr.get(prev, []) if r != b]
                if [r for r in earlier if not (W_.body[r][1] == "rrh" and W_.body[r][2] in self.vetoes)]:
                    bad.append("C16d: the signer co-signed a second re-root, %s, for a prev it had signed one for, and the earlier one is not a held form voided by a veto it holds" % b)
                left = sorted(set(self.vetoes) - W_.carries[b])
                if left:
                    bad.append("4.3: the signer co-signed the re-root %s, which leaves out the veto of %s that the signer holds in force" % (b, left[0]))
                gone = sorted(W_.lifted(prev) - W_.lifts[b])
                if gone:
                    bad.append("3.6: the signer co-signed the re-root %s, whose state leaves out the lift %s that the signer's own state at its prev holds" % (b, gone[0]))
                self.rr.setdefault(prev, []).append(b)
                if bkind == "rrh":
                    self.held.add(b)
                else:
                    self.vetoes = set(W_.carries[b])    # its own head is this re-root: exactly what it lists
                    self.dead |= self.held          # another re-root accepted: every held one is dropped (4.3)
                    self.owed.add(("HEARTBEAT-NOW", b))     # 5.2, 6.5: it has accepted it, and signs a heartbeat at once
            else:
                if self.cosigned.get(prev) not in (None, b):
                    bad.append("5.1: the signer co-signed two different ordinary bodies for one prev: %s and %s" % (self.cosigned[prev], b))
                if self.live():
                    bad.append("4.3: the signer co-signed the ordinary entry %s while it holds the live held re-root %s" % (b, self.live()[0]))
                self.cosigned[prev] = b
            if bkind == "bindhub":
                why = self.hub_guard(key)
                if why and via != "force":
                    bad.append("3.4: the signer co-signed %s, a binding of hub %s, with no confirmation at its console, though %s" % (b, key, why))
                if self.lost_at is not None and self.time < self.lost_at + BW:
                    bad.append("5.1: the signer co-signed %s, a binding of hub %s, less than 3,600 s of signer time after it started without its records (the console's confirmation does not lift this)" % (b, key))
                self.hubbind[key] = self.time
            if bkind == "bind":
                why = self.bind_guard(key)
                if why:
                    bad.append("5.1: the signer co-signed %s, a binding of the machine %s, though %s" % (b, key, why))
                self.bind[key] = self.time
            if bkind == "remove1":
                if self.lost_at is not None and self.time < self.lost_at + W:
                    bad.append("C17: the signer started without its count and co-signed the one-token removal %s inside its first window" % b)
                recent = [t for t in self.removals.get(key, []) if t > self.time - W]
                if len(recent) >= LIM:
                    bad.append("C17: the signer co-signed %s, one more one-token removal by the key %s than the limit in one window" % (b, key))
                self.removals.setdefault(key, []).append(self.time)
            if bkind != "rrh":
                self.head = b
            self.owed.discard(("COSIGN", b))
        elif kind == "REFUSE":
            pass
        elif kind == "TIMESET":
            t = int(a[0])
            cands = [c for c in (W_.candidate(h, self.key) for h in sorted(self.reports)) if c is not None]
            if len(cands) <= W_.nhubs / 2:
                bad.append("C7b5: the signer moved its time to %d with candidates from %d of %d hubs: more than half are needed" % (t, len(cands), W_.nhubs))
            elif t != min(cands):
                bad.append("C7b5: the signer moved its time to %d; the lowest candidate is %d" % (t, min(cands)))
            if t <= self.time:
                bad.append("5.2: catch-up moved the signer's time back, from %d to %d" % (self.time, t))
            self.time = t
            self.owed = {x for x in self.owed if x[0] != "TIMESET"}
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def canon(self):
        c = self.clock
        return (self.started, self.caught, tuple(sorted(self.answered)), self.saw_true,
                tuple(sorted((h, tuple(c - t for t in ts)) for h, ts in self.pending.items())), tuple(sorted(self.fails.items())),
                tuple(sorted((h, c - t) for h, t in self.ignored.items())), tuple(sorted(self.delivered)), tuple(sorted(self.applied)),
                tuple(sorted(self.cosigned.items())), tuple(sorted(self.done)), tuple(sorted((k, tuple(v)) for k, v in self.rr.items())), tuple(sorted(self.vetoes)),
                tuple(sorted(self.held)), tuple(sorted(self.dead)),
                tuple(sorted((k, tuple(self.time - t for t in v if t > self.time - W)) for k, v in self.removals.items())),
                None if self.lost_at is None else min(self.time - self.lost_at, max(W, ABS)), None if self.fresh is None else min(c - self.fresh, FRESH),
                tuple(sorted((h, min(self.time - t, ABS)) for h, t in self.hubbind.items())),
                tuple(sorted((x, min(self.time - t, BW)) for x, t in self.bind.items())),
                tuple(sorted(self.reports)), self.time, self.head, None if self.hb_at is None else min(c - self.hb_at, HB))


# ----------------------------------------------------------------------------------------
# 2. THE RULE MODEL, and 3. its mutations
# ----------------------------------------------------------------------------------------
MUTATIONS = {
    "removal-limit-ignored": "one-token removals by one key are co-signed without limit",
    "removal-count-by-the-clock": "the removal count is kept by the machine's clock, not by signer time",
    "removal-count-shared": "the count of one-token removals is one for all keys",
    "removal-window-never-ends": "a removal is counted against its key for ever",
    "lost-count-means-none": "a signer that starts without its count treats every key as having none",
    "signs-before-catch-up": "after a start the signer co-signs from the network before it has caught up",
    "heartbeat-before-catch-up": "after a start the signer signs heartbeats before it has caught up",
    "caught-up-with-no-hub": "the signer counts itself caught up though no hub has answered",
    "delivered-not-applied": "the signer counts itself caught up without applying what a hub delivered",
    "second-body-for-a-position": "a second ordinary body is co-signed for a prev",
    "second-body-after-a-restart": "the record of signed positions is not read at a start",
    "signs-below-its-head": "a body whose prev is not the signer's head is co-signed",
    "second-reroot-for-a-prev": "a second re-root is co-signed for a prev",
    "second-reroot-after-any-veto": "a second re-root is co-signed once the signer holds any veto",
    "second-reroot-when-one-earlier-is-void": "a further re-root is co-signed when ONE earlier held one is void, not every one",
    "get-held-skipped": "the signer does not ask the hubs GET_HELD in its catch-up",
    "held-reroot-blocks-only-its-own-prev": "a live held re-root stops ordinary entries only on its own prev",
    "ordinary-under-a-held-reroot": "an ordinary entry is co-signed while a live held re-root is held on that prev",
    "stale-head-is-enough": "a network submission is co-signed with no HEAD in the last 150 seconds",
    "failing-hub-never-ignored": "a hub that keeps naming a head it won't deliver is never ignored",
    "named-head-waited-for-ever": "a named head is waited for with no limit",
    "ignored-hub-is-heard": "a head named by an ignored hub is taken and waited for",
    "a-member-is-waited-for": "a head named by a member is waited for like a hub's",
    "one-report-moves-time": "one hub's report moves the signer's time",
    "highest-candidate-wins": "the signer's time moves to the highest candidate",
    "lowest-above-wins": "the signer's time moves to the lowest candidate that is above its own, though a lower candidate exists (5.2 read the other way)",
    "retired-keys-report-counts": "a report whose heartbeat is by another key yields a candidate",
    "candidate-without-cap": "a candidate is the hub's est, with no cap above issued",
    "time-moves-back": "catch-up moves the signer's time down to the lowest candidate",
    "no-heartbeat-when-caught-up": "a caught-up signer signs no heartbeat",
    "a-retry-is-refused": "a body the signer has co-signed, submitted again, is refused (the model before draft 36)",
    "stored-answer-for-a-body-never-signed": "a second body for a signed position is answered as if it were the first",
    "no-heartbeat-after-a-reroot": "the signer co-signs a two-token re-root and waits for its next minute to sign a heartbeat",
    "hub-binding-guard-ignored": "a hub's binding is co-signed from the network though another hub's last binding is younger than longest_absence",
    "lost-signer-binds-a-hub": "a signer that lost its records co-signs a hub's binding at once",
    "second-binding-in-the-hour": "a second binding of one machine is co-signed inside 3,600 s of signer time",
    "lost-signer-binds-a-machine": "a signer that lost its records co-signs a machine's binding at once (draft 55 and before: the text did not say)",
    "console-lifts-the-lost-start-rule": "a hub's binding confirmed at the console is co-signed inside the first 3,600 s after a start without records",
    "binding-count-shared": "one machine's binding makes every machine's wait (a good binding of another machine is refused)",
    "binding-count-lost-at-a-restart": "the times of the bindings are not in the saved records: a clean restart forgets them",
    "forced-hub-binding-refused": "the console's explicit confirmation does not override the guard on a hub's binding",
    "reroot-leaving-out-a-lift": "a re-root whose state leaves out a lifted notice id of the signer's own state is co-signed",
    "reroot-leaving-out-a-veto": "a re-root that does not list a veto the signer holds in force is co-signed",
    "good-removal-refused": "a removal inside the limit is refused",
}


class Signer:
    def __init__(self, world, mutation=None):
        self.w, self.m = world, mutation
        self.head, self.time, self.key = world.signer
        self.clock = 0
        self.started = self.caught = False
        self.answered, self.pending, self.fails, self.ignored = set(), {}, {}, {}
        self.todo = set()                       # delivered, not yet applied (only a mutation leaves any)
        self.signed, self.rr, self.vetoes = {}, {}, set()
        self.done = set()                       # bodies whose co-signature it has stored
        self.held, self.dead = set(), set()
        self.removals, self.count_from = {}, None
        self.hubbind = {}                       # hub -> signer time of the last binding of it co-signed
        self.bind = {}                          # machine -> signer time of the last binding of it co-signed
        self.fresh = None
        self.reports = set()
        self.hb_at = None
        self.stall = 0                          # ticks not caught up though an honest hub had answered (for a goal)
        self.honest = False

    def now(self):
        """What the removal count is kept in: signer time (2.3); a mutation keeps it by the clock."""
        return self.clock if self.m == "removal-count-by-the-clock" else self.time

    def check(self, emit):
        if self.caught or not self.started:
            return
        m = self.m
        waiting = [h for h in self.pending if h not in self.ignored or m == "ignored-hub-is-heard"]
        if (self.answered or m == "caught-up-with-no-hub") and not waiting and not self.todo:
            self.caught = True
            emit("> CAUGHTUP")

    def step(self, ev):
        W_, m, lines = self.w, self.m, []
        emit = lines.append
        k = ev[0]
        if k == "START":
            emit("START %s" % ev[1])
            self.started, self.caught = True, False
            self.hb_at = None
            self.answered, self.pending, self.fails, self.ignored, self.todo = set(), {}, {}, {}, set()
            self.fresh, self.reports, self.honest, self.stall = None, set(), False, 0
            if m == "binding-count-lost-at-a-restart":
                self.bind = {}
            if ev[1] == "lost":
                self.signed, self.count_from, self.removals = {}, self.now(), {}
                self.hubbind = {}
                self.bind = {}
                self.done = set()
                self.held, self.rr = set(), {}
                if m == "lost-count-means-none":
                    self.count_from = None
            elif m == "second-body-after-a-restart":
                self.signed = {}
        elif k == "HEADFROM":
            h = ev[1]
            emit("HEADFROM %s" % h)
            if h not in self.ignored or m == "ignored-hub-is-heard":
                self.answered.add(h)
                if W_.hub[h] != "fail" and m != "get-held-skipped":
                    for r in W_.hubheld.get(h, []):       # GET_HELD: it holds what it is given
                        if r not in self.held:
                            self.held.add(r)
                            if r not in self.rr.get(W_.body[r][0], []):
                                self.rr.setdefault(W_.body[r][0], []).append(r)
                            emit("> HOLD %s" % r)
                if W_.hub[h] == "true":
                    self.honest = True
                    self.fresh = self.clock
                    while self.head in W_.true:
                        b = W_.true[self.head]
                        if m == "delivered-not-applied":
                            break
                        self.signed[self.head] = b
                        self.head = b
                        emit("> APPLY %s" % b)
                elif W_.hub[h] == "behind":
                    self.honest = True
                    self.fresh = self.clock
                elif self.clock not in self.pending.get(h, ()) and len(self.pending.get(h, ())) < FAILS:
                    self.pending[h] = self.pending.get(h, ()) + (self.clock,)
        elif k == "MEMBERHEAD":
            emit("MEMBERHEAD")
            if m == "a-member-is-waited-for":
                self.pending.setdefault("member", (self.clock,))
        elif k == "PREPARE":
            b = ev[1]
            emit("PREPARE %s" % b)
            self.signed[W_.body[b][0]] = b
            self.started = self.caught = False
        elif k == "TICK":
            emit("TICK")
            self.clock += 1
            self.time += 1
            if self.started and not self.caught and self.honest:
                self.stall += 1
            for h in sorted(self.pending):
                if m == "named-head-waited-for-ever" or h == "member":
                    continue
                keep = tuple(t for t in self.pending[h] if self.clock - t < FAILT)
                self.fails[h] = self.fails.get(h, 0) + len(self.pending[h]) - len(keep)
                if self.fails[h] >= FAILS and m != "failing-hub-never-ignored":
                    self.fails[h], keep = 0, ()
                    self.ignored[h] = self.clock
                    emit("> IGNORE %s" % h)
                if keep:
                    self.pending[h] = keep
                else:
                    del self.pending[h]
            for h in sorted(self.ignored):
                if self.clock - self.ignored[h] >= IGN and "> IGNORE %s" % h not in lines:
                    del self.ignored[h]
        elif k == "SUBMIT":
            b, via = ev[1], ev[2]
            emit("SUBMIT %s %s" % (b, via))
            if (b in self.done and m != "a-retry-is-refused") or \
                    (m == "stored-answer-for-a-body-never-signed" and W_.body[b][0] in self.signed and b not in self.done):
                emit("> AGAIN %s" % b)          # the stored co-signature, code 0: checked before anything else
                return lines
            did = self.submit(b, via)
            if did:
                self.done.add(b)
            emit("> COSIGN %s" % b if did else "> REFUSE %s" % b)
            if did and W_.body[b][1] == "rr2" and m != "no-heartbeat-after-a-reroot":
                self.hb_at = self.clock         # 6.5: at once, not at its next minute
                emit("> HEARTBEAT")
        elif k == "VETO":
            emit("VETO %s" % ev[1])
            self.vetoes.add(ev[1])
        elif k == "REPORT":
            emit("REPORT %s" % ev[1])
            self.reports.add(ev[1])
        elif k == "EVAL":
            emit("EVAL")
            cands = []
            for h in sorted(self.reports):
                key, issued, est = W_.report[h]
                if (key == self.key or m == "retired-keys-report-counts") and est >= issued:
                    cands.append(est if m == "candidate-without-cap" else issued + min(est - issued, CAP))
            enough = len(cands) > W_.nhubs / 2 or (m == "one-report-moves-time" and cands)
            if enough:
                c = max(cands) if m == "highest-candidate-wins" else min(cands)
                if m == "lowest-above-wins" and [x for x in cands if x > self.time]:
                    c = min(x for x in cands if x > self.time)
                if c > self.time or (m == "time-moves-back" and c != self.time):
                    self.time = c
                    emit("> TIMESET %d" % c)
        self.check(emit)
        if k == "TICK" and (self.caught or (m == "heartbeat-before-catch-up" and self.started)) and m != "no-heartbeat-when-caught-up" \
                and (self.hb_at is None or self.clock - self.hb_at >= HB):
            self.hb_at = self.clock
            emit("> HEARTBEAT")
        return lines

    def submit(self, b, via):
        W_, m = self.w, self.m
        prev, kind, key = W_.body[b]
        if via == "net":
            if not self.caught and m != "signs-before-catch-up":
                return False
            if not (self.fresh is not None and self.clock - self.fresh < FRESH) and m not in ("stale-head-is-enough", "signs-before-catch-up"):
                return False
        if prev != self.head and m != "signs-below-its-head":
            return False
        if kind in ("rr2", "rrh"):
            earlier = self.rr.get(prev, [])
            if b in earlier:
                return False
            void = lambda r: W_.body[r][1] == "rrh" and W_.body[r][2] in self.vetoes
            if earlier and m != "second-reroot-for-a-prev" and not (m == "second-reroot-after-any-veto" and self.vetoes) \
                    and not (any if m == "second-reroot-when-one-earlier-is-void" else all)(void(r) for r in earlier):
                return False
            if not set(self.vetoes) <= W_.carries[b] and m != "reroot-leaving-out-a-veto":
                return False                    # it leaves out a veto the signer holds (4.3, draft 46)
            if not W_.lifted(self.head) <= W_.lifts[b] and m != "reroot-leaving-out-a-lift":
                return False                    # its state leaves out a lift the signer's state holds (3.6, draft 48)
            self.rr.setdefault(prev, []).append(b)
            if kind == "rr2":
                self.vetoes = set(W_.carries[b])
                self.head = b
                self.dead |= self.held
            else:
                self.held.add(b)
            return True
        if self.signed.get(prev) not in (None, b) and m != "second-body-for-a-position":
            return False
        live = [r for r in self.held if r not in self.dead and W_.body[r][2] not in self.vetoes]
        if m == "held-reroot-blocks-only-its-own-prev":
            live = [r for r in live if W_.body[r][0] == prev]
        if live and m != "ordinary-under-a-held-reroot":
            return False
        if kind == "bindhub":
            absence = W_.absence or ABS
            guarded = self.count_from is not None and self.now() < self.count_from + absence and m != "lost-signer-binds-a-hub"
            guarded = guarded or any(o != key and t > self.now() - absence for o, t in self.hubbind.items())
            if guarded and via != "force" and m != "hub-binding-guard-ignored":
                return False                    # 3.4 (draft 49): another hub's binding is too young
            if self.count_from is not None and self.now() < self.count_from + BW and m != "console-lifts-the-lost-start-rule":
                return False                    # 5.1 (draft 56): no binding in the first 3,600 s after a start without records
            if via == "force" and m == "forced-hub-binding-refused":
                return False
            self.hubbind[key] = self.now()
        if kind == "bind":
            lost = self.count_from is not None and self.now() < self.count_from + BW and m != "lost-signer-binds-a-machine"
            who = "all" if m == "binding-count-shared" else key
            young = who in self.bind and self.bind[who] > self.now() - BW and m != "second-binding-in-the-hour"
            if lost or young:
                return False                    # 5.1: one binding of a machine in 3,600 s of signer time (code 7)
            self.bind[who] = self.now()
        if kind == "remove1":
            if m == "good-removal-refused":
                return False
            if self.count_from is not None and self.now() < self.count_from + W:
                return False
            who = "all" if m == "removal-count-shared" else key
            recent = [t for t in self.removals.get(who, []) if t > self.now() - W or m == "removal-window-never-ends"]
            if len(recent) >= LIM and m != "removal-limit-ignored":
                return False
            self.removals.setdefault(who, []).append(self.now())
        self.signed[prev] = b
        self.head = b
        return True

    def canon(self):
        c = self.clock
        return (self.head, self.time, self.started, self.caught, tuple(sorted(self.answered)),
                tuple(sorted((h, tuple(c - t for t in ts)) for h, ts in self.pending.items())), tuple(sorted(self.fails.items())),
                tuple(sorted((h, c - t) for h, t in self.ignored.items())), tuple(sorted(self.todo)),
                tuple(sorted(self.signed.items())), tuple(sorted(self.done)), tuple(sorted((k, tuple(v)) for k, v in self.rr.items())), tuple(sorted(self.vetoes)),
                tuple(sorted(self.held)), tuple(sorted(self.dead)),
                tuple(sorted((k, tuple(self.now() - t for t in v if t > self.now() - W or self.m == "removal-window-never-ends")) for k, v in self.removals.items())),
                None if self.count_from is None else min(self.now() - self.count_from, max(W, ABS)),
                tuple(sorted((h, min(self.now() - t, ABS)) for h, t in self.hubbind.items())),
                tuple(sorted((x, min(self.now() - t, BW)) for x, t in self.bind.items())),
                None if self.fresh is None else min(c - self.fresh, FRESH), tuple(sorted(self.reports)), self.stall, self.honest,
                None if self.hb_at is None else min(c - self.hb_at, HB))


# ----------------------------------------------------------------------------------------
# The configurations
# ----------------------------------------------------------------------------------------
class Config:
    def __init__(self, name, defs, events, ticks):
        self.name, self.defs, self.events, self.ticks = name, defs, events, ticks


chain = lambda n, key: ["BODY x%d %s remove1 %s" % (i, "p0" if i == 1 else "x%d" % (i - 1), key) for i in range(1, n + 1)]
S1 = Config("S1: one-token removals by one key, one after another, with the clock (the limit is 2 in 3 ticks)",
            ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1"] + chain(4, "t1"),
            [("START", "clean"), ("HEADFROM", "h1")] + [("SUBMIT", "x%d" % i, "net") for i in range(1, 5)], 7)
S2 = Config("S2: removals by two keys in turn: each key has its own count",
            ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY a1 p0 remove1 t1", "BODY a2 a1 remove1 t1", "BODY b1 a2 remove1 t2",
             "BODY a3 a2 remove1 t1", "BODY b2 b1 remove1 t2"],
            [("START", "clean"), ("HEADFROM", "h1")] + [("SUBMIT", b, "net") for b in ("a1", "a2", "b1", "a3", "b2")], 2)
S3 = Config("S3: a signer that starts without its count: every key at its limit for one window",
            ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY x1 p0 remove1 t1", "BODY y1 p0 ord -"],
            [("START", "lost"), ("HEADFROM", "h1"), ("SUBMIT", "x1", "net"), ("SUBMIT", "y1", "net")], 4)
S4 = Config("S4: a signer restored from an old disk: a hub with the true head, a hub that is behind; the network and the console",
            ["HUB h1 true", "HUB h2 behind", "NHUBS 2", "SIGNER p0 10 s1", "BODY real p0 ord -", "TRUE real", "BODY other p0 ord -", "BODY next real ord -"],
            [("START", "lost"), ("HEADFROM", "h1"), ("HEADFROM", "h2"), ("SUBMIT", "other", "net"), ("SUBMIT", "other", "console"),
             ("SUBMIT", "next", "net")], 3)
S5 = Config("S5: two bodies for one prev: the signer saved one's id and stopped before signing; it starts again with its record",
            ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY y1 p0 ord -", "BODY y2 p0 ord -", "BODY z1 y1 ord -"],
            [("START", "clean"), ("HEADFROM", "h1"), ("PREPARE", "y1"), ("SUBMIT", "y1", "net"), ("SUBMIT", "y2", "net"), ("SUBMIT", "y2", "console"), ("SUBMIT", "z1", "net")], 2)
S6 = Config("S6: re-roots for one prev: a thief's held one, a second held one by another key, the owner's two-token one, a veto of the thief's key, a veto of another key; an ordinary entry",
            ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY thief p0 rrh t3", "BODY held2 p0 rrh t2 t3", "BODY owner p0 rr2 - t3,t2", "BODY second p0 rr2 - t3,t2", "BODY bare p0 rr2 -", "BODY y1 p0 ord -"],
            [("START", "clean"), ("HEADFROM", "h1"), ("SUBMIT", "thief", "net"), ("SUBMIT", "held2", "net"), ("SUBMIT", "owner", "net"), ("SUBMIT", "second", "net"), ("SUBMIT", "bare", "net"),
             ("SUBMIT", "y1", "net"), ("VETO", "t3"), ("VETO", "t2")], 1)
S7 = Config("S7: the catch-up: one honest hub, one hub that names heads it won't deliver, a member that names one",
            ["HUB h1 behind", "HUB hf fail", "NHUBS 2", "SIGNER p0 10 s1", "BODY y1 p0 ord -"],
            [("START", "clean"), ("HEADFROM", "h1"), ("HEADFROM", "hf"), ("MEMBERHEAD",), ("SUBMIT", "y1", "net")], 9)
S8 = Config("S8: the catch-up with TWO hubs that name heads they won't deliver, and one honest hub",
            ["HUB h1 behind", "HUB hf fail", "HUB hg fail", "NHUBS 3", "SIGNER p0 10 s1"],
            [("START", "clean"), ("HEADFROM", "h1"), ("HEADFROM", "hf"), ("HEADFROM", "hg")], 10)
S9 = Config("S9: the signer's time at a restart, two hubs: an honest report and a lying one (a huge est), and a report by a retired key",
            ["HUB h1 behind", "HUB h2 behind", "NHUBS 2", "SIGNER p0 10 s1", "REPORTDEF h1 s1 9 12", "REPORTDEF h2 s1 9 99"],
            [("START", "clean"), ("REPORT", "h1"), ("REPORT", "h2"), ("EVAL",)], 1)
S10 = Config("S10: three hubs: one lies high, one honest hub is behind the signer's own time, one is ahead of it",
             ["HUB h1 behind", "HUB h2 behind", "HUB h3 behind", "NHUBS 3", "SIGNER p0 10 s1",
              "REPORTDEF h1 s1 7 8", "REPORTDEF h2 s1 9 99", "REPORTDEF h3 s1 9 12", "REPORTDEF h4 s0 9 30"],
             [("START", "clean"), ("REPORT", "h1"), ("REPORT", "h2"), ("REPORT", "h3"), ("REPORT", "h4"), ("EVAL",)], 1)
S11 = Config("S11: the signer was off for long: two honest hubs far ahead; the cap on a candidate decides",
             ["HUB h1 behind", "HUB h2 behind", "NHUBS 2", "SIGNER p0 10 s1", "REPORTDEF h1 s1 9 30", "REPORTDEF h2 s1 9 40"],
             [("START", "clean"), ("REPORT", "h1"), ("REPORT", "h2"), ("EVAL",)], 1)
S12 = Config("S12 (H3): a signer that lost its records; a hub with the true head also holds the owner's held re-root, built on that head; a hub that is behind holds it too",
             ["HUB h1 true", "HUB h2 behind", "NHUBS 2", "SIGNER p0 10 s1", "BODY real p0 ord -", "TRUE real", "BODY owned real rrh t1",
              "HUBHELD h1 owned", "HUBHELD h2 owned", "BODY next real ord -", "BODY stale p0 ord -", "BODY again real rr2 - t1"],
             [("START", "lost"), ("HEADFROM", "h1"), ("HEADFROM", "h2"), ("SUBMIT", "next", "net"), ("SUBMIT", "stale", "net"),
              ("SUBMIT", "again", "net"), ("VETO", "t1")], 2)
S13 = Config("S13 (C17 in signer time): two removals by one key, then the signer's time is moved on by its catch-up (two hubs, both far ahead)",
             ["HUB h1 behind", "HUB h2 behind", "NHUBS 2", "SIGNER p0 10 s1", "REPORTDEF h1 s1 12 30", "REPORTDEF h2 s1 12 40"] + chain(3, "t1"),
             [("START", "clean"), ("HEADFROM", "h1"), ("REPORT", "h1"), ("REPORT", "h2"), ("EVAL",)] + [("SUBMIT", "x%d" % i, "net") for i in range(1, 4)], 1)
S14 = Config("S14 (draft 48): the signer's state holds a lifted notice; a re-root that leaves it out, one that lists it, and one built on that which leaves it out again",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "LIFTED n1", "BODY bare p0 rr2 -", "BODY full p0 rr2 - - n1", "BODY later full rr2 -"],
             [("START", "clean"), ("HEADFROM", "h1"), ("SUBMIT", "bare", "net"), ("SUBMIT", "full", "net"), ("SUBMIT", "later", "net")], 2)
S15 = Config("S15 (draft 48, a stated limit): a ONE-hub list, and that hub reports a time far ahead",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "REPORTDEF h1 s1 9 99"],
             [("START", "clean"), ("REPORT", "h1"), ("EVAL",)], 1)
S16 = Config("S16 (draft 49): a binding of hub ha, then one of hub hb: from the network, with the clock, and at the console with the confirmation",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY ba p0 bindhub ha", "BODY bb ba bindhub hb"],
             [("START", "clean"), ("HEADFROM", "h1"), ("SUBMIT", "ba", "net"), ("SUBMIT", "bb", "net"), ("SUBMIT", "bb", "console"), ("SUBMIT", "bb", "force")], 5)
S17 = Config("S17 (draft 49): a signer that lost its records, and a hub's binding",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY ba p0 bindhub ha"],
             [("START", "lost"), ("HEADFROM", "h1"), ("SUBMIT", "ba", "net"), ("SUBMIT", "ba", "force")], 5)
S18 = Config("S18 (5.1): a binding of machine ma; a second of ma and one of mb on it, with the clock, from the network and at the console; restarts",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY ba p0 bind ma", "BODY bb ba bind ma", "BODY bc ba bind mb"],
             [("START", "clean"), ("HEADFROM", "h1"), ("SUBMIT", "ba", "net"), ("SUBMIT", "bb", "net"), ("SUBMIT", "bb", "console"), ("SUBMIT", "bc", "net")], 4)
S19 = Config("S19 (draft 56): a signer that lost its records, and a machine's binding",
             ["HUB h1 behind", "NHUBS 1", "SIGNER p0 10 s1", "BODY ba p0 bind ma"],
             [("START", "lost"), ("HEADFROM", "h1"), ("SUBMIT", "ba", "net"), ("SUBMIT", "ba", "console")], 4)
CONFIGS = [S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15, S16, S17, S18, S19]


def start(cfg, mutation=None):
    mon, w = Monitor(), World()
    for line in cfg.defs:
        assert not mon.feed(line), line
        a = line.split()
        w.define(a[0], a[1:])
    return Signer(w, mutation), mon, list(cfg.defs)


def events_of(cfg, s0):
    if not s0.started:
        return [e for e in cfg.events if e[0] == "START"]
    evs = [e for e in cfg.events if e[0] != "START" or s0.caught]
    if s0.clock < cfg.ticks:
        evs.append(("TICK",))
    return evs


def explore(cfg, mutation=None, limit=300000, goal=None):
    sig, mon, _ = start(cfg, mutation)
    digest = lambda a, o: hashlib.blake2b(repr((a.canon(), o.canon())).encode(), digest_size=16).digest()
    first = digest(sig, mon)
    parent = {first: None}
    queue = deque([(first, pickle.dumps((sig, mon)))])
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
            before = (a.time, a.head, dict(a.signed))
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


ONE = FAILT + (FAILS - 1) * (FAILT - 1)     # the longest one hub can hold a catch-up: three heads named one tick apart
co = lambda b: (lambda a, before, ev, ls: "> COSIGN %s" % b in ls)
GOALS = [
    ("S16 (3.4, draft 49): hub hb's binding is co-signed from the network or the bare console within longest_absence of hub ha's", S16,
     lambda a, before, ev, ls: "> COSIGN bb" in ls and ev[2] != "force" and a.hubbind.get("ha", -99) > a.now() - ABS, False),
    ("S16: ...and with the confirmation at the console it is", S16, lambda a, before, ev, ls: "> COSIGN bb" in ls and ev[2] == "force", True),
    ("S16: ...and from the network once longest_absence has passed", S16, lambda a, before, ev, ls: "> COSIGN bb" in ls and ev[2] == "net", True),
    ("S17: a signer that lost its records co-signs a hub's binding from the network inside longest_absence", S17,
     lambda a, before, ev, ls: "> COSIGN ba" in ls and ev[2] == "net" and a.count_from is not None and a.now() < a.count_from + ABS, False),
    ("S17: ...and after it, it does", S17, lambda a, before, ev, ls: "> COSIGN ba" in ls and ev[2] == "net", True),
    ("S17 (draft 56): ...nor with the console's confirmation inside its first 3,600 s (no binding at all then)", S17,
     lambda a, before, ev, ls: "> COSIGN ba" in ls and ev[2] == "force" and a.count_from is not None and a.now() < a.count_from + BW, False),
    ("S17: ...and with the confirmation after those 3,600 s, inside longest_absence, it does", S17,
     lambda a, before, ev, ls: "> COSIGN ba" in ls and ev[2] == "force" and a.count_from is not None and BW <= a.now() - a.count_from < ABS, True),
    ("S14 (C25b, draft 48): a re-root whose state leaves out a lift the signer's state holds is co-signed", S14,
     lambda a, before, ev, ls: "> COSIGN bare" in ls or "> COSIGN later" in ls, False),
    ("S14: ...and the one that lists it is", S14, co("full"), True),
    ("S15 (STATED LIMIT, 5.2 draft 48): with a one-hub list that hub alone moves the signer's time, to its capped candidate, 13", S15,
     lambda a, before, ev, ls: "> TIMESET 13" in ls, True),
    ("S1: a third removal by the key is co-signed once the window has moved on", S1, co("x3"), True),
    ("S2: the second key's removal is co-signed when the first key is at its limit", S2, co("b1"), True),
    ("S3: an ordinary entry is co-signed in the first window of a signer without its count", S3, co("y1"), True),
    ("S3: ...and the one-token removal after that window", S3, co("x1"), True),
    ("S4 (C16a): caught up with the hub that has the true head, the signer co-signs another body at the used position", S4,
     lambda a, before, ev, ls: "> COSIGN other" in ls and "h1" in a.answered, False),
    ("S4 (LIMIT, 5.1 'What is left'): having reached only the hub that is behind, at the console, it does", S4,
     lambda a, before, ev, ls: "> COSIGN other" in ls and ev[2] == "console", True),
    ("S4 (LIMIT): ...and from the network too, having reached only the hub that is behind", S4,
     lambda a, before, ev, ls: "> COSIGN other" in ls and ev[2] == "net", True),
    ("S6: the owner's re-root is co-signed after the thief's held one, once the signer holds the veto of the thief's key", S6, co("owner"), True),
    ("S6: a third re-root for that prev after the owner's two-token one", S6,
     lambda a, before, ev, ls: "> COSIGN second" in ls and "owner" in a.rr.get("p0", []), False),
    ("S7 (C16c): with ONE failing hub the signer is held up for more than %d ticks (three heads named one tick apart)" % ONE, S7,
     lambda a, before, ev, ls: a.stall > ONE, False),
    ("S7: ...for exactly %d" % ONE, S7, lambda a, before, ev, ls: a.stall == ONE, True),
    ("S8 (a FINDING, see RESULTS): with TWO failing hubs that take turns, it is held up for more than %d" % ONE, S8,
     lambda a, before, ev, ls: a.stall > ONE, True),
    ("S8: ...for more than %d" % (2 * ONE), S8, lambda a, before, ev, ls: a.stall > 2 * ONE, False),
    ("S5: after the stop, the saved body is co-signed", S5, lambda a, before, ev, ls: "> COSIGN y1" in ls and ev[0] == "SUBMIT", True),
    ("S5: after the stop, the other body is co-signed", S5, lambda a, before, ev, ls: "> COSIGN y2" in ls and before[2].get("p0") == "y1", False),
    ("S5: with nothing saved for the position, the other body is co-signed", S5, co("y2"), True),
    ("S6: the owner's re-root is co-signed with two held ones before it and both keys vetoed", S6,
     lambda a, before, ev, ls: "> COSIGN owner" in ls and len(a.rr.get("p0", [])) == 3, True),
    ("S12 (H3): the signer, caught up, co-signs an ordinary entry on the prev of the owner's held re-root, no veto held", S12,
     lambda a, before, ev, ls: "> COSIGN next" in ls and "t1" not in a.vetoes, False),
    ("S12: ...and once it holds a veto of that key, it does", S12, lambda a, before, ev, ls: "> COSIGN next" in ls, True),
    ("S12: having reached only the hub that is behind, it co-signs at the used position though it holds the held re-root (its prev is above its head)", S12,
     lambda a, before, ev, ls: "> COSIGN stale" in ls and "t1" not in a.vetoes, False),
    ("S12 (C16d): a second re-root for that prev, with no veto of the held one's key", S12,
     lambda a, before, ev, ls: "> COSIGN again" in ls and "t1" not in a.vetoes, False),
    ("S13 (LIMIT): a third removal by one key within one tick of the clock, the signer's time having been moved on past the window", S13,
     lambda a, before, ev, ls: "> COSIGN x3" in ls and a.clock <= 1, True),
    ("S11: the signer's time moves to the capped candidate, 13", S11, lambda a, before, ev, ls: "> TIMESET 13" in ls, True),
    ("S9 (C7b5): with two hubs the signer's time moves above the honest hub's candidate", S9, lambda a, before, ev, ls: a.time > 13, False),
    ("S9: ...and it moves to the honest hub's candidate", S9, lambda a, before, ev, ls: "> TIMESET 12" in ls, True),
    ("S10: with three hubs, a liar and an honest hub that is behind: the signer's time moves at all", S10,
     lambda a, before, ev, ls: any(l.startswith("> TIMESET") for l in ls) and a.reports == {"h1", "h2"}, False),
    ("S10: with a liar and the honest hub that is ahead, it moves to the honest hub's candidate, 12", S10, lambda a, before, ev, ls: "> TIMESET 12" in ls, True),
    ("S10 (C7b5): its time ever moves above 12, the highest honest candidate", S10,
     lambda a, before, ev, ls: any(l.startswith("> TIMESET") and int(l.split()[2]) > 12 for l in ls), False),
    ("S18 (5.1): another machine's binding is co-signed while ma's is younger than 3,600 s", S18,
     lambda a, before, ev, ls: "> COSIGN bc" in ls and a.bind.get("ma", -99) > a.now() - BW, True),
    ("S18: ma's second binding is co-signed from the network once 3,600 s have passed", S18, lambda a, before, ev, ls: "> COSIGN bb" in ls and ev[2] == "net", True),
    ("S18: ...and at the console", S18, lambda a, before, ev, ls: "> COSIGN bb" in ls and ev[2] == "console", True),
    ("S19 (draft 56): a signer that lost its records co-signs a machine's binding inside its first 3,600 s", S19,
     lambda a, before, ev, ls: "> COSIGN ba" in ls and a.count_from is not None and a.now() < a.count_from + BW, False),
    ("S19: ...and after them, it does", S19, lambda a, before, ev, ls: "> COSIGN ba" in ls, True),
]


def main(argv):
    import control_trace
    if "--spec-numbers" in argv:
        global LIM, W, FAILT, FAILS, IGN, FRESH, CAP, HB
        # FRESH is the first age refused: the spec's 150 seconds are inclusive (CN155).
        LIM, W, FAILT, FAILS, IGN, FRESH, CAP = 3, 86400, 10, 3, 600, 151, 604800
        HB = 60
        global ABS, BW
        ABS = 2592000
        BW = 3600
        argv = [a for a in argv if a != "--spec-numbers"]
        if not argv or argv[0] != "--monitor":
            raise SystemExit("--spec-numbers is for --monitor: the explorations are sized for the scaled numbers")
    if len(argv) >= 2 and argv[0] == "--monitor":
        return control_trace.judge(Monitor, argv[1], "KC (the signer)")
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
            print("mutation %-36s NOT CAUGHT" % name, flush=True)
        else:
            print("mutation %-36s caught in %s: %s" % (name, hit[0], hit[1]), flush=True)
    _, _, found = explore(S10, "lowest-above-wins", goal=lambda a, before, ev, ls: "> TIMESET 13" in ls and "h3" not in a.reports)
    moved = bool(found) and "moved its time to 13" in found[0]
    print("5.2 READ THE OTHER WAY ('the lowest of them that is above its own time' as: skip the candidates below it): with a liar and an "
          "honest hub that is behind, the signer's time moves to the liar's capped value, 13: %s" % ("it does; the monitor's reading calls it a violation" if moved else "NOT SHOWN"), flush=True)
    ok = ok and moved
    print("RESULT: %s" % ("every configuration holds, every goal is as expected, every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
