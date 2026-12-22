#!/usr/bin/env python3
"""The control plane, PART KD: SUSPENSION, LIFTS AND PASSES
(spec/k5p-control-v1.md draft 27: sections 2.3, 3.6, 7, 10, and the door of section 7;
draft 108 for section 10's "The holder's side": a pass in a file, at the machine it names
as holder, K20).

Three parts, kept apart, as in the other checkers:
  1. A MONITOR that reads a trace and judges it property by property. It keeps only what
     the machine SAID it did (its `>` lines) and what the definitions say that means: the
     working state is a function of the last re-root and the entries accepted since.
  2. A RULE MODEL of one machine, written from section 7's list in its order, in which
     the environment chooses every order of arrival.
  3. MUTATIONS of the rule model, each of which the monitor must catch.

SCALED NUMBERS (the spec's in brackets): a kept notice lives KEEP_TICKS = 2 ticks [600 s];
KEPT_ALL = 2 kept in all [16], KEPT_SESSION = 1 per sending session [4]; BYKEY = 2 notices
in force by one token key [64]; PASSLIST = 2 pass ids since the last re-root [1,024];
HELDMAX = 1 pass held by its holder at once [16]; a holder saves the time of the passes it
holds every SAVE_TICKS = 2 ticks of its running time [60 s], and a start counts
START_CHARGE = 2 ticks against each [60 s].

A HOLDER MAY SAVE A PASS'S TIME MORE OFTEN than the rule asks (it says when the time is
saved at the least; an implementation writes it with every write of its state). After a
restart the monitor therefore does not know the machine's own count of a pass, only that
it lies between two: the LOWER count, of a machine that saved on the running minute and
at no other instant, and the UPPER count, of one that saved at every instant. A pass must
be deleted when the lower count reaches its `dur`, and may be deleted once the upper one
has. Three rule machines write traces: K20's saves on the minute alone, K21's also with
every step in which its state changes, K22's at every tick.

JUDGING A REAL IMPLEMENTATION'S LOG: `--monitor <trace> --spec-numbers` judges with the
spec's own numbers in place of the scaled ones (one TICK is then one second).

WHAT IS LEFT OUT, and where it is: forks and the freeze's own rules (KA; here FREEZE only
says "this machine is frozen"); the held forms of a re-root, vetoes, the carried-removal
list (KB; here a re-root is the two-token form, and a veto is an opaque object a suspended
machine hands to a hub); a pass's steps 1, 2 and 7 (the session, the catch-up to `head`,
the embedded heartbeat: KC and TC4); the signer's three removals a day (KC); signatures
(TC1, TC3: every object here is as signed as it says). At the holder (draft 108) the
same: steps 2 and 7 are not here (the node's tests have them). Its save of a held pass
and what a start counts against it (draft 109) ARE here, each as one step: the save's
write is not an event of its own, so "before it presents anything and before any admit
is answered" is the node's tests' (a write that has not landed), not this model's; and
off time is not an event (a RESTART is a stop and a start at once).

Trace lines (`>` = what a machine did). Definitions first:
  ROOT <id> <epoch> <base|-> <admin,> <peer=role,> <removed,> <lifted,> <D> <R> <approvers,>
  REMOVE <id> <prev> <target> <approvers,>
  LIFT <id> <prev> <notice ids,> <approvers,>
  ADD <id> <prev> <new peer> <role> <approvers,>            change 0x01
  REKEY <id> <prev> <target> <new peer> <approvers,>        change 0x04: a new device key, so a new peer_id
  NOTICE <id> <target> <epoch> <approvers,>
  PASS <id> <epoch> <holder> <approvers,> <targets,> <dur>
  MACHINE <name> <root> [hub]
Events:
  GIVE <m> <object> <via>       it arrives on session <via>, or from a file (via = file)
  TICK <m>   RESTART <m>   FREEZE <m>
  SESSION <m> <x>               a new session of m with x comes up
  HELD <hub> <id>               the hub now holds a held re-root
  DOOR <hub> <x>                x handshakes at the hub
  VETOAT <hub> <x> <veto>       x sends a veto on that session
  APPROVE <dev> <root>          an approver device is asked to sign a re-root
  > ACT m n   > KEEP m n   > DROPKEPT m n   > END m n   > PASSON m n   > ALARM m key
  > ACCEPT m e   > APPLY m r   > REFUSE m x   > PASSED m p   > PASSEND m p
  > OUT m <peers,>              every peer it admits on no path, after the step
  > TAKEN m p                   m, the holder of p, took p from a file and holds it (10, "The holder's side")
  > UNHELD m p                  the holder deleted it: its time ran (a start's count with it), or a re-root
  > PRESENT m p x               the holder sent p on a session with x
  > OPENTO m <peers,>           every peer its own side is open to because it HOLDS a pass that names it,
                                after the step; owed on every step after which it holds one
  > DOORSEND hub x <notice> <held,>   > RELAY hub <veto>   > SIGN dev r   > DECLINE dev r
"""
import hashlib
import pickle
import sys
from collections import deque

KEEP_TICKS, KEPT_ALL, KEPT_SESSION, BYKEY, PASSLIST = 2, 2, 1, 2, 2
HELDMAX = 1
# Section 10, "A restart keeps it, and never lengthens it" (draft 109): the holder saves a
# pass with how much of its time has run "when it takes the file and again every 60
# seconds", here on the machine's running minute (the tick count since its start, as est
# and a held re-root are saved); "at a start it counts 60 seconds against every pass it
# holds", saves the sum, and deletes a pass whose time has then run.
SAVE_TICKS, START_CHARGE = 2, 2
# The monitor as it was before it kept two counts (the upper one is the lower): used once,
# to show that it faults a machine that saves more often than the rule asks.
ONE_COUNT = False
TWO_TO_SUSPEND = ("hub", "signer")
TWO_TO_REMOVE = ("hub", "signer", "admin")
# Section 7: a notice counts if its epoch is "the epoch of the machine's last re-root, or
# of that re-root's base". WHICH BASE (the final reading's H1; not yet ruled):
#   "entry":   the re-root the entry itself was built on (a fact about the entry, the same
#              for every machine that has it as its last re-root). THE PROPOSAL, and the default;
#   "history": the re-root that machine had before (4.3's 'the base': a fact about the machine).
READING = "entry"


def lst(x):
    return tuple(k for k in x.split(",") if k and k != "-")


def are_tokens(keys, admin):
    """Different token keys of the admin list (a recovery key, `rk`, is not a token)."""
    return len(set(keys)) == len(keys) and len(keys) > 0 and all(k in admin and k.startswith("t") for k in keys)


class World:
    def __init__(self):
        self.roots, self.removes, self.lifts, self.notices, self.passes = {}, {}, {}, {}, {}
        self.adds, self.rekeys = {}, {}
        self.rules = []     # RULE <from> <to>: an access rule of every state of the case (not modelled: see define)

    def define(self, kind, a):
        if kind == "ROOT":
            self.roots[a[0]] = dict(epoch=int(a[1]), base=a[2], admin=lst(a[3]),
                                    members=dict(x.split("=") for x in lst(a[4])), removed=lst(a[5]),
                                    lifted=lst(a[6]), D=int(a[7]), R=int(a[8]), by=lst(a[9]))
        elif kind == "REMOVE":
            self.removes[a[0]] = (a[1], a[2], lst(a[3]))
        elif kind == "LIFT":
            self.lifts[a[0]] = (a[1], lst(a[2]), lst(a[3]))
        elif kind == "ADD":
            self.adds[a[0]] = (a[1], a[2], a[3], lst(a[4]))
        elif kind == "REKEY":
            self.rekeys[a[0]] = (a[1], a[2], a[3], lst(a[4]))
        elif kind == "NOTICE":
            self.notices[a[0]] = (a[1], int(a[2]), lst(a[3]))
        elif kind == "PASS":
            self.passes[a[0]] = (int(a[1]), a[2], lst(a[3]), lst(a[4]), int(a[5]))
        elif kind == "RULE":
            # An access rule from one member to another, in every state of the case (the access policy,
            # k5net-policy-v1.md section 2: a machine has a session with a member only if a rule connects
            # them, so a pass can be presented only by a holder the machine may talk to). This model has
            # no sessions by policy and no packets: the line is read and changes no step.
            self.rules.append((a[0], a[1]))
        else:
            return False
        return True

    def universe(self):
        return {p for r in self.roots.values() for p in r["members"]} | {v[1] for v in self.adds.values()} | {v[2] for v in self.rekeys.values()}

    def prev_of(self, e):
        for table in (self.removes, self.lifts, self.adds, self.rekeys):
            if e in table:
                return table[e][0]

    def apply(self, members, e):
        """The state after an ordinary entry: a function of the state before it and the entry."""
        if e in self.removes:
            members.pop(self.removes[e][1], None)
        elif e in self.adds:
            members[self.adds[e][1]] = self.adds[e][2]
        elif e in self.rekeys:
            _, old, new, _ = self.rekeys[e]
            if old in members:
                members[new] = members.pop(old)

    def epoch(self, rid):
        return self.roots[rid]["epoch"]

    def above(self, a, b):
        """4.3 step 1's order: a higher epoch, or the same epoch and a higher entry_id (ids here
        are names, compared as strings)."""
        return (self.epoch(a), a) > (self.epoch(b), b)

    def base_epoch(self, rid):
        b = self.roots[rid]["base"]
        return self.roots[b]["epoch"] if b != "-" else None

    def second(self, rid, prev):
        """The other epoch a notice may carry beside the last re-root's own (see READING)."""
        if READING == "entry":
            return self.base_epoch(rid)
        return self.epoch(prev) if prev is not None else None

    def real(self, ep, rid, prev):
        """Section 7: exactly the epoch of the machine's last re-root, or of its base."""
        return ep == self.epoch(rid) or ep == self.second(rid, prev)


# ----------------------------------------------------------------------------------------
# 1. THE MONITOR
# ----------------------------------------------------------------------------------------
class Seen:
    """What the monitor holds about one machine: only what its own lines said."""
    def __init__(self, root):
        self.base, self.chain = root, []
        self.prev = None                        # the re-root it had before its last one
        self.frozen = False
        self.inforce, self.kept, self.live = set(), {}, {}
        self.pseen = set()                      # pass ids it accepted, or took as holder, since its last re-root
        self.own = {}                           # pass it holds as holder -> ticks of its time that have run
        self.ownsaved = {}                      # ...as it last saved them (10, draft 109)
        self.ownhi = {}                         # ...at the most: had it saved them at every instant (its upper count)
        self.owntrue = {}                       # ...as its own TICK lines since TAKEN count them, restart or none
        self.up = 0                             # ticks since its start, modulo SAVE_TICKS: its running minute
        self.opento = None                      # what its `> OPENTO` line of this step said
        self.lifted, self.removed = set(), set()    # ever, at this machine
        self.out = None
        self.held = set()
        self.moved = {}                         # notice -> the peer_id it is against now (after a key replacement)
        self.keptent = set()                    # valid entries it keeps beside its chain (4.1, 4.2)
        self.heldout = set()                    # whoever such an entry removes: out, for good (4.2, the carried-removal list)


class Monitor:
    def __init__(self):
        self.w = World()
        self.ms = {}
        self.owed = set()                       # (machine, line kind, id)
        self.cur = None                         # the event of this step
        self.applied = set()                    # machines that applied a re-root in this step
        self.banned = set()                     # (hub, kind) that must not appear in this step
        self.shown = set()                      # (machine, pass, peer) presented in this step

    # -- the working state: a function of the last re-root and the entries since
    def state(self, s):
        r = self.w.roots[s.base]
        members = {p: role for p, role in r["members"].items() if p not in r["removed"]}
        for e in s.chain:
            self.w.apply(members, e)
        members = {p: role for p, role in members.items() if p not in s.removed}
        return members, r["admin"], r["D"], r["R"]

    def epoch_ok(self, s, ep):
        """The monitor's OWN reading of section 7's third check, written from its words and
        calling nothing of the rule model's (the round-2 audit, S1: World.real and
        World.second were shared, and this is where the two once made the same mistake):
        "its epoch is exactly the epoch of the machine's last re-root, or the base_epoch
        that re-root names (for a machine with no re-root, the epoch is 0 and there is no
        second value)". The re-root's own record says what it names. Under the other
        reading this file compares (READING), the second value is the epoch of the re-root
        the machine was on before."""
        last = self.w.roots[s.base]
        if ep == last["epoch"]:
            return True
        if READING != "entry":
            return s.prev is not None and ep == self.w.roots[s.prev]["epoch"]
        named = last["base"]
        return named != "-" and ep == self.w.roots[named]["epoch"]

    def valid_beside(self, s, x):
        """4.1, 4.2 (the audit of 2026-11-26): whether the ordinary entry x is one this
        machine KEEPS and does not accept: its parent is on the machine's chain, it passes
        2.4's approvals and change against the state at that parent, and either the
        machine is frozen or the parent is not its head (a second body for a position:
        with the chain's own entry there it is a fork proof, and the machine freezes)."""
        W = self.w
        pv = W.prev_of(x)
        if pv is None or x in s.chain or x in s.keptent or not (pv == s.base or pv in s.chain):
            return False
        if not s.frozen and pv == self.head(s):
            return False
        r = W.roots[s.base]
        ms = {p: role for p, role in r["members"].items() if p not in r["removed"]}
        for e in ([] if pv == s.base else s.chain[:s.chain.index(pv) + 1]):
            W.apply(ms, e)
        admin, D, R = r["admin"], r["D"], r["R"]
        if x in W.removes:
            _, target, keys = W.removes[x]
            return target in ms and are_tokens(keys, admin) and len(keys) == (2 if ms[target] in TWO_TO_REMOVE else D)
        if x in W.adds:
            _, new, role, keys = W.adds[x]
            return new not in ms and new not in s.removed and are_tokens(keys, admin) and len(keys) == R
        if x in W.rekeys:
            _, old, new, keys = W.rekeys[x]
            return old in ms and are_tokens(keys, admin) and len(keys) == 2
        _, ids, keys = W.lifts[x]
        return are_tokens(keys, admin) and len(keys) == 2

    def head(self, s):
        return s.chain[-1] if s.chain else s.base

    def count(self, s, key):
        return len([n for n in s.inforce if key in self.w.notices[n][2]])

    def suspended(self, s):
        return {self.tgt(s, n) for n in s.inforce}

    def tgt(self, s, n):
        """Who a notice in force is against: its target, or the peer_id that machine has since
        a key replacement (2.3 change 0x04: the suspension carries over, draft 31)."""
        return s.moved.get(n, self.w.notices[n][0])

    def notice_ok(self, s, n):
        """Section 7's list, without the 64: would this notice be acted on here?"""
        target, ep, keys = self.w.notices[n]
        members, admin, _, _ = self.state(s)
        # "peer_id is a member or hub in its working state" (section 7), and the working
        # state treats as removed whoever a valid entry the machine holds removes, on any
        # branch (4.2; the carried-removal list, 4.3: removed for every rule, draft 50).
        # The round-2 audit: this left s.heldout out, and so did the model.
        return (self.epoch_ok(s, ep) and are_tokens(keys, admin) and target in members
                and target not in s.heldout
                and len(keys) >= (2 if members[target] in TWO_TO_SUSPEND else 1)
                and n not in s.lifted and target not in self.suspended(s))

    def flush(self):
        bad = []
        for m, s in sorted(self.ms.items()):
            members, admin, _, _ = self.state(s)
            for kind, x in sorted((k, x) for mm, k, x in self.owed if mm == m):
                bad.append({
                    "ACT": "7/C22b: %s was given the notice %s, which passes every check of section 7, and did not act on it",
                    "ALARM": "C8b: %s refused a notice past the limit for the key %s and raised no alarm",
                    "PASSON": "7: %s acted on the notice %s and did not pass it on",
                    "ACCEPT": "2.4: %s was given the entry %s, valid and on its head, and did not accept it",
                    "KEPT": "4.1/4.2: %s was given the entry %s, valid on its chain beside its head (or it is frozen), and did not keep it",
                    "FREEZE": "4.2: %s holds two valid entries on %s and did not freeze",
                    "APPLY": "4.3: %s was given the two-token re-root %s of its base and did not apply it",
                    "PASSED": "10: %s was given the pass %s, which passes every step modelled, and refused it",
                    "DROPKEPT": "C14d: %s still keeps the notice %s after its 600 seconds",
                    "PASSEND": "10: %s still honours the pass %s after its time, a restart, or a re-root",
                    "PASSCUT": "C6b: %s still honours the pass %s after its holder was suspended or removed: an accepted pass ends at that moment",
                    "TAKEN": "10, the holder's side: %s was given, as a file, the pass %s that names it as holder and passes every step modelled, and refused it",
                    "UNHELD": "10, the holder's side: %s still holds the pass %s after its time or a re-root",
                    "PRESENT": "10, the holder's side: %s did not present the pass %s on a new session with a target it names",
                    "DOORSEND": "C20b2: the hub %s did not send the suspended machine %s the notice against it and what is held",
                    "RELAY": "C20b: the hub %s did not pass on the veto %s that a suspended machine handed it",
                    "SIGN": "3.6: the approver device %s declined the re-root %s though no lift it holds is missing",
                    "DECLINE": "C25c: the approver device %s did not decline the re-root %s, which leaves out a lift it holds",
                }[kind] % (m, x))
            for n in sorted(s.inforce):
                target, ep, keys = self.w.notices[n]
                target = self.tgt(s, n)
                if n in s.lifted:
                    bad.append("C25a: at %s the notice %s is in force though %s applied a lift for it" % (m, n, m))
                if target not in members:
                    bad.append("7: at %s the notice %s is still in force for %s, which is removed (it counts against its key for nothing)" % (m, n, target))
                elif target in s.heldout:
                    bad.append("7/4.3 (draft 50): at %s the notice %s is still in force for %s, which an entry %s keeps beside its chain removes: removed for every rule" % (m, n, target, m))
                if not all(k in admin for k in keys):
                    bad.append("C14c/C8f: at %s the notice %s is in force though an approving key is not in the admin list" % (m, n))
                if not self.epoch_ok(s, ep):
                    bad.append("C14a/C14c: at %s the notice %s is in force with epoch %d, neither its last re-root's nor that one's base's" % (m, n, ep))
            for key in sorted({k for n in s.inforce for k in self.w.notices[n][2]}):
                if self.count(s, key) > BYKEY:
                    bad.append("C8b: %s holds more notices in force by the key %s than the limit" % (m, key))
            need = (self.w.universe() - set(members)) | self.suspended(s) | s.heldout
            if s.out is not None and s.out != need:
                extra, missing = sorted(s.out - need), sorted(need - s.out)
                if missing:
                    bad.append("C6a: %s still admits %s, removed or suspended in its working state" % (m, ",".join(missing)))
                if extra:
                    bad.append("7: %s admits nothing from %s, which is neither removed nor suspended there (a lift, or a notice that ended, did not bring it back)" % (m, ",".join(extra)))
            for p in sorted(s.live):
                ep, holder = self.w.passes[p][0], self.w.passes[p][1]
                if holder in need:
                    bad.append("C6b: %s honours the pass %s though its holder %s is removed or suspended there" % (m, p, holder))
                if ep != self.w.epoch(s.base):
                    bad.append("C14b/C14c: %s honours the pass %s of epoch %d, not its last re-root's" % (m, p, ep))
            # 10, "The holder's own side is open while it holds the pass": for each target the
            # pass names, and for nobody else; a target that is out is out, pass or no pass (C6).
            want = {t for p in s.own for t in self.w.passes[p][3]} - need
            if s.own and s.opento is None:
                bad.append("10, the holder's side: %s holds the pass %s and did not say whom its own side is open to" % (m, ",".join(sorted(s.own))))
            elif s.opento is not None and s.opento != want:
                for t in sorted(want - s.opento):
                    bad.append("CB4/10, the holder's side: %s holds a pass that names %s, and its own side is not open to it" % (m, t))
                for t in sorted(s.opento - want):
                    if t in need:
                        bad.append("C6: %s's own side is open to %s, removed or suspended in its working state: a pass it holds changes nothing there" % (m, t))
                    else:
                        bad.append("10, the holder's side: %s's own side is open to %s, which no pass it holds names" % (m, t))
            if len(s.own) > HELDMAX:
                bad.append("10, the holder's side: %s holds more passes than the limit" % m)
            # 10, "a restart never lengthens a hold" (draft 109): judged from TAKEN, TICK and
            # UNHELD alone, with no word of how the time is saved or what a start counts.
            for p in sorted(s.own):
                if s.owntrue[p] >= self.w.passes[p][4]:
                    bad.append("10, a restart never lengthens a hold: %s still holds the pass %s after %d ticks of its own clock since it took the file" % (m, p, s.owntrue[p]))
            if len(s.kept) > KEPT_ALL:
                bad.append("7: %s keeps more notices of unknown epoch than the limit in all" % m)
            for via in sorted({v for _, v in s.kept.values() if v != "file"}):
                if len([1 for _, v in s.kept.values() if v == via]) > KEPT_SESSION:
                    bad.append("7: %s keeps more notices of unknown epoch from the session %s than the limit" % (m, via))
        self.owed, self.cur, self.applied, self.banned, self.shown = set(), None, set(), set(), set()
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
        if not out:
            for seen in self.ms.values():
                seen.opento = None              # what a machine's side is open to is said again on every step
        W = self.w
        if kind == "MACHINE":
            self.ms[a[0]] = Seen(a[1])
            self.ms[a[0]].hub = len(a) > 2 and a[2] == "hub"
            self.ms[a[0]].lifted |= set(W.roots[a[1]]["lifted"])
            return bad
        s = self.ms[a[0]]
        m = a[0]
        members, admin, D, R = self.state(s)
        if kind == "GIVE":
            x, via = a[1], a[2]
            self.cur = (m, x, via)
            if self.valid_beside(s, x):
                self.owed.add((m, "KEPT", x))
            if x in W.notices and x not in s.inforce:
                keys = W.notices[x][2]
                if self.notice_ok(s, x):
                    if all(self.count(s, k) < BYKEY for k in keys):
                        self.owed.add((m, "ACT", x))
                    else:
                        self.owed |= {(m, "ALARM", k) for k in keys if self.count(s, k) >= BYKEY}
            elif x in W.removes and x not in s.chain:
                prev, target, keys = W.removes[x]
                if not s.frozen and prev == self.head(s) and target in members and are_tokens(keys, admin) \
                        and len(keys) == (2 if members[target] in TWO_TO_REMOVE else D):
                    self.owed.add((m, "ACCEPT", x))
            elif x in W.adds and x not in s.chain:
                prev, new, role, keys = W.adds[x]
                if not s.frozen and prev == self.head(s) and new not in members and new not in s.removed and are_tokens(keys, admin) and len(keys) == R:
                    self.owed.add((m, "ACCEPT", x))
            elif x in W.rekeys and x not in s.chain:
                prev, old, new, keys = W.rekeys[x]
                if not s.frozen and prev == self.head(s) and old in members and are_tokens(keys, admin) \
                        and len(keys) == 2:
                    self.owed.add((m, "ACCEPT", x))
            elif x in W.lifts and x not in s.chain:
                prev, ids, keys = W.lifts[x]
                if not s.frozen and prev == self.head(s) and are_tokens(keys, admin) and len(keys) == 2:
                    self.owed.add((m, "ACCEPT", x))
            elif x in W.roots and x != s.base:
                r = W.roots[x]
                if are_tokens(r["by"], admin) and len(r["by"]) == 2 and W.above(x, s.base):
                    self.owed.add((m, "APPLY", x))
            elif x in W.passes and via == "file" and W.passes[x][1] == m:
                # 10, "The holder's side" (draft 108): the holder judges the file by every step
                # that does not need it to be a target. Here: step 8 on its own list (with the
                # limit of passes held), step 3, step 4 read for itself, step 6.
                ep, holder, keys, targets, dur = W.passes[x]
                if x not in s.pseen and len(s.pseen) < PASSLIST and len(s.own) < HELDMAX and are_tokens(keys, admin) and len(keys) == 2 \
                        and m in members and m not in self.suspended(s) and m not in s.heldout and ep == W.epoch(s.base):
                    self.owed.add((m, "TAKEN", x))
            elif x in W.passes and x not in s.pseen:
                ep, holder, keys, targets, dur = W.passes[x]
                if are_tokens(keys, admin) and len(keys) == 2 and holder in members and holder not in self.suspended(s) and holder not in s.heldout \
                        and m in targets and ep == W.epoch(s.base) and len(s.pseen) < PASSLIST and via == holder:
                    self.owed.add((m, "PASSED", x))
        elif kind == "TICK":
            for n in list(s.kept):
                s.kept[n][0] += 1
                if s.kept[n][0] >= KEEP_TICKS:
                    self.owed.add((m, "DROPKEPT", n))
            for p in list(s.live):
                s.live[p] -= 1
                if s.live[p] <= 0:
                    self.owed.add((m, "PASSEND", p))
            for p in list(s.own):
                s.own[p] += 1
                s.ownhi[p] = min(s.ownhi[p] + 1, W.passes[p][4])
                s.owntrue[p] = min(s.owntrue[p] + 1, W.passes[p][4] + 1)
                if s.own[p] >= W.passes[p][4]:
                    self.owed.add((m, "UNHELD", p))
            s.up = (s.up + 1) % SAVE_TICKS
            if s.up == 0:                       # 10: "and again every 60 seconds", on its running minute
                s.ownsaved = dict(s.own)
        elif kind == "SESSION":
            x = a[1]
            self.cur = (m, "SESSION", x)
            gone = (W.universe() - set(members)) | self.suspended(s) | s.heldout
            if x not in gone:
                self.owed |= {(m, "PRESENT", "%s to %s" % (p, x)) for p in s.own if x in W.passes[p][3]}
        elif kind == "RESTART":
            self.owed |= {(m, "PASSEND", p) for p in s.live}
            s.kept.clear()                      # 7 (draft 40): kept notices are in memory only
            # 10 (draft 109): "At a start it counts 60 seconds against every pass it holds
            # ... adds 60 to the saved time of each pass, saves the sum, and deletes a pass
            # whose time has then run."
            # The machine's own count is then between two (it may have saved more often
            # than on its minute): the lower from the save the rule asks, the upper from a
            # save at the instant it stopped. It must delete at the lower, and may at the upper.
            for p in list(s.own):
                s.own[p] = s.ownsaved[p] + START_CHARGE
                s.ownhi[p] = min(s.ownhi[p] + START_CHARGE, W.passes[p][4])
                if s.own[p] >= W.passes[p][4]:
                    self.owed.add((m, "UNHELD", p))
            s.ownsaved = dict(s.own)
            s.up = 0
        elif kind == "FREEZE":
            if out and not any(W.prev_of(e) == a[1] for e in s.keptent):
                bad.append("C4c: %s froze on %s, and holds no valid second entry on it" % (m, a[1]))
            s.frozen = True
            self.owed.discard((m, "FREEZE", a[1] if out else None))
        elif kind == "KEPT":
            e = a[1]
            if (m, "KEPT", e) not in self.owed:
                bad.append("4.1/4.2: %s keeps the entry %s beside its chain, which is not a valid entry on its chain that it may keep there" % (m, e))
            self.owed.discard((m, "KEPT", e))
            if not s.frozen:
                self.owed.add((m, "FREEZE", W.prev_of(e)))
            s.keptent.add(e)
            gone = W.removes[e][1] if e in W.removes else W.rekeys[e][1] if e in W.rekeys else None
            if gone is not None:
                s.heldout.add(gone)
                self.owed |= {(m, "PASSCUT", p) for p in s.live if W.passes[p][1] == gone}
        elif kind == "HELD":
            s.held.add(a[1])
        elif kind == "DOOR":
            x = a[1]
            if x in self.suspended(s) and x in members and s.hub:
                self.owed.add((m, "DOORSEND", x))
            else:
                self.banned.add((m, "DOORSEND"))
        elif kind == "VETOAT":
            x, v = a[1], a[2]
            if x in self.suspended(s) and x in members and s.hub:
                self.owed.add((m, "RELAY", v))
            else:
                self.banned.add((m, "RELAY"))
        elif kind == "APPROVE":
            r = W.roots[a[1]]
            missing = s.lifted - set(r["lifted"])
            self.owed.add((m, "DECLINE" if missing else "SIGN", a[1]))
        # ---- what the machine did
        elif kind == "ACT":
            n = a[1]
            target, ep, keys = W.notices[n]
            given = self.cur is not None and self.cur[1] == n
            if not (given or (n in s.kept and m in self.applied)):
                bad.append("C14d: %s acted on the notice %s, which was not given to it in this step and is not a kept one released by a re-root" % (m, n))
            if not self.epoch_ok(s, ep):
                bad.append("C14a: %s acted on the notice %s of epoch %d, neither its last re-root's nor that one's base's" % (m, n, ep))
            if not are_tokens(keys, admin):
                bad.append("C8f/7: %s acted on the notice %s, and an approving key is not a token of its admin list" % (m, n))
            if target not in members:
                bad.append("7: %s acted on the notice %s against %s, which is not a member or hub in its working state" % (m, n, target))
            elif members[target] in TWO_TO_SUSPEND and len(keys) < 2:
                bad.append("C8c: %s acted on the one-token notice %s against %s, a %s" % (m, n, target, members[target]))
            if n in s.lifted:
                bad.append("C25a: %s acted on the notice %s, for which it applied a lift" % (m, n))
            if target in self.suspended(s):
                bad.append("7: %s acted on a second notice, %s, against %s" % (m, n, target))
            if any(self.count(s, k) >= BYKEY for k in keys):
                bad.append("C8b: %s acted on the notice %s past the limit of notices in force by one key" % (m, n))
            s.inforce.add(n)
            s.kept.pop(n, None)
            self.owed.discard((m, "ACT", n))
            self.owed.add((m, "PASSON", n))
            self.owed |= {(m, "PASSCUT", p) for p in s.live if W.passes[p][1] == target}
        elif kind == "KEEP":
            n = a[1]
            if W.notices[n][1] <= W.epoch(s.base):
                bad.append("C14d: %s keeps the notice %s, whose epoch is not above its last re-root's" % (m, n))
            s.kept[n] = [0, self.cur[2] if self.cur else "file"]
        elif kind == "DROPKEPT":
            s.kept.pop(a[1], None)
            self.owed.discard((m, "DROPKEPT", a[1]))
        elif kind == "END":
            n = a[1]
            target, ep, keys = W.notices[n]
            target = self.tgt(s, n)
            if n not in s.lifted and target in members and target not in s.heldout and all(k in admin for k in keys) and self.epoch_ok(s, ep):
                bad.append("7: %s ended the notice %s with no lift, no removal and no re-root that ends it" % (m, n))
            s.inforce.discard(n)
        elif kind == "PASSON":
            if a[1] not in s.inforce:
                bad.append("C14d: %s passed on the notice %s, which is not in force there" % (m, a[1]))
            self.owed.discard((m, "PASSON", a[1]))
        elif kind == "ALARM":
            self.owed.discard((m, "ALARM", a[1]))
        elif kind == "ACCEPT":
            e = a[1]
            if s.frozen:
                bad.append("4.2: %s is frozen and accepted the entry %s" % (m, e))
            prev = W.prev_of(e)
            if prev != self.head(s):
                bad.append("2.4: %s accepted %s, which does not extend its head" % (m, e))
            if e in W.removes:
                _, target, keys = W.removes[e]
                if not are_tokens(keys, admin):
                    bad.append("C8f/2.3: %s accepted the removal %s, and an approving key is not a token of its admin list" % (m, e))
                role = members.get(target)
                if role is None:
                    bad.append("2.4: %s accepted the removal %s of %s, which is not in its state" % (m, e, target))
                elif role in TWO_TO_REMOVE and len(keys) != 2:
                    bad.append("C8c/C20c: %s accepted the removal %s of %s, a %s, with %d approval(s): the role is read from the state at the parent" % (m, e, target, role, len(keys)))
                elif role not in TWO_TO_REMOVE and len(keys) != D:
                    bad.append("C8r: %s accepted the removal %s with %d approval(s) where remove_need is %d" % (m, e, len(keys), D))
                # A removal lasts at this machine whatever a later re-root's state says (4.3, the carried-removal list).
                s.removed.add(target)
                self.owed |= {(m, "PASSCUT", p) for p in s.live if W.passes[p][1] == target}
            elif e in W.adds:
                _, new, role, keys = W.adds[e]
                if not are_tokens(keys, admin) or len(keys) != R:
                    bad.append("C8a/C18f: %s accepted the add %s with %d approval(s) where routine_need is %d" % (m, e, len(keys), R))
                if new in s.removed:
                    bad.append("3.6: %s accepted the add %s of %s, which is on its removed list" % (m, e, new))
            elif e in W.rekeys:
                _, old, new, keys = W.rekeys[e]
                role = members.get(old)
                if not are_tokens(keys, admin):
                    bad.append("C8f/2.3: %s accepted the key replacement %s, and an approving key is not a token of its admin list" % (m, e))
                if role is None:
                    bad.append("2.4: %s accepted the key replacement %s of %s, which is not in its state" % (m, e, old))
                elif len(keys) != 2:
                    bad.append("C20c/2.3: %s accepted the key replacement %s of %s, a %s, with %d approval(s): a device key is replaced by two tokens, whatever routine_need is (%d here)" % (m, e, old, role, len(keys), R))
                s.removed.add(old)              # 3.4: the old peer_id joins the removed list; a notice against it ends, as at a removal
                self.owed |= {(m, "PASSCUT", p) for p in s.live if W.passes[p][1] == old}
            else:
                _, ids, keys = W.lifts[e]
                if not are_tokens(keys, admin) or len(keys) != 2:
                    bad.append("C8a/7: %s accepted the reinstate %s with %d approval(s): lifting a suspension takes two tokens, whatever routine_need is (%d here)" % (m, e, len(keys), R))
                s.lifted |= set(ids)
            s.chain.append(e)
            self.owed.discard((m, "ACCEPT", e))
        elif kind == "APPLY":
            r = W.roots[a[1]]
            if not are_tokens(r["by"], admin) or len(r["by"]) != 2 or not W.above(a[1], s.base):
                bad.append("C5: %s applied the re-root %s, which two tokens of its base did not approve, or which is not above its last" % (m, a[1]))
            s.prev = s.base
            s.base, s.chain = a[1], []
            s.frozen, s.keptent = False, set()  # a re-root ends the freeze and closes what is beside the chain (4.3)
            s.lifted |= set(r["lifted"])
            s.removed |= set(r["removed"])
            s.pseen = set()
            self.applied.add(m)
            self.owed.discard((m, "APPLY", a[1]))
            self.owed |= {(m, "PASSEND", p) for p in s.live}
            self.owed |= {(m, "UNHELD", p) for p in s.own}     # 10: "or it accepts a re-root"
            # A kept notice the re-root makes good is acted on now (one at a time, in the
            # order of their ids; the limit by key is counted as they go).
            members2, admin2, _, _ = self.state(s)
            taken, counts = set(), {}
            for n in sorted(s.kept):
                target, ep, keys = W.notices[n]
                survive = [x for x in s.inforce if self.epoch_ok(s, W.notices[x][1]) and all(k in admin2 for k in W.notices[x][2])
                           and x not in s.lifted and self.tgt(s, x) in members2]
                c = lambda k: len([x for x in survive if k in W.notices[x][2]]) + counts.get(k, 0)
                if self.epoch_ok(s, ep) and are_tokens(keys, admin2) and target in members2 and n not in s.lifted \
                        and target not in s.heldout \
                        and len(keys) >= (2 if members2[target] in TWO_TO_SUSPEND else 1) \
                        and target not in {self.tgt(s, x) for x in survive} | taken and all(c(k) < BYKEY for k in keys):
                    self.owed.add((m, "ACT", n))
                    taken.add(target)
                    for k in keys:
                        counts[k] = counts.get(k, 0) + 1
        elif kind == "PASSED":
            p = a[1]
            ep, holder, keys, targets, dur = W.passes[p]
            if not are_tokens(keys, admin) or len(keys) != 2:
                bad.append("10 step 3: %s accepted the pass %s without two different tokens of its admin list" % (m, p))
            if holder not in members or holder in self.suspended(s) or holder in s.heldout:
                bad.append("C6b: %s accepted the pass %s though its holder %s is removed or suspended there" % (m, p, holder))
            if m not in targets:
                bad.append("10 step 5: %s accepted the pass %s, which does not name it" % (m, p))
            if ep != W.epoch(s.base):
                bad.append("C14b: %s accepted the pass %s of epoch %d, not exactly its last re-root's" % (m, p, ep))
            if p in s.pseen:
                bad.append("10 step 8: %s accepted the pass %s a second time since its last re-root" % (m, p))
            elif len(s.pseen) >= PASSLIST:
                bad.append("10 step 8: %s accepted the pass %s though its list of pass ids is full" % (m, p))
            if self.cur is None or self.cur[2] != holder:
                bad.append("10 step 1: %s accepted the pass %s from a session that is not with its holder" % (m, p))
            s.pseen.add(p)
            s.live[p] = dur
            self.owed.discard((m, "PASSED", p))
        elif kind == "PASSEND":
            s.live.pop(a[1], None)
            self.owed.discard((m, "PASSEND", a[1]))
            self.owed.discard((m, "PASSCUT", a[1]))
        elif kind == "TAKEN":
            p = a[1]
            ep, holder, keys, targets, dur = W.passes[p]
            if holder != m or self.cur is None or self.cur[2] != "file":
                bad.append("10, the holder's side: %s took the pass %s, which is not a file that names it as holder" % (m, p))
            if not are_tokens(keys, admin) or len(keys) != 2:
                bad.append("C8d/10 step 3 at the holder: %s took the pass %s without two different tokens of its admin list" % (m, p))
            if m not in members or m in self.suspended(s) or m in s.heldout:
                bad.append("10 step 4, read for itself: %s took the pass %s though it is removed or suspended in its own working state" % (m, p))
            if ep != W.epoch(s.base):
                bad.append("C14b/10 step 6 at the holder: %s took the pass %s of epoch %d, not exactly its last re-root's" % (m, p, ep))
            if p in s.pseen:
                bad.append("10 step 8 at the holder: %s took the pass %s a second time since its last re-root" % (m, p))
            elif len(s.pseen) >= PASSLIST:
                bad.append("10 step 8 at the holder: %s took the pass %s though its list of pass ids is full" % (m, p))
            if p not in s.own and len(s.own) >= HELDMAX:
                bad.append("10, the holder's side: %s took the pass %s though it holds as many as it may" % (m, p))
            s.pseen.add(p)
            s.own[p] = s.ownsaved[p] = s.ownhi[p] = s.owntrue[p] = 0     # 10: saved "when it takes the file"
            self.owed.discard((m, "TAKEN", p))
        elif kind == "UNHELD":
            p = a[1]
            if p not in s.own:
                bad.append("10, the holder's side: %s deleted the pass %s, which it does not hold" % (m, p))
            elif (m, "UNHELD", p) not in self.owed and (s.own[p] if ONE_COUNT else s.ownhi[p]) < W.passes[p][4]:
                bad.append("10, the holder's side: %s deleted the pass %s before its time and with no re-root (a restart keeps it)" % (m, p))
            s.own.pop(p, None)
            s.ownsaved.pop(p, None)
            s.ownhi.pop(p, None)
            s.owntrue.pop(p, None)
            self.owed.discard((m, "UNHELD", p))
        elif kind == "PRESENT":
            p, x = a[1], a[2]
            if p not in s.own:
                bad.append("10, the holder's side: %s presented the pass %s, which it does not hold (a pass it refuses is neither held nor presented)" % (m, p))
            elif x not in W.passes[p][3]:
                bad.append("10, the holder's side: %s presented the pass %s to %s, which it does not name" % (m, p, x))
            elif x in (W.universe() - set(members)) | self.suspended(s) | s.heldout:
                bad.append("C6: %s presented the pass %s on a session with %s, removed or suspended in its working state" % (m, p, x))
            if (m, p, x) in self.shown:
                bad.append("10, the holder's side: %s presented the pass %s to %s twice on one session" % (m, p, x))
            self.shown.add((m, p, x))
            self.owed.discard((m, "PRESENT", "%s to %s" % (p, x)))
        elif kind == "OPENTO":
            s.opento = set(lst(a[1])) if len(a) > 1 else set()
        elif kind == "REFUSE":
            pass
        elif kind == "OUT":
            s.out = set(lst(a[1])) if len(a) > 1 else set()
        elif kind == "DOORSEND":
            x, n, held = a[1], a[2], set(lst(a[3])) if len(a) > 3 else set()
            if (m, "DOORSEND") in self.banned:
                bad.append("7: %s opened the door to %s, which is removed or not suspended there, or %s is no hub (the door is at hubs only)" % (m, x, m))
            elif n not in s.inforce or self.tgt(s, n) != x:
                bad.append("C20b2: the hub %s did not send %s the notice in force against it" % (m, x))
            elif not s.held <= held:
                bad.append("C20b2: the hub %s left out of its answer to %s a held re-root it holds: %s" % (m, x, ",".join(sorted(s.held - held))))
            self.owed.discard((m, "DOORSEND", x))
        elif kind == "RELAY":
            if (m, "RELAY") in self.banned:
                bad.append("7: the hub %s took a veto from a machine that is removed or not suspended there, at the door" % m)
            self.owed.discard((m, "RELAY", a[1]))
        elif kind in ("SIGN", "DECLINE"):
            if (m, kind, a[1]) not in self.owed:
                other = "DECLINE" if kind == "SIGN" else "SIGN"
                if (m, other, a[1]) in self.owed and kind == "SIGN":
                    bad.append("C25c: the approver device %s signed the re-root %s, which leaves out a lift it holds" % (m, a[1]))
                    self.owed.discard((m, other, a[1]))
            self.owed.discard((m, kind, a[1]))
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def canon(self):
        return tuple((m, s.base, s.prev, tuple(s.chain), s.frozen, tuple(sorted(s.inforce)),
                      tuple(sorted((k, tuple(v)) for k, v in s.kept.items())), tuple(sorted(s.live.items())),
                      tuple(sorted(s.pseen)), tuple(sorted(s.lifted)), tuple(sorted(s.removed)), tuple(sorted(s.held)), tuple(sorted(s.moved.items())),
                      tuple(sorted(s.own.items())), tuple(sorted(s.ownsaved.items())), tuple(sorted(s.ownhi.items())), tuple(sorted(s.owntrue.items())),
                      # The running minute matters only where the machine can hold a pass.
                      s.up if any(v[1] == m for v in self.w.passes.values()) else 0)
                     for m, s in sorted(self.ms.items()))


# ----------------------------------------------------------------------------------------
# 2. THE RULE MODEL, and 3. its mutations
# ----------------------------------------------------------------------------------------
MUTATIONS = {
    "any-epoch-acted": "a notice is acted on whatever its epoch",
    "base-epoch-refused": "a notice stamped with the base's epoch is refused after a re-root (only the last re-root's counts)",
    "kept-acted": "a notice of an unknown higher epoch is acted on instead of kept",
    "kept-passed-on": "a kept notice is passed on",
    "kept-for-ever": "a kept notice is never dropped",
    "kept-without-limit": "kept notices are not limited in all",
    "kept-session-unlimited": "kept notices are not limited per sending session",
    "kept-base-epoch-dropped-at-a-reroot": "a kept notice stamped with the base_epoch a re-root names is dropped when that re-root is applied (the follow-up reading's F2)",
    "kept-forgotten-at-reroot": "a kept notice is not looked at again when its re-root is applied",
    "one-token-suspends-a-hub": "one token suspends a hub or the signer's machine",
    "recovery-key-suspends": "a notice approved by the recovery key is acted on",
    "role-from-the-new-state": "a removal's count is read from the state the entry creates",
    "remove-need-ignored": "one token removes an ordinary member where remove_need is 2",
    "two-on-an-ordinary-removal": "a removal of an ordinary member with two approvals is accepted where remove_need is 1",
    "one-token-lifts": "a reinstate takes routine_need approvals, so one where routine_need is 1",
    "limit-by-key-ignored": "a notice past the limit by one key is acted on",
    "limit-with-no-alarm": "the notice past the limit is dropped with no alarm",
    "second-notice-for-one-machine": "a second notice against a suspended machine is acted on too",
    "dropped-keys-notices-stay": "a re-root does not end the notices of a key it dropped",
    "old-epoch-notices-stay": "a re-root does not end the notices stamped before its base",
    "passes-outlive-a-reroot": "a re-root does not end the passes",
    "lift-forgotten-at-a-reroot": "a lift is forgotten when a re-root's state leaves it out",
    "lifted-notice-stays": "a reinstate does not end the notice it lists",
    "lift-does-not-readmit": "after a lift the machine is still admitted on no path",
    "suspended-still-admitted": "a suspended machine is still admitted",
    "pass-beats-a-suspension": "a pass is accepted for a suspended holder",
    "pass-outlives-a-suspension": "an accepted pass goes on after its holder is suspended",
    "pass-outlives-a-removal": "an accepted pass goes on after its holder is removed",
    "pass-with-one-token": "a pass with one approval is accepted",
    "pass-of-an-old-epoch": "a pass stamped with an earlier re-root's epoch is accepted",
    "pass-twice": "a pass id is accepted again",
    "pass-list-forgets": "a full list of pass ids forgets its oldest",
    "kept-notices-survive-a-restart": "a notice kept for a re-root that has not come is still held after a restart, and acted on when the re-root comes",
    "pass-outlives-a-restart": "a pass is still honoured after a restart",
    "pass-ids-lost-at-a-restart": "the list of pass ids is forgotten at a restart, so a pass is accepted again",
    "door-at-a-member": "a machine that is not a hub opens the door to a suspended machine",
    "one-token-adds": "an add with one approval is accepted where routine_need is 2",
    "rekey-carries-a-suspension-over": "a notice in force against a machine is moved to its new peer_id at a key replacement (draft 31: closed only when the notice came first)",
    "one-token-rekeys-a-member": "an ordinary member's key is replaced with routine_need approvals, so one where that is 1 (draft 31)",
    "tie-ends-the-own-epoch-notice": "a re-root ends every notice whose epoch is not the base_epoch it names, its own epoch included (draft 31's words)",
    "equal-epoch-reroot-refused": "a re-root of the same epoch as the last and a higher entry_id is refused",
    "one-token-rekeys-an-admin": "a key replacement of an admin member with one approval is accepted",
    "pass-for-ever": "a pass does not end when its time is up",
    "pass-not-for-me": "a pass that does not name the machine is accepted",
    "pass-from-anyone": "a pass is accepted from a session that is not with its holder",
    "door-hides-what-is-held": "the hub's door does not send the held re-roots",
    "door-open-to-the-removed": "the hub opens the door to a removed machine",
    "door-drops-the-veto": "the hub does not pass on a veto from a suspended machine",
    "approver-signs-a-missing-lift": "an approver device signs a re-root that leaves out a lift it holds",
    "frozen-accepts-entries": "a frozen machine accepts an ordinary entry",
    "frozen-refuses-valid-entries": "a frozen machine refuses a valid entry it should keep (the model's own rule before the audit)",
    "kept-removal-ignored": "whoever an entry kept beside the chain removes is still admitted",
    "notice-outlives-a-kept-removal": "a notice in force against a peer stays in force when an entry kept beside the chain removes that peer",
    "notice-against-a-kept-removal": "a notice against a peer that only a kept entry removes is acted on (the state at the head still lists it)",
    "pass-outlives-a-kept-removal": "a pass goes on after an entry kept beside the chain removes its holder",
    "freeze-outlives-a-reroot": "a machine is still frozen after it applies a re-root (the model's own rule before the audit)",
    "frozen-ignores-notices": "a frozen machine does not act on a notice",
    "file-notice-refused": "a notice from a file is refused",
    "notice-not-passed-on": "a notice acted on is not passed on",
    "removed-keeps-its-notice": "a removal leaves the notice against that machine in force",
    # 10, "The holder's side" (draft 108), each caught in K20
    "holder-takes-one-token": "the holder takes a pass file with one approval",
    "holder-takes-an-old-epoch": "the holder takes a pass file stamped with an earlier re-root's epoch",
    "holder-takes-twice": "the holder takes a pass file whose id is in its list",
    "holder-forgets-the-id": "the id of a pass the holder takes is not saved, so the file is taken again",
    "holder-ignores-the-id-list-limit": "the holder takes a pass file though its list of pass ids is full",
    "holder-holds-without-limit": "the holder takes a pass file though it holds as many as it may",
    "holder-takes-while-suspended": "the holder takes a pass file while a notice against it is in force",
    "holder-refuses-its-file": "the holder refuses a good pass file",
    "file-pass-of-another-holder": "a machine takes a pass file that names another machine as holder",
    "holder-keeps-past-its-time": "the holder still holds a pass after its time",
    "holder-keeps-past-a-reroot": "the holder still holds a pass after it applies a re-root",
    "holder-loses-its-pass-at-a-restart": "the holder deletes a pass at a restart",
    "holder-restart-keeps-what-ran": "a restart keeps exactly what had run of a pass's time, as if every tick were saved (this model before draft 109)",
    "holder-start-counts-nothing": "a start takes the saved time as it stands and counts nothing against the pass (draft 108's words)",
    "holder-start-counts-half": "a start counts half the save interval against a pass",
    "holder-start-counts-double": "a start counts twice the save interval against a pass, so a pass is deleted sooner than any saving allows",
    "holder-start-sum-not-saved": "a start counts against a pass and does not save the sum",
    "holder-keeps-a-pass-its-start-used-up": "a pass whose time has run with the start's count is not deleted at that start",
    "holder-never-saves-its-time": "the holder saves a pass when it takes it and at a start, and never between",
    "holder-saves-on-the-pass-own-minute": "the holder saves a pass every interval of the pass's own time, not on the machine's running minute",
    "holder-side-not-opened": "holding a pass does not open the holder's own side",
    "holder-side-open-to-all": "holding a pass opens the holder's side to every member",
    "holder-side-open-to-the-suspended": "the holder's side stays open to a target that is suspended or removed",
    "holder-presents-a-refused-pass": "the holder presents a pass file it refused",
    "holder-presents-to-anyone": "the holder presents a pass on a session with a machine it does not name",
    "holder-does-not-present": "the holder does not present a pass on a new session with a target",
}
HOLDER_MUTATIONS = tuple(k for k in MUTATIONS if k.startswith("holder-") or k == "file-pass-of-another-holder")


class Machine:
    def __init__(self, name, world, root, mutation=None, hub=False, saves="minute"):
        self.name, self.w, self.m, self.hub = name, world, mutation, hub
        # When it saves the time of the passes it holds, beside the take and a start, which
        # are every machine's: "minute" (on its running minute and never else: the least the
        # rule allows), "writes" (also in every step in which its state changes, as an
        # implementation that writes its whole state does), "ticks" (at every tick: the most).
        self.saves = saves
        self.base, self.chain, self.frozen = root, [], False
        self.prev = None
        self.moved = {}                         # notice -> the peer_id it is against now
        self.ever = set()                       # notices it has acted on (for a goal)
        self.given_n = set()                    # the notices it has been given (for the two-machine check)
        self.soft = False                       # a notice was lost in a way that giving it again repairs: no place to keep it, its 600 s
        self.lossy = False                      # a notice was refused for the 64 by one key: which notices it then holds depends on the order for good
        self.inforce, self.kept, self.live = set(), {}, {}
        self.plist = []                         # pass ids since the last re-root, on disk
        self.own = {}                           # as holder: pass -> ticks of its time that have run, in memory (10, the holder's side)
        self.saved = {}                         # ...on disk: as it last saved them
        self.true = {}                          # (for the goals alone) the ticks that really ran while it held the pass
        # (For the goals of K21 and K22 alone) the count a machine that saved on the minute
        # alone would have, what that machine would have saved, and the count of one that
        # saved at every instant: the two between which this machine's own count must lie.
        self.low, self.lowsaved, self.high = {}, {}, {}
        self.up = 0                             # ticks since its start, modulo SAVE_TICKS
        self.marks = set()                      # (for the goals alone) what has happened once
        self.filed = set()                      # (a mutation's alone) the pass files it was given as holder
        self.lifted = set(world.roots[root]["lifted"])   # on disk, for ever (3.6)
        self.gone = set()                       # removed, on disk, for ever
        self.keptent = set()                    # valid entries kept beside the chain (4.1, 4.2)
        self.heldout = set()                    # whoever such an entry removes (the carried-removal list)
        self.held = set()

    def members(self):
        r = self.w.roots[self.base]
        ms = {p: role for p, role in r["members"].items() if p not in r["removed"]}
        for e in self.chain:
            self.w.apply(ms, e)
        return {p: role for p, role in ms.items() if p not in self.gone}

    def admin(self):
        return self.w.roots[self.base]["admin"]

    def head(self):
        return self.chain[-1] if self.chain else self.base

    def count(self, key):
        return len([n for n in self.inforce if key in self.w.notices[n][2]])

    def suspended(self):
        return {self.tgt(n) for n in self.inforce}

    def tgt(self, n):
        return self.moved.get(n, self.w.notices[n][0])

    def end_passes(self, holder, emit):
        for p in sorted(self.live):
            if holder is None or self.w.passes[p][1] == holder:
                del self.live[p]
                emit("> PASSEND %s %s" % (self.name, p))

    def notice(self, n, via, emit, released=False):
        """Section 7, 'A machine acts on a notice only if', in its order."""
        W, me = self.w, self.name
        target, ep, keys = W.notices[n]
        if self.frozen and self.m == "frozen-ignores-notices":
            return emit("> REFUSE %s %s" % (me, n))
        if via == "file" and self.m == "file-notice-refused":
            return emit("> REFUSE %s %s" % (me, n))
        last = W.epoch(self.base)
        real = ep == last or (ep == W.second(self.base, self.prev) and self.m != "base-epoch-refused")
        if not real and self.m not in ("any-epoch-acted",) and not (ep > last and self.m == "kept-acted"):
            if ep > last and not released:
                if n in self.kept:
                    return emit("> REFUSE %s %s" % (me, n))
                all_ok = len(self.kept) < KEPT_ALL or self.m == "kept-without-limit"
                ses_ok = via == "file" or len([1 for _, v in self.kept.values() if v == via]) < KEPT_SESSION \
                    or self.m == "kept-session-unlimited"
                if all_ok and ses_ok:
                    self.kept[n] = [0, via]
                    emit("> KEEP %s %s" % (me, n))
                    if self.m == "kept-passed-on":
                        emit("> PASSON %s %s" % (me, n))
                    return
                self.soft = True
            return emit("> REFUSE %s %s" % (me, n))
        members = self.members()
        if not are_tokens(keys, self.admin()) and not (self.m == "recovery-key-suspends" and all(k in self.admin() for k in keys)):
            return emit("> REFUSE %s %s" % (me, n))
        if n in self.lifted:
            return emit("> REFUSE %s %s" % (me, n))
        if target not in members:
            return emit("> REFUSE %s %s" % (me, n))
        if target in self.heldout and self.m != "notice-against-a-kept-removal":
            return emit("> REFUSE %s %s" % (me, n))     # 4.2, 4.3 (draft 50): removed for every rule
        if members[target] in TWO_TO_SUSPEND and len(keys) < 2 and self.m != "one-token-suspends-a-hub":
            return emit("> REFUSE %s %s" % (me, n))
        if target in self.suspended() and self.m != "second-notice-for-one-machine":
            return emit("> REFUSE %s %s" % (me, n))
        over = [k for k in keys if self.count(k) >= BYKEY]
        if over and self.m != "limit-by-key-ignored":
            self.lossy = True
            if self.m != "limit-with-no-alarm":
                for k in over:
                    emit("> ALARM %s %s" % (me, k))
            return emit("> REFUSE %s %s" % (me, n))
        self.inforce.add(n)
        self.ever.add(n)
        self.kept.pop(n, None)
        emit("> ACT %s %s" % (me, n))
        if self.m != "notice-not-passed-on":
            emit("> PASSON %s %s" % (me, n))
        if self.m != "pass-outlives-a-suspension":
            self.end_passes(target, emit)

    def step(self, ev):
        W, me, lines = self.w, self.name, []
        emit = lines.append
        k = ev[0]
        held_before = bool(self.own)
        if k == "GIVE":
            x, via = ev[1], ev[2]
            emit("GIVE %s %s %s" % (me, x, via))
            if x in W.notices:
                self.given_n.add(x)
                if x in self.inforce:
                    emit("> REFUSE %s %s" % (me, x))
                else:
                    self.notice(x, via, emit)
            elif x in W.removes or x in W.lifts or x in W.adds or x in W.rekeys:
                self.entry(x, emit)
            elif x in W.roots:
                self.reroot(x, emit)
            elif x in W.passes and via == "file" and (W.passes[x][1] == me or self.m == "file-pass-of-another-holder"):
                self.a_hold(x, emit)
            elif x in W.passes:
                self.a_pass(x, via, emit)
        elif k == "TICK":
            emit("TICK %s" % me)
            for n in sorted(self.kept):
                self.kept[n][0] += 1
                if self.kept[n][0] >= KEEP_TICKS and self.m != "kept-for-ever":
                    del self.kept[n]
                    self.soft = True
                    emit("> DROPKEPT %s %s" % (me, n))
            for p in sorted(self.live):
                self.live[p] -= 1
                if self.live[p] <= 0 and self.m != "pass-for-ever":
                    del self.live[p]
                    emit("> PASSEND %s %s" % (me, p))
            self.up = (self.up + 1) % SAVE_TICKS
            for p in sorted(self.own):          # 10: "until dur seconds of its own continuous clock have run since it took the file"
                self.own[p] = min(self.own[p] + 1, W.passes[p][4])
                self.true[p] = min(self.true[p] + 1, W.passes[p][4] + 1)
                self.low[p] = min(self.low[p] + 1, W.passes[p][4])
                self.high[p] = min(self.high[p] + 1, W.passes[p][4])
                if self.own[p] >= W.passes[p][4] and self.m != "holder-keeps-past-its-time":
                    if self.low[p] < W.passes[p][4]:
                        self.marks.add("deleted before the minute's count")
                    self.drop(p)
                    emit("> UNHELD %s %s" % (me, p))
            if self.up == 0:
                self.lowsaved = dict(self.low)
            # 10: "and again every 60 seconds", on the machine's running minute.
            if self.m == "holder-saves-on-the-pass-own-minute":
                self.saved.update({p: t for p, t in self.own.items() if t % SAVE_TICKS == 0})
            elif self.up == 0 and self.m != "holder-never-saves-its-time":
                self.saved = dict(self.own)
            if self.saves == "ticks":
                self.saved = dict(self.own)
        elif k == "SESSION":
            x = ev[1]
            emit("SESSION %s %s" % (me, x))
            gone = (W.universe() - set(self.members())) | self.suspended() | self.heldout
            for p in sorted(set(self.own) | self.filed):    # 10: "on each new session with a target for as long as it holds the pass"
                if (x in W.passes[p][3] or self.m == "holder-presents-to-anyone") and x not in gone and self.m != "holder-does-not-present":
                    emit("> PRESENT %s %s %s" % (me, p, x))
        elif k == "RESTART":
            emit("RESTART %s" % me)
            if self.m != "pass-outlives-a-restart":
                self.end_passes(None, emit)
            if self.m != "kept-notices-survive-a-restart":
                self.kept = {}                  # 7 (draft 40): kept notices are in memory only
            if self.m == "pass-ids-lost-at-a-restart":
                self.plist = []
            # 10, "A restart keeps it, and never lengthens it" (draft 109): "At a start it
            # counts 60 seconds against every pass it holds ... adds 60 to the saved time of
            # each pass, saves the sum, and deletes a pass whose time has then run."
            count = {"holder-start-counts-nothing": 0, "holder-start-counts-half": START_CHARGE // 2,
                     "holder-start-counts-double": 2 * START_CHARGE}.get(self.m, START_CHARGE)
            for p in self.own:
                self.low[p] = min(self.lowsaved[p] + START_CHARGE, W.passes[p][4])
                self.high[p] = min(self.high[p] + START_CHARGE, W.passes[p][4])
            self.lowsaved = dict(self.low)
            for p in sorted(self.own):
                if self.m == "holder-loses-its-pass-at-a-restart":
                    self.drop(p)
                    emit("> UNHELD %s %s" % (me, p))
                    continue
                if self.m != "holder-restart-keeps-what-ran":
                    self.own[p] = min(self.saved[p] + count, W.passes[p][4])
                if self.own[p] >= W.passes[p][4] and self.m != "holder-keeps-a-pass-its-start-used-up":
                    if self.low[p] < W.passes[p][4]:
                        self.marks.add("deleted before the minute's count")
                    self.drop(p)
                    self.marks.add("a start used a pass up")
                    emit("> UNHELD %s %s" % (me, p))
                elif self.own[p] > self.true[p]:
                    self.marks.add("a start shortened a hold")
            if self.m != "holder-start-sum-not-saved":
                self.saved = dict(self.own)
            self.up = 0
        elif k == "FREEZE":
            emit("FREEZE %s" % me)
            self.frozen = True
        elif k == "HELD":
            emit("HELD %s %s" % (me, ev[1]))
            self.held.add(ev[1])
        elif k == "DOOR":
            x = ev[1]
            emit("DOOR %s %s" % (me, x))
            against = [n for n in sorted(self.inforce) if self.tgt(n) == x]
            if not self.hub and self.m != "door-at-a-member":
                emit("> REFUSE %s %s" % (me, x))
            elif self.m == "door-open-to-the-removed" and x not in self.members():
                emit("> DOORSEND %s %s - %s" % (me, x, ",".join(sorted(self.held)) or "-"))
            elif against and x in self.members():
                held = () if self.m == "door-hides-what-is-held" else sorted(self.held)
                emit("> DOORSEND %s %s %s %s" % (me, x, against[0], ",".join(held) or "-"))
            else:
                emit("> REFUSE %s %s" % (me, x))
        elif k == "VETOAT":
            x, v = ev[1], ev[2]
            emit("VETOAT %s %s %s" % (me, x, v))
            if x in self.suspended() and x in self.members() and self.hub and self.m != "door-drops-the-veto":
                emit("> RELAY %s %s" % (me, v))
            else:
                emit("> REFUSE %s %s" % (me, v))
        elif k == "APPROVE":
            r = W.roots[ev[1]]
            emit("APPROVE %s %s" % (me, ev[1]))
            if self.lifted - set(r["lifted"]) and self.m != "approver-signs-a-missing-lift":
                emit("> DECLINE %s %s" % (me, ev[1]))
            else:
                emit("> SIGN %s %s" % (me, ev[1]))
        # A machine that writes its whole state when its state changes saves the time of the
        # passes it holds with it: in every step in which it did something (a line other than
        # a refusal, or a pass presented, which writes nothing).
        if self.saves == "writes" and k != "RESTART" and any(l.startswith("> ") and l.split()[1] not in ("REFUSE", "PRESENT") for l in lines):
            self.saved = dict(self.own)
        out = (W.universe() - set(self.members())) | self.suspended() | self.heldout
        if self.m == "suspended-still-admitted":
            out -= self.suspended()
        if self.m == "lift-does-not-readmit":
            self.stuck = getattr(self, "stuck", set()) | self.suspended()
            out |= self.stuck & set(self.members())
        emit("> OUT %s %s" % (me, ",".join(sorted(out)) or "-"))
        if held_before or self.own:
            # 10, "The holder's own side is open while it holds the pass": to each target the
            # pass names; a target that is out is out, pass or no pass (C6).
            gone = (W.universe() - set(self.members())) | self.suspended() | self.heldout
            to = {t for p in self.own for t in W.passes[p][3]}
            if self.m == "holder-side-open-to-all" and self.own:
                to = set(self.members()) - {me}
            if self.m != "holder-side-open-to-the-suspended":
                to -= gone
            if self.m == "holder-side-not-opened":
                to = set()
            emit("> OPENTO %s %s" % (me, ",".join(sorted(to)) or "-"))
        return lines

    def keep_entry(self, e, pv, emit):
        """4.1, 4.2: an entry that is valid at its parent on this machine's chain, and is
        not the next after its head (or the machine is frozen), is KEPT. A second body for
        a position freezes the machine. Whoever a kept entry removes, or whose key it
        replaces, is out from now and for good; a pass that machine holds ends (10)."""
        W, me = self.w, self.name
        if not (pv == self.base or pv in self.chain):
            return emit("> REFUSE %s %s" % (me, e))
        r = W.roots[self.base]
        ms = {p: role for p, role in r["members"].items() if p not in r["removed"]}
        for x in ([] if pv == self.base else self.chain[:self.chain.index(pv) + 1]):
            W.apply(ms, x)
        admin, gone = r["admin"], None
        if e in W.removes:
            _, target, keys = W.removes[e]
            ok = target in ms and are_tokens(keys, admin) and len(keys) == (2 if ms[target] in TWO_TO_REMOVE else r["D"])
            gone = target
        elif e in W.adds:
            _, new, role, keys = W.adds[e]
            ok = new not in ms and new not in self.gone and are_tokens(keys, admin) and len(keys) == r["R"]
        elif e in W.rekeys:
            _, old, new, keys = W.rekeys[e]
            ok = old in ms and are_tokens(keys, admin) and len(keys) == 2
            gone = old
        else:
            _, ids, keys = W.lifts[e]
            ok = are_tokens(keys, admin) and len(keys) == 2
        if not ok:
            return emit("> REFUSE %s %s" % (me, e))
        self.keptent.add(e)
        emit("> KEPT %s %s" % (me, e))
        if not self.frozen:
            self.frozen = True
            emit("> FREEZE %s %s" % (me, pv))
        if gone is not None and self.m != "kept-removal-ignored":
            self.heldout.add(gone)
            if self.m != "notice-outlives-a-kept-removal":      # section 7: "the machine is removed: the notice ends" (draft 50)
                for n in [n for n in sorted(self.inforce) if self.tgt(n) == gone]:
                    self.inforce.discard(n)
                    emit("> END %s %s" % (me, n))
            if self.m != "pass-outlives-a-kept-removal":
                self.end_passes(gone, emit)

    def entry(self, e, emit):
        W, me = self.w, self.name
        if e in self.chain or e in self.keptent:
            return emit("> REFUSE %s %s" % (me, e))
        pv = W.prev_of(e)
        beside = (pv == self.base or pv in self.chain) and pv != self.head()
        if (self.frozen and self.m != "frozen-accepts-entries") or beside:
            if self.m == "frozen-refuses-valid-entries":
                return emit("> REFUSE %s %s" % (me, e))
            return self.keep_entry(e, pv, emit)
        members, r = self.members(), W.roots[self.base]
        if e in W.removes:
            prev, target, keys = W.removes[e]
            if prev != self.head() or target not in members or not are_tokens(keys, self.admin()):
                return emit("> REFUSE %s %s" % (me, e))
            role = None if self.m == "role-from-the-new-state" else members[target]
            need = 2 if role in TWO_TO_REMOVE else r["D"]
            ok = len(keys) == need
            if self.m == "remove-need-ignored" and role not in TWO_TO_REMOVE:
                ok = len(keys) == 1
            if self.m == "two-on-an-ordinary-removal" and role not in TWO_TO_REMOVE:
                ok = len(keys) >= need
            if not ok:
                return emit("> REFUSE %s %s" % (me, e))
            self.chain.append(e)
            self.gone.add(target)
            emit("> ACCEPT %s %s" % (me, e))
            if self.m != "removed-keeps-its-notice":
                for n in [n for n in sorted(self.inforce) if self.tgt(n) == target]:
                    self.inforce.discard(n)
                    emit("> END %s %s" % (me, n))
            if self.m != "pass-outlives-a-removal":
                self.end_passes(target, emit)
        elif e in W.adds:
            prev, new, role, keys = W.adds[e]
            need = 1 if self.m == "one-token-adds" else r["R"]
            if prev != self.head() or new in members or new in self.gone or not are_tokens(keys, self.admin()) or len(keys) != need:
                return emit("> REFUSE %s %s" % (me, e))
            self.chain.append(e)
            emit("> ACCEPT %s %s" % (me, e))
        elif e in W.rekeys:
            prev, old, new, keys = W.rekeys[e]
            if prev != self.head() or old not in members or not are_tokens(keys, self.admin()):
                return emit("> REFUSE %s %s" % (me, e))
            need = 2                            # two tokens, whatever routine_need is (draft 32)
            if self.m == "one-token-rekeys-a-member" and members[old] not in TWO_TO_REMOVE:
                need = r["R"]                   # draft 31's rule
            if self.m == "one-token-rekeys-an-admin" and members[old] in TWO_TO_REMOVE:
                need = 1
            if len(keys) != need:
                return emit("> REFUSE %s %s" % (me, e))
            self.chain.append(e)
            self.gone.add(old)
            emit("> ACCEPT %s %s" % (me, e))
            for n in [n for n in sorted(self.inforce) if self.tgt(n) == old]:
                if self.m == "rekey-carries-a-suspension-over":
                    self.moved[n] = new         # draft 31's rule: it depends on which arrives first
                else:
                    self.inforce.discard(n)     # the notice ends with the old peer_id, as at a removal
                    emit("> END %s %s" % (me, n))
            self.end_passes(old, emit)
        else:
            prev, ids, keys = W.lifts[e]
            need = r["R"] if self.m == "one-token-lifts" else 2     # two, always (draft 27)
            if prev != self.head() or not are_tokens(keys, self.admin()) or len(keys) != need:
                return emit("> REFUSE %s %s" % (me, e))
            self.chain.append(e)
            self.lifted |= set(ids)
            emit("> ACCEPT %s %s" % (me, e))
            if self.m != "lifted-notice-stays":
                for n in [n for n in sorted(self.inforce) if n in ids]:
                    self.inforce.discard(n)
                    emit("> END %s %s" % (me, n))

    def reroot(self, x, emit):
        W, me = self.w, self.name
        r = W.roots[x]
        if x == self.base or not are_tokens(r["by"], self.admin()) or len(r["by"]) != 2 \
                or not (W.above(x, self.base) and (r["epoch"] > W.epoch(self.base) or self.m != "equal-epoch-reroot-refused")):
            return emit("> REFUSE %s %s" % (me, x))
        self.prev = self.base
        self.base, self.chain = x, []
        self.keptent = set()
        if self.m != "freeze-outlives-a-reroot":
            self.frozen = False                 # a re-root ends the freeze (4.3)
        old = W.second(x, self.prev)
        self.gone |= set(r["removed"])
        if self.m == "lift-forgotten-at-a-reroot":
            self.lifted = set(r["lifted"])
        else:
            self.lifted |= set(r["lifted"])
        self.plist = []
        emit("> APPLY %s %s" % (me, x))
        members = self.members()
        for n in sorted(self.inforce):
            target, ep, keys = W.notices[n]
            target = self.tgt(n)
            ends = target not in members or n in self.lifted
            good = (old,) if self.m == "tie-ends-the-own-epoch-notice" else (r["epoch"], old)
            if ep not in good and self.m != "old-epoch-notices-stay":
                ends = True
            if not all(k in r["admin"] for k in keys) and self.m != "dropped-keys-notices-stay":
                ends = True
            if ends:
                self.inforce.discard(n)
                emit("> END %s %s" % (me, n))
        if self.m != "passes-outlive-a-reroot":
            self.end_passes(None, emit)
        if self.m != "holder-keeps-past-a-reroot":          # 10: "or it accepts a re-root (step 6 then refuses the pass everywhere)"
            for p in sorted(self.own):
                self.drop(p)
                emit("> UNHELD %s %s" % (me, p))
        if self.m != "kept-forgotten-at-reroot":
            for n in sorted(self.kept):
                # 7: "runs the whole list above on each kept notice against its new working
                # state": the list takes the re-root's own epoch or the base_epoch it names.
                good = (r["epoch"],) if self.m == "kept-base-epoch-dropped-at-a-reroot" else (r["epoch"], old)
                if W.notices[n][1] in good:
                    quiet = []
                    self.notice(n, self.kept[n][1], quiet.append, released=True)
                    for line in quiet:
                        if not line.startswith("> REFUSE"):
                            emit(line)
                    if n in self.kept and W.notices[n][1] <= r["epoch"]:
                        del self.kept[n]
                        emit("> DROPKEPT %s %s" % (me, n))
        for n in sorted(self.kept):
            if W.notices[n][1] < r["epoch"]:
                del self.kept[n]
                emit("> DROPKEPT %s %s" % (me, n))

    def a_pass(self, p, via, emit):
        W, me = self.w, self.name
        ep, holder, keys, targets, dur = W.passes[p]
        m = self.m
        ok = (via == holder or m == "pass-from-anyone") \
            and ((are_tokens(keys, self.admin()) and len(keys) == 2) or (m == "pass-with-one-token" and are_tokens(keys, self.admin()))) \
            and holder in self.members() and holder not in self.heldout and (holder not in self.suspended() or m == "pass-beats-a-suspension") \
            and (me in targets or m == "pass-not-for-me") \
            and (ep == W.epoch(self.base) or (m == "pass-of-an-old-epoch" and ep < W.epoch(self.base)))
        if ok and p in self.plist and m != "pass-twice":
            ok = False
        if ok and p not in self.plist and len(self.plist) >= PASSLIST:
            if m == "pass-list-forgets":
                self.plist.pop(0)
            else:
                ok = False
        if not ok or p in self.live:
            return emit("> REFUSE %s %s" % (me, p))
        if p not in self.plist:
            self.plist.append(p)
        self.live[p] = dur
        emit("> PASSED %s %s" % (me, p))

    def a_hold(self, p, emit):
        """10, "The holder's side" (draft 108): a pass in a file, at the machine it names as
        holder. It judges the file as a target judges the frame, by every step that does not
        need it to be a target: here step 8 on its own list (and the limit of passes held,
        judged with it), step 3, step 4 read for itself, step 6. Steps 2 and 7 are not modelled."""
        W, me, m = self.w, self.name, self.m
        ep, holder, keys, targets, dur = W.passes[p]
        if m == "holder-presents-a-refused-pass":
            self.filed.add(p)
        ok = (holder == me or m == "file-pass-of-another-holder") \
            and (p not in self.plist or m == "holder-takes-twice") \
            and (p in self.plist or len(self.plist) < PASSLIST or m == "holder-ignores-the-id-list-limit") \
            and (len(self.own) < HELDMAX or m == "holder-holds-without-limit") \
            and ((are_tokens(keys, self.admin()) and len(keys) == 2) or (m == "holder-takes-one-token" and are_tokens(keys, self.admin()))) \
            and me in self.members() and me not in self.heldout and (me not in self.suspended() or m == "holder-takes-while-suspended") \
            and (ep == W.epoch(self.base) or (m == "holder-takes-an-old-epoch" and ep < W.epoch(self.base))) \
            and m != "holder-refuses-its-file"
        if not ok or p in self.own:
            return emit("> REFUSE %s %s" % (me, p))
        if p not in self.plist and m != "holder-forgets-the-id":
            self.plist.append(p)
        self.own[p] = self.saved[p] = self.true[p] = 0      # 10: saved "when it takes the file"
        self.low[p] = self.lowsaved[p] = self.high[p] = 0
        emit("> TAKEN %s %s" % (me, p))

    def drop(self, p):
        """The holder deletes a pass: from its memory and its disk."""
        for held in (self.own, self.saved, self.true, self.low, self.lowsaved, self.high):
            held.pop(p, None)

    def canon(self):
        return (self.base, self.prev, tuple(self.chain), self.frozen, tuple(sorted(self.given_n)), self.lossy, self.soft, tuple(sorted(self.inforce)),
                tuple(sorted((k, tuple(v)) for k, v in self.kept.items())), tuple(sorted(self.live.items())),
                tuple(self.plist), tuple(sorted(self.lifted)), tuple(sorted(self.gone)), tuple(sorted(self.held)),
                tuple(sorted(self.moved.items())), tuple(sorted(self.ever)), tuple(sorted(self.keptent)), tuple(sorted(self.heldout)),
                tuple(sorted(getattr(self, "stuck", ()))), tuple(sorted(self.own.items())), tuple(sorted(self.filed)),
                tuple(sorted(self.saved.items())), tuple(sorted(self.true.items())), tuple(sorted(self.marks)),
                # The running minute matters only where the machine can hold a pass.
                self.up if any(v[1] == self.name for v in self.w.passes.values()) else 0,
                # The two counts beside its own: only for a machine that saves more often
                # than on its minute (K21, K22), whose goals ask about them. K20's states
                # are the ones they were.
                () if self.saves == "minute" else (tuple(sorted(self.low.items())), tuple(sorted(self.lowsaved.items())), tuple(sorted(self.high.items()))))


# ----------------------------------------------------------------------------------------
# The configurations
# ----------------------------------------------------------------------------------------
PEERS = "m1=member,m2=member,m3=member,a1=admin,h1=hub,s1=signer"
E0 = "ROOT e0 0 - t1,t2,t3,rk %s - - 1 2 -" % PEERS


class Config:
    def __init__(self, name, defs, give, vias=("s1",), extra=(), machine="M"):
        self.name, self.defs, self.give, self.vias, self.extra, self.machine = name, defs, give, vias, extra, machine
        self.ticks, self.restarts, self.freeze = False, False, False
        self.idle = False                       # a TICK with nothing to time is an event too (the running minute moves)
        self.saves = "minute"                   # when the machine saves the time of a pass it holds (Machine.saves)


C1 = Config("K1: what one token does (D = 1, R = 2): suspensions and removals by role",
            [E0, "NOTICE nm m1 0 t3", "NOTICE na a1 0 t3", "NOTICE nh h1 0 t3", "NOTICE nh2 h1 0 t1,t3", "NOTICE ns s1 0 t3",
             "NOTICE nrk m2 0 rk", "NOTICE nq m2 0 tq",
             "REMOVE rm e0 m1 t3", "REMOVE ra e0 a1 t3", "REMOVE rh e0 h1 t3", "REMOVE ra2 e0 a1 t1,t2", "REMOVE rm2 e0 m2 t1,t2"],
            ["nm", "na", "nh", "nh2", "ns", "nrk", "nq", "rm", "ra", "rh", "ra2", "rm2"])
C2 = Config("K2: remove_need 2: one token suspends and can't remove; a reinstate needs two",
            ["ROOT e0 0 - t1,t2,t3 %s - - 2 2 -" % PEERS, "NOTICE nm m1 0 t3", "REMOVE rm e0 m1 t3", "REMOVE rm2 e0 m1 t1,t3",
             "LIFT l1 e0 nm t1", "LIFT l2 e0 nm t1,t2", "REMOVE rm3 l2 m1 t1,t2"],
            ["nm", "rm", "rm2", "l1", "l2", "rm3"])
C3 = Config("K3: the limit of notices in force by one key (scaled to 2), the alarm, a lift frees a place",
            [E0, "NOTICE n1 m1 0 t3", "NOTICE n2 m2 0 t3", "NOTICE n3 m3 0 t3", "NOTICE n4 m3 0 t1", "NOTICE n5 a1 0 t1,t3",
             "NOTICE n1b m1 0 t2", "LIFT l1 e0 n1 t1,t2"],
            ["n1", "n2", "n3", "n4", "n5", "n1b", "l1"])
R1 = "ROOT r1 5 e0 t1,t2 %s - - 1 2 t1,t2" % PEERS
R2 = "ROOT r2 9 r1 t1,t2 %s - - 1 2 t1,t2" % PEERS
C4 = Config("K4: epochs: a re-root that drops a token, a second re-root, notices and passes stamped 0, 3, 5 and 7",
            [E0, R1, R2, "NOTICE a m1 0 t3", "NOTICE b m2 0 t1", "NOTICE c m3 5 t1", "NOTICE d m3 7 t1", "NOTICE e m1 3 t1",
             "PASS p0 0 m3 t1,t2 M 2", "PASS p5 5 m3 t1,t2 M 2"],
            ["r1", "r2", "a", "b", "c", "d", "e", ("p0", "m3"), ("p5", "m3")])
C4.ticks = True
C4_EPOCH = {"b": 0, "c": 5}
C5 = Config("K5: a lift lasts: a re-root that leaves the lift out, one that carries it, a machine that skipped the lift; the approver device",
            [E0, "NOTICE n1 m1 0 t3", "LIFT l1 e0 n1 t1,t2",
             "ROOT rbad 5 e0 t1,t2,t3 %s - - 1 2 t1,t2" % PEERS, "ROOT rgood 6 e0 t1,t2,t3 %s - n1 1 2 t1,t2" % PEERS],
            ["n1", "l1", "rbad", "rgood"], extra=(("APPROVE", "rbad"), ("APPROVE", "rgood")))
C6 = Config("K6: passes: two tokens, the holder, the targets, the list of ids (scaled to 2), a suspension, a removal, a restart, a re-root",
            [E0, R1, "PASS p1 0 m1 t1,t2 M 2", "PASS p2 0 m1 t1 M 2", "PASS p3 0 m1 t1,t2 X 2", "PASS p4 0 m2 t1,t2 M,X 2",
             "PASS p5 0 m3 t1,t2 M 2", "NOTICE nm m1 0 t3", "REMOVE rm e0 m1 t3"],
            [("p1", "m1"), ("p1", "m2"), ("p2", "m1"), ("p3", "m1"), ("p4", "m2"), ("p5", "m3"), "nm", "rm", "r1"])
C6.ticks, C6.restarts = True, True
C7 = Config("K7: the door at a hub: a suspended approver's machine, a removed machine, a machine that is neither",
            [E0, "NOTICE na a1 0 t3", "NOTICE nm m2 0 t3", "REMOVE rx e0 m2 t3"],
            ["na", "nm", "rx"], machine="H",
            extra=(("HELD", "hr1"), ("DOOR", "a1"), ("DOOR", "m2"), ("DOOR", "m3"), ("VETOAT", "a1", "v1"), ("VETOAT", "m2", "v1"), ("VETOAT", "m3", "v1")))
C8 = Config("K8: a frozen machine: suspensions apply, entries wait; by a session and from a file",
            [E0, "NOTICE nm m1 0 t3", "REMOVE rm e0 m2 t3", "LIFT l1 e0 nm t1,t2"], ["nm", "rm", "l1"], vias=("s1", "file"))
C8.freeze = True
C9 = Config("K9: kept notices: the limit per session (scaled to 1) and in all (scaled to 2); one from a file",
            [E0, R1, "NOTICE d1 m1 5 t1", "NOTICE d2 m2 5 t1", "NOTICE d3 m3 5 t2", "NOTICE d4 a1 5 t3"],
            ["d1", "d2", "d3", "d4", "r1"], vias=("sa", "sb", "file"))
C9.ticks = True
C18 = Config("K18: a kept notice, a restart, and the re-root it was kept for (draft 40: kept notices are in memory only)",
             [E0, R1, "NOTICE d1 m1 5 t1"], ["d1", "r1"])
C18.restarts = True
C11 = Config("K11: routine_need 1: one token still can't lift a suspension; two can",
             ["ROOT e0 0 - t1,t2,t3 %s - - 1 1 -" % PEERS, "NOTICE nm m1 0 t1", "LIFT l1 e0 nm t3", "LIFT l2 e0 nm t1,t2"],
             ["nm", "l1", "l2"])
C10 = Config("K10: two tokens only (the stalemate's network): the honest token's notice is acted on",
             ["ROOT e0 0 - t1,t2 %s - - 1 2 -" % PEERS, "NOTICE nm m1 0 t1", "NOTICE na a1 0 t2", "NOTICE nh h1 0 t1"],
             ["nm", "na", "nh"])
C12 = Config("K12: adds and key replacements (changes 0x01 and 0x04), routine_need 2: one token gives nothing; an admin's key takes two",
             [E0, "ADD a1x e0 m9 member t3", "ADD a2x e0 m9 member t1,t2", "REKEY k1 e0 m1 m1b t3", "REKEY k2 e0 a1 a1b t3", "REKEY k3 e0 a1 a1b t1,t2",
              "REKEY k4 a2x m1 m1b t1,t3", "NOTICE nm m1 0 t3", "NOTICE nm1b m1b 0 t3"],
             ["a1x", "a2x", "k1", "k2", "k3", "k4", "nm", "nm1b"])
C13 = Config("K13: routine_need 1 (C18f): one token adds a machine; a device key takes two tokens all the same; a suspended machine and its key replacement in both orders",
             ["ROOT e0 0 - t1,t2,t3 %s - - 1 1 -" % PEERS, "ADD a1x e0 m9 member t3", "REKEY k1 a1x m1 m1b t3", "REKEY k1b a1x m1 m1b t1,t2", "REKEY k2 a1x a1 a1b t3", "REKEY k3 a1x a1 a1b t1,t2", "NOTICE nm m1 0 t1"],
             ["a1x", "k1", "k1b", "k2", "k3", "nm"])
C14 = Config("K14: a member's machine (no hub) and a suspended machine at its door",
             [E0, "NOTICE nm m1 0 t3"], ["nm"], extra=(("DOOR", "m1"), ("VETOAT", "m1", "v1")))
# Two re-roots with ONE epoch (the tie rule of 4.3 allows them; which one a machine ends on
# is KB's). A notice or a pass stamped with that epoch is good on either side if its keys are.
C15 = Config("K15: two re-roots from one base at one epoch, one keeping t1 and t2, the other t1 and t3; notices and a pass stamped with it",
             [E0, "ROOT ra 5 e0 t1,t2 %s - - 1 2 t1,t2" % PEERS, "ROOT rb 5 e0 t1,t3 %s - - 1 2 t1,t3" % PEERS,
              "NOTICE n1 m1 5 t1", "NOTICE n2 m2 5 t2", "PASS p1 5 m3 t1,t2 M 2"],
             ["ra", "rb", "n1", "n2", ("p1", "m3")])
C16 = Config("K16: two re-roots at one epoch that keep the same tokens (the tie: the higher id is above); a notice stamped with that epoch",
             [E0, "ROOT ra 5 e0 t1,t2 %s - - 1 2 t1,t2" % PEERS, "ROOT rb 5 e0 t1,t2 %s - - 1 2 t1,t2" % PEERS, "NOTICE n1 m1 5 t1", "NOTICE n0 m2 0 t1"],
             ["ra", "rb", "n1", "n0"])
# The audit of 2026-11-26: what a machine does with a valid entry that is not the next after
# its head. `ad` and `rm` are two bodies on e0: whichever comes second is KEPT and freezes
# the machine; if it is the removal, m1 is out from then and m1's pass ends; the re-root ends
# the freeze, m1 stays out, and an entry on the re-root is accepted again.
C17 = Config("K17: a second body for a position is kept and freezes; its removal's target is out and its pass ends; a re-root ends the freeze",
             [E0, R1, "ADD ad e0 m9 member t1,t2", "REMOVE rm e0 m1 t3", "PASS p1 0 m1 t1,t2 M 2", "ADD a2 r1 m8 member t1,t2"],
             ["ad", "rm", ("p1", "m1"), "r1", "a2"])
# The round-2 audit: a peer that only a KEPT entry removes is no member of the working
# state (4.2), so a new notice against it is refused (section 7) and takes no place; a
# frozen machine still acts on a notice against anyone else; and after a re-root that lists
# the peer again it is still removed for every rule (4.3, draft 50).
C19 = Config("K19: a notice against a peer that only a kept entry removes is refused, frozen and after the re-root; one against another member is acted on",
             [E0, R1, "ADD ad e0 m9 member t1,t2", "REMOVE rm e0 m1 t3", "NOTICE nk m1 0 t1", "NOTICE no m2 0 t1", "NOTICE nr m1 5 t1"],
             ["ad", "rm", "nk", "no", "r1", "nr"])
# Draft 108, section 10, "The holder's side". The machine under test is m3, a member, and
# the holder of p1 to p5. HELDMAX is 1 and PASSLIST 2, so the two limits are told apart: a
# second file while one is held is refused for the first, a third id for the second. p2 has
# one approval; p5 is of the re-root's epoch; p6 names another holder; `nme` suspends m3
# itself (step 4, read for itself), `nm` suspends the target m1, `rm` removes the target m2;
# r1 drops every pass held and empties the list; a1 is a peer no pass names.
# Draft 109, "A restart keeps it, and never lengthens it": p1 lasts 5 ticks, so that a start
# (which counts 2) can leave it held, a second can too, and a third uses it up; a TICK is an
# event with nothing to time as well, so that a pass is taken at either half of the
# machine's running minute.
C20 = Config("K20: the holder's side of a pass (drafts 108, 109): a file at its holder judged by steps 8, 3, 4 and 6; its own side open to the targets; one held at once and two ids (scaled); its time, saved on the running minute; a start counted against it; a re-root; presenting",
             [E0, R1, "PASS p1 0 m3 t1,t2 m1,m2 5", "PASS p2 0 m3 t1 m1 2", "PASS p3 0 m3 t1,t2 m2 1", "PASS p4 0 m3 t1,t2 m1 1",
              "PASS p5 5 m3 t1,t2 m1 2", "PASS p6 0 m2 t1,t2 m1 2", "NOTICE nme m3 0 t3", "NOTICE nm m1 0 t3", "REMOVE rm e0 m2 t3"],
             [("p1", "file"), ("p2", "file"), ("p3", "file"), ("p4", "file"), ("p5", "file"), ("p6", "file"), "nme", "nm", "rm", "r1"],
             machine="m3", extra=(("SESSION", "m1"), ("SESSION", "m2"), ("SESSION", "a1")))
C20.ticks, C20.restarts, C20.idle = True, True, True
# The same world with a machine that saves a held pass's time more often than the rule asks,
# which the rule allows ("it saves every pass it holds at each whole minute": at the least).
# K21 saves it also in every step in which its state changes; K22 at every tick, the most
# there is. The monitor cannot see a save: both must pass it, as K20's machine does.
C21 = Config("K21: K20's world, and the holder saves a pass's time with every write of its state too", C20.defs, C20.give, machine="m3", extra=C20.extra)
C21.ticks, C21.restarts, C21.idle, C21.saves = True, True, True, "writes"
C22 = Config("K22: K20's world, and the holder saves a pass's time at every tick", C20.defs, C20.give, machine="m3", extra=C20.extra)
C22.ticks, C22.restarts, C22.idle, C22.saves = True, True, True, "ticks"
CONFIGS = [C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22]


def start(cfg, mutation=None):
    hub = cfg.machine == "H"
    mon, lines = Monitor(), list(cfg.defs) + ["MACHINE %s e0%s" % (cfg.machine, " hub" if hub else "")]
    w = World()
    for line in lines:
        assert not mon.feed(line), line
        a = line.split()
        w.define(a[0], a[1:])
    return Machine(cfg.machine, w, "e0", mutation, hub, cfg.saves), mon, lines


def events(cfg, mach):
    evs = []
    for g in cfg.give:
        if isinstance(g, tuple):
            evs.append(("GIVE", g[0], g[1]))
        else:
            evs += [("GIVE", g, via) for via in cfg.vias]
    if cfg.ticks and (mach.kept or mach.live or mach.own or cfg.idle):
        evs.append(("TICK",))
    if cfg.restarts and (mach.live or mach.kept or mach.own):
        evs.append(("RESTART",))
    if cfg.freeze and not mach.frozen:
        evs.append(("FREEZE",))
    for e in cfg.extra:
        if e[0] == "HELD" and e[1] in mach.held:
            continue
        evs.append(e)
    return evs


def explore(cfg, mutation=None, limit=400000, goal=None, visit=None, judge=True):
    """Breadth first over every order of events. Returns (states, transitions, found)."""
    mach, mon, head = start(cfg, mutation)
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
        for ev in events(cfg, pickle.loads(blob)[0]):
            a, o = pickle.loads(blob)
            lines = a.step(ev)
            transitions += 1
            for n, line in enumerate(lines if judge else ()):
                bad = o.feed(line)
                if bad:
                    return len(parent), transitions, (bad[0], trace(here, lines[:n + 1]))
            bad = o.flush() if judge else []
            if bad:
                return len(parent), transitions, (bad[0], trace(here, lines))
            if goal is not None and goal(a):
                return len(parent), transitions, ("GOAL REACHED", trace(here, lines))
            key = digest(a, o)
            if key not in parent:
                if len(parent) >= limit:
                    return len(parent), transitions, ("STATE LIMIT REACHED: not exhaustive", [])
                parent[key] = (here, ev)
                queue.append((key, pickle.dumps((a, o))))
                if visit is not None:
                    visit(a)
    return len(parent), transitions, None


def two_machines(cfg, mutation=None, closed=True):
    """C14 on what machines HOLD. Machines do not act on each other here, so two machines in
    one world are any two states one machine can reach. Take every pair on the same last
    re-root and the same entries since, with the same carried-removal list (what they accepted or kept that removes
    someone; two machines' lists may differ, C15a, and a re-root does not make them equal), GIVEN THE SAME NOTICES, and compare WHO IS SUSPENDED
    (not which notice ids: a second notice against one machine leaves different ids and the
    same machine out). A notice a machine lost in a way that giving it again repairs (no
    place to keep it, its 600 seconds, it came before its re-root) is no difference: each
    state is first closed under giving every notice it was given once more, as section 7 has
    its peers do. What is left out: a state in which a notice was refused for the 64 by one
    key, the one loss the spec lets stand. A mutation is run with the monitor silent, so
    that its states are reached and this check alone speaks.

    `closed=False` is the check with NO giving again: states that lost a notice to a place
    or to its 600 seconds, or that still keep one, are left out instead. It is run for the
    faults that giving again would hide: a notice a machine itself dropped or ended wrongly
    at a re-root is repaired by the next peer that sends it, and is still a fault.
    Returns the first pair that differs, or None."""
    seen = {}

    def visit(a):
        b = pickle.loads(pickle.dumps(a))
        if not closed and (b.soft or b.kept):
            return
        for _ in range(6 if closed else 0):
            before = b.canon()
            for n in sorted(b.given_n):
                b.step(("GIVE", n, cfg.vias[0]))
            if b.canon() == before:
                break
        if b.lossy:
            return
        key = (b.base, tuple(b.chain), b.frozen, tuple(sorted(b.given_n)), tuple(sorted(b.heldout | b.gone)))
        seen.setdefault(key, {}).setdefault(tuple(sorted(b.suspended())), b.prev)
    explore(cfg, mutation, visit=visit, judge=mutation is None)
    for (base, chain, frozen, given, _heldout), sets in sorted(seen.items(), key=repr):
        if len(sets) > 1:
            return "on %s%s, given %s: %s" % (base, " then " + ",".join(chain) if chain else "", ",".join(given), "; ".join(
                "{%s} suspended at one" % (",".join(k) or "nobody") for k, v in sorted(sets.items(), key=repr)))
    return None


GOALS = [
    # (label, config, goal, expected reachable)
    ("K19: frozen with m1 removed by a kept entry, a notice against m2 is acted on", C19,
     lambda a: a.frozen and "m1" in a.heldout and "no" in a.inforce, True),
    ("K19: a notice against m1 is in force at a machine that keeps the entry removing m1", C19,
     lambda a: "m1" in a.heldout and {"nk", "nr"} & a.inforce, False),
    ("K19: nk was acted on, and ended when the removal was kept", C19,
     lambda a: "m1" in a.heldout and "nk" in a.ever and "nk" not in a.inforce, True),
    ("K1: one token suspends an ordinary member and an admin member", C1, lambda a: {"nm", "na"} <= a.inforce, True),
    ("K1: two tokens suspend a hub", C1, lambda a: "nh2" in a.inforce, True),
    ("K1: one token removes an ordinary member (remove_need 1)", C1, lambda a: "rm" in a.chain, True),
    ("K1: two tokens remove an admin member", C1, lambda a: "ra2" in a.chain, True),
    ("K2: with remove_need 2 the member is suspended by one token, lifted by two, and removed by two", C2,
     lambda a: a.chain == ["l2", "rm3"], True),
    ("K3: after the lift a third notice by the same key is acted on", C3, lambda a: {"n2", "n3"} <= a.inforce, True),
    ("K4: a notice stamped with the base's epoch outlives one re-root (its signer kept)", C4,
     lambda a: a.base == "r1" and "b" in a.inforce, True),
    ("K4: ...and not two", C4, lambda a: a.base == "r2" and "b" in a.inforce, False),
    ("K4: a kept notice is acted on when its re-root is applied", C4, lambda a: a.base == "r1" and "c" in a.inforce, True),
    ("K4 (F2): a machine that kept the notice stamped 5 and skipped to r2, which names base_epoch 5, has it in force", C4,
     lambda a: a.base == "r2" and a.prev == "e0" and "c" in a.inforce and a.given_n == {"c"}, True),
    ("K4: the dropped token's notice in force after the re-root", C4, lambda a: a.base != "e0" and "a" in a.inforce, False),
    ("K4: a notice stamped 7, or 3, ever in force", C4, lambda a: bool({"d", "e"} & a.inforce), False),
    ("K4: a pass stamped 5 honoured after the first re-root", C4, lambda a: a.base == "r1" and "p5" in a.live, True),
    ("K5 (C25a): the lifted notice in force again at a machine that applied the lift", C5,
     lambda a: "l1" in a.lifted_by and "n1" in a.inforce, False),
    ("K5 (C25b, LIMIT): the lifted notice in force at a machine that skipped the lift, under the re-root that leaves it out", C5,
     lambda a: a.base == "rbad" and "n1" in a.inforce, True),
    ("K5: ...and under the re-root that carries it", C5, lambda a: a.base == "rgood" and "n1" in a.inforce, False),
    ("K6: a pass honoured", C6, lambda a: "p1" in a.live, True),
    ("K6: a third pass id accepted before a re-root (the list holds 2)", C6, lambda a: a.base == "e0" and len(a.plist) > 2, False),
    ("K7: the door answers the suspended approver's machine", C7, lambda a: "na" in a.inforce and "hr1" in a.held, True),
    ("K8: a frozen machine has a notice in force", C8, lambda a: a.frozen and "nm" in a.inforce, True),
    ("K9: three notices kept at once (the limit in all is 2)", C9, lambda a: len(a.kept) > 2, False),
    ("K9: two notices kept, one of them from a file", C9, lambda a: len(a.kept) == 2 and "file" in [v for _, v in a.kept.values()], True),
    ("K9: a notice refused for want of a place is acted on when given again after the re-root", C9,
     lambda a: a.base == "r1" and len(a.inforce) >= 3, True),
    ("K11: with routine_need 1 a reinstate by one token is accepted", C11, lambda a: "l1" in a.chain, False),
    ("K11: ...and by two it is", C11, lambda a: "l2" in a.chain, True),
    ("K12 (C8a): with routine_need 2 an add by one token is accepted", C12, lambda a: "a1x" in a.chain, False),
    ("K12: ...and by two it is", C12, lambda a: "a2x" in a.chain, True),
    ("K12 (C20c): an admin member's key replaced with one token", C12, lambda a: "k2" in a.chain, False),
    ("K12: an admin member's key replaced with two; an ordinary member's with two", C12, lambda a: "k3" in a.chain or "k4" in a.chain, True),
    ("K12: after a key replacement the old peer_id is out for good and a notice against the new one is acted on", C12,
     lambda a: "k4" in a.chain and "m1" in a.gone and "nm1b" in a.inforce, True),
    ("K13 (C18f): with routine_need 1 one token adds a machine", C13, lambda a: "a1x" in a.chain, True),
    ("K13: ...and one token replaces an ordinary member's key", C13, lambda a: "k1" in a.chain, False),
    ("K13 (C20c): ...and an admin member's key with one token", C13, lambda a: "k2" in a.chain, False),
    ("K13 (G1): two tokens replace the key of a suspended machine: the notice ends and the machine is admitted under its new peer_id", C13,
     lambda a: "nm" in a.ever and "k1b" in a.chain and "m1b" not in a.suspended() and "m1b" in a.members(), True),
    ("K13 (G1): ...and in the other order (the key first, the notice after): the same", C13,
     lambda a: "k1b" in a.chain and "nm" in a.given_n and "nm" not in a.ever and "m1b" not in a.suspended(), True),
    ("K13 (G1): a machine with that key replaced and that notice given has the new peer_id suspended", C13,
     lambda a: "k1b" in a.chain and "nm" in a.given_n and "m1b" in a.suspended(), False),
    ("K16: the tie: a machine on ra applies rb, of the same epoch and a higher id", C16, lambda a: a.base == "rb" and a.prev == "ra", True),
    ("K16: ...and the other way", C16, lambda a: a.base == "ra" and a.prev == "rb", False),
    ("K16: the notice stamped with that epoch, in force under ra, is still in force after rb", C16,
     lambda a: a.base == "rb" and a.prev == "ra" and "n1" in a.inforce and "n1" in a.ever, True),
    ("K12: with routine_need 2 an ordinary member's key is replaced with one token", C12, lambda a: "k1" in a.chain, False),
    ("K15: the notice by the key both re-roots keep is in force on the side of ra", C15, lambda a: a.base == "ra" and "n1" in a.inforce, True),
    ("K15: ...and on the side of rb", C15, lambda a: a.base == "rb" and "n1" in a.inforce, True),
    ("K15: the notice by t2 is in force on the side that dropped t2", C15, lambda a: a.base == "rb" and "n2" in a.inforce, False),
    ("K15: the pass by t1 and t2 is honoured on the side of ra", C15, lambda a: a.base == "ra" and "p1" in a.live, True),
    ("K15: ...and on the side that dropped t2", C15, lambda a: a.base == "rb" and "p1" in a.live, False),
    ("K15: a machine ends on both (the second of one epoch is applied over the first)", C15, lambda a: a.prev in ("ra", "rb"), False),
    ("K10: in a network of two tokens each token's notice is acted on", C10, lambda a: {"nm", "na"} <= a.inforce, True),
    ("K20: the holder holds a pass", C20, lambda a: "p1" in a.own, True),
    ("K20: the holder holds two passes at once (it may hold 1)", C20, lambda a: len(a.own) > 1, False),
    ("K20: a second pass taken after the first one's time", C20, lambda a: a.base == "e0" and a.plist == ["p1", "p3"] and "p3" in a.own, True),
    ("K20: a third pass id taken before a re-root (the list holds 2)", C20, lambda a: a.base == "e0" and len(a.plist) > 2, False),
    ("K20: the one-approval file held", C20, lambda a: "p2" in a.own, False),
    ("K20: a file that names another holder held", C20, lambda a: "p6" in a.own, False),
    ("K20: a pass held while a notice against the holder itself is in force, taken before the notice", C20, lambda a: "nme" in a.inforce and a.own, True),
    ("K20: a pass of the base's epoch held after the re-root", C20, lambda a: a.base == "r1" and {"p1", "p3", "p4"} & set(a.own), False),
    ("K20: the pass of the re-root's epoch held after the re-root", C20, lambda a: a.base == "r1" and "p5" in a.own, True),
    ("K20: ...and before it", C20, lambda a: a.base == "e0" and "p5" in a.own, False),
    ("K20: a pass still held after a start, its count ahead of the ticks that ran (the start shortened the hold)", C20,
     lambda a: "a start shortened a hold" in a.marks and any(a.own[p] > a.true[p] for p in a.own), True),
    ("K20: two starts with no tick between, both counted against the pass (the sum was saved)", C20,
     lambda a: a.own.get("p1") == 2 * START_CHARGE and a.true.get("p1") == 0, True),
    ("K20: a start uses a pass up (deleted at that start)", C20, lambda a: "a start used a pass up" in a.marks, True),
    ("K20: a pass's count behind the ticks that ran (a restart lengthened the hold)", C20,
     lambda a: any(a.own[p] < a.true[p] for p in a.own), False),
    ("K20: a pass held when its dur ticks have run since it was taken (held past dur by restarts)", C20,
     lambda a: any(a.true[p] >= a.w.passes[p][4] for p in a.own), False),
    ("K21: a pass's count above the count of a machine that saves on the minute alone (a write saved it, then a start)", C21,
     lambda a: any(a.own[p] > a.low[p] for p in a.own), True),
    ("K21: a pass deleted while the minute's count is still below its dur", C21, lambda a: "deleted before the minute's count" in a.marks, True),
    ("K21: a pass's count below the minute's count (held longer than the rule's least saving gives)", C21,
     lambda a: any(a.own[p] < a.low[p] for p in a.own), False),
    ("K21: a pass's count above the count of a machine that saves at every tick", C21, lambda a: any(a.own[p] > a.high[p] for p in a.own), False),
    ("K21: a pass's count below that upper count (a restart some ticks after its last write)", C21, lambda a: any(a.own[p] < a.high[p] for p in a.own), True),
    ("K21: a pass held when its dur ticks have run since it was taken", C21, lambda a: any(a.true[p] >= a.w.passes[p][4] for p in a.own), False),
    ("K22: a pass's count above the minute's count", C22, lambda a: any(a.own[p] > a.low[p] for p in a.own), True),
    ("K22: a pass deleted while the minute's count is still below its dur", C22, lambda a: "deleted before the minute's count" in a.marks, True),
    ("K22: a pass's count is not the upper count (this machine IS the one that saves at every tick)", C22,
     lambda a: any(a.own[p] != a.high[p] for p in a.own), False),
    ("K22: a pass held when its dur ticks have run since it was taken", C22, lambda a: any(a.true[p] >= a.w.passes[p][4] for p in a.own), False),
]


def main(argv):
    import control_trace
    global KEEP_TICKS, KEPT_ALL, KEPT_SESSION, BYKEY, PASSLIST, HELDMAX, SAVE_TICKS, START_CHARGE, ONE_COUNT
    if "--spec-numbers" in argv:
        KEEP_TICKS, KEPT_ALL, KEPT_SESSION, BYKEY, PASSLIST, HELDMAX = 600, 16, 4, 64, 1024, 16
        SAVE_TICKS, START_CHARGE = 60, 60
        argv = [a for a in argv if a != "--spec-numbers"]
        if not argv or argv[0] != "--monitor":
            raise SystemExit("--spec-numbers is for --monitor: the explorations are sized for the scaled numbers")
    if len(argv) >= 2 and argv[0] == "--monitor":
        return control_trace.judge(Monitor, argv[1], "KD")
    if len(argv) >= 2 and argv[0] == "--walks":       # --walks <file> [count] [steps] [seed]
        n = [int(x) for x in argv[2:5]] + [20, 40, 1][len(argv[2:5]):]
        return control_trace.walks(lambda cfg: start(cfg), events, CONFIGS, n[0], n[1], n[2], argv[1])
    ok = True
    print("WORK: %d configurations, %d goals, %d mutations (each tried on the configurations in order, at most 60000 states each; the %d of the holder's side on K20 first, the holder that saves on the minute alone)"
          % (len(CONFIGS), len(GOALS), len(MUTATIONS), len(HOLDER_MUTATIONS)), flush=True)
    for cfg in CONFIGS:
        states, transitions, found = explore(cfg)
        print("config %s\n    states=%d transitions=%d %s" % (cfg.name, states, transitions,
              "VIOLATION: " + found[0] if found else "every property holds on every transition"), flush=True)
        if found:
            ok = False
            for line in found[1][-12:]:
                print("      " + line)
    Machine.lifted_by = property(lambda self: set(self.chain) | ({"l1"} if "n1" in self.lifted and self.base == "e0" else set()))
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
        for cfg in ([C20] + [c for c in CONFIGS if c is not C20] if name in HOLDER_MUTATIONS else CONFIGS):
            _, _, found = explore(cfg, name, limit=60000)
            if found and not found[0].startswith("STATE LIMIT"):
                hit = (cfg.name.split(":")[0], found[0])
                break
        if hit is None:
            ok = False
            print("mutation %-30s NOT CAUGHT" % name, flush=True)
        else:
            print("mutation %-30s caught in %s: %s" % (name, hit[0], hit[1]), flush=True)
    # Draft 108's words as the rule: a start takes the saved time as it stands, in the model
    # AND in the monitor, so every line the monitor derives from the rule agrees with the
    # model. What is left to speak is the hold's own property, judged from TAKEN, TICK and
    # UNHELD alone: it must break, or it says nothing in the runs above.
    charge, START_CHARGE = START_CHARGE, 0
    states, _, found = explore(C20)
    START_CHARGE = charge
    speaks = bool(found) and found[0].startswith("10, a restart never lengthens a hold")
    print("THE RULE BEFORE DRAFT 109 (a start counts nothing against a pass, in the model and in the monitor), K20: %s"
          % ("REACHABLE in %d states: %s" % (states, found[0]) if speaks else "NOT AS EXPECTED: %s" % (found[0] if found else "every property holds")), flush=True)
    for line in (found[1][-10:] if speaks else ()):
        print("      " + line)
    ok = ok and speaks
    # The monitor as it was, with one count (it took the machine's count after a start to be
    # the minute's): it must fault K21's machine, which saves with its writes and so deletes a
    # pass sooner than that count gives, or the second count changes nothing in these runs.
    ONE_COUNT = True
    states, _, found = explore(C21)
    ONE_COUNT = False
    faults = bool(found) and "before its time" in found[0]
    print("THE MONITOR WITH ONE COUNT (as it was before it kept two), K21: %s"
          % ("it faults a machine the rule allows, in %d states: %s" % (states, found[0]) if faults else "NOT AS EXPECTED: %s" % (found[0] if found else "every property holds")), flush=True)
    for line in (found[1][-12:] if faults else ()):
        print("      " + line)
    ok = ok and faults
    # H1: TWO MACHINES. Machines do not act on each other here, so two machines in one world
    # are any two states one machine can reach. Take every pair on the same last re-root, r2,
    # and ask each the same question: is this notice's EPOCH good? (C14a, C14c.)
    global READING
    for reading, want in (("history", True), ("entry", False)):
        READING = reading
        seen = {}
        explore(C4, visit=lambda a: seen.setdefault((a.base, a.prev), a.w) if a.base == "r2" else None)
        split = []
        for nid in ("b", "c"):
            ep = World.epoch  # noqa
            verdicts = {prev: w.real(w.notices[nid][1], "r2", prev) for (_, prev), w in seen.items()}
            if len(set(verdicts.values())) > 1:
                split.append("%s (stamped %d): good where r2 was reached from %s, refused where from %s" % (
                    nid, C4_EPOCH[nid], ",".join(sorted(str(p) for p, v in verdicts.items() if v)), ",".join(sorted(str(p) for p, v in verdicts.items() if not v))))
        print("H1, the two readings of the words only, NOT a check of what machines hold (%s): two machines on the same last re-root judge one notice's epoch differently: %s"
              % ("'that re-root's base' is the re-root the MACHINE had before" if reading == "history" else "it is the re-root the ENTRY was built on: the proposal",
                 "REACHABLE: " + "; ".join(split) if split else "not reachable"), flush=True)
        ok = ok and bool(split) == want
    READING = "entry"
    # Every world, then the three rules this check exists for, each as a mutation.
    runs = [(cfg, None, True, cfg is C5) for cfg in CONFIGS] + [
        (C13, "rekey-carries-a-suspension-over", True, True),
        (C4, None, False, False), (C16, None, False, False),
        (C4, "kept-base-epoch-dropped-at-a-reroot", False, True), (C16, "tie-ends-the-own-epoch-notice", False, True)]
    for cfg, mutation, closed, want in runs:
        differ = two_machines(cfg, mutation, closed)
        note = ""
        if cfg is C5 and mutation is None:
            note = "  [EXPECTED: C25b's stated limit, a re-root that leaves a lift out, at a machine that skipped the lift]"
        print("TWO MACHINES (%s%s%s): on one last re-root and chain, given the same notices: %s%s"
              % (cfg.name.split(":")[0], "" if closed else ", with no giving again", "" if mutation is None else ", with the mutation " + mutation,
                 "the same machines are suspended" if differ is None else "THEY DIFFER: " + differ, note), flush=True)
        ok = ok and (differ is not None) == want
    print("RESULT: %s" % ("every configuration holds, every goal is as expected, every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
