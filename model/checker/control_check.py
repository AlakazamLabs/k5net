#!/usr/bin/env python3
"""An explicit-state check of the control plane (spec/k5p-control-v1.md; written at draft 24,
and drafts 25 to 28 change nothing this part reads).

PART KA, THE LOG AND FORKS: C1a, C1b, C3a, C3b, C4a to C4d, C12, C13a of its section 11,
as split in the property table. The other parts
are control_reroot.py (KB), control_kd.py (KD), control_kc_time.py and control_kc_signer.py (KC).

THREE PARTS, as in paths_check.py:
  1. THE MONITOR. The properties over a TRACE: what a machine is given and what it does,
     one line each. It knows nothing of any machine's state. From the trace alone it works
     out which entries are valid (by applying each change to the state at its parent),
     which a machine has been given, where its chain is, whether it holds a fork proof
     that counts, and judges every output line against that.
  2. THE RULE MODEL (class Machine). Sections 2.4, 4.1 and 4.2 as rules.
  3. THE EXPLORATION: every order of delivery over a fixed UNIVERSE of entries, and the
     mutations, each of which must be caught.

WHAT IS TAKEN AS GIVEN (for the Tamarin part TC1, and listed in RESULTS):
  - an entry marked `ok` carries the approvals and the co-signature section 2.3 asks for
    at its parent; nobody without those keys makes one. A compromised signer is a
    universe with two `ok` entries on one parent.
  - an entry's id is a function of its body.

THE TRACE FORMAT. `#` starts a comment; lines beginning `>` are what a machine did.
  DEF <id> <prev|-> <epoch> <change> <ok|badsig|badhash|oldgen|standby|devkey>   an entry that exists
      oldgen, standby, devkey: properly approved, with a co-signature that VERIFIES under a key
      that is not the active signer key (another signer key no state names; the standby; a
      member's device key): 2.4 refuses it
        change: birth:<m>=<key>,...  add:<m>=<key>  remove:<m>  bind:<m>=<key>
                rekey:<m>=<m2>   change 0x04: m's device key is replaced, so it has a new
                peer_id, named m2 here; m joins the removed list; m2 keeps m's key
  BASE <machine> <id>                      the machine's last re-root (entry 0 if none)
  START <machine> <id>                     the machine holds the chain up to <id>
  DELIVER <machine> <id> [file]            an ENTRY frame, or an import from a file
  HEAD <machine> <id>                      a HEAD frame naming a head
  > ACCEPT <machine> <id>                  the entry became the head (2.4)
  > KEEP <machine> <id>                    kept, not on its chain (2.4 last line, 4.2)
  > REJECT <machine> <id>
  > WANT <machine> <id>                    asked for by name (the walk back, 4.1)
  > FREEZE <machine> <B>                   holds a proof that counts, at parent B (4.2)
  > ALARM <machine> old-proof <B>          a proof below the last re-root (4.1)
  > STATE <machine> <head> <hash> <frozen 0|1> <admitted, comma separated or ->
"""
import hashlib
import pickle
import sys
from collections import deque


def apply_change(state, change):
    """The state after `change`, or None if a rule of section 3 forbids it. A state is
    (members: {name: key}, removed: set)."""
    members, removed = dict(state[0]), set(state[1])
    kind, _, arg = change.partition(":")
    if kind == "birth":
        members = dict(x.split("=") for x in arg.split(","))
    elif kind == "add":
        name, key = arg.split("=")
        if name in members or name in removed:
            return None
        members[name] = key
    elif kind == "remove":
        if arg not in members:
            return None
        del members[arg]
        removed.add(arg)
    elif kind == "bind":
        name, key = arg.split("=")
        if name not in members:
            return None
        members[name] = key
    elif kind == "rekey":
        # 3.4: the old peer_id joins the removed list; the new record keeps everything
        # but the device key, so the same static key under a new peer_id.
        old, new = arg.split("=")
        if old not in members or new in members or new in removed:
            return None
        members[new] = members.pop(old)
        removed.add(old)
    else:
        return None
    if len(set(members.values())) != len(members):
        return None                             # 3.4: keys are never shared (C12)
    return (members, removed)


def state_hash(state):
    text = repr((sorted(state[0].items()), sorted(state[1])))
    return hashlib.blake2b(text.encode(), digest_size=4).hexdigest()


CHANGE_KINDS = ("birth", "add", "remove", "bind", "rekey")
WRONGKEY = ("oldgen", "standby", "devkey")              # a co-signature that verifies under a signer key that is not the active one


class Universe:
    """The entries that exist, and what each is worth. Both the monitor and the rule
    model work it out for themselves from the same DEF lines."""

    def __init__(self):
        self.entries = {}                       # id -> (prev, epoch, change, mark)
        self.walk = 64                          # 4.1: steps of a walk back in one round (a `WALK <n>` line scales it)
        self.states = {}                        # id -> state, for valid entries only

    def define(self, eid, prev, epoch, change, mark):
        if change.partition(":")[0] not in CHANGE_KINDS:
            import control_trace
            raise control_trace.Unreadable("unknown change kind %r; this judge knows %s" % (change.partition(":")[0], ", ".join(CHANGE_KINDS)))
        if mark not in ("ok", "badsig", "badhash") + WRONGKEY:
            import control_trace
            raise control_trace.Unreadable("unknown mark %r on a DEF line" % mark)
        self.entries[eid] = (prev, epoch, change, mark)
        self.states.pop(eid, None)

    def valid(self, eid):
        """Section 2.4 steps 1 to 3 against the state at the parent, all the way down."""
        return self.state(eid) is not None

    def half(self, eid):
        """4.1 (draft 46): what half of a fork proof must pass: steps 2 to 4 against the
        state at its parent. Step 1's epoch rule is not asked of it. (Its parent is a
        valid entry: a proof's parent is on the machine's chain.)"""
        if eid not in self.entries:
            return False
        prev, epoch, change, mark = self.entries[eid]
        if prev == "-" or mark != "ok":
            return self.valid(eid)
        parent = self.state(prev)
        return parent is not None and apply_change(parent, change) is not None

    def state(self, eid):
        if eid in self.states:
            return self.states[eid]
        if eid not in self.entries:
            return None
        prev, epoch, change, mark = self.entries[eid]
        if mark != "ok":
            return None
        if prev == "-":
            st = apply_change(({}, set()), change) if change.startswith("birth") else None
        else:
            parent = self.state(prev)
            if parent is None or epoch != self.entries[prev][1] + 1:
                return None
            st = apply_change(parent, change)
        if st is not None:
            self.states[eid] = st
        return st

    def chain(self, eid):
        """The ids from entry 0 to `eid`."""
        out = []
        while eid != "-":
            out.append(eid)
            eid = self.entries[eid][0]
        return out[::-1]

    def removes(self, eid):
        """The member an entry takes out: a removal's target, or the OLD peer_id of a key
        replacement (ruled for 4.2: fail closed)."""
        change = self.entries[eid][2]
        if change.startswith("rekey:"):
            return change[6:].split("=")[0]
        return change[7:] if change.startswith("remove:") else None


class Monitor:
    """The properties over a trace. feed(line) returns the violations it causes."""

    def __init__(self):
        self.u = Universe()
        self.given = {}                         # machine -> ids delivered (any mark)
        self.head = {}                          # machine -> head id
        self.base = {}                          # machine -> its last re-root
        self.frozen = {}                        # machine -> B, once justified
        self.must_freeze = {}                   # machine -> B owed at the end of the step
        self.must_want = []                     # (machine, id) owed at the end of the step
        self.steps, self.stepping = {}, False   # machine -> steps of its walk so far; whether this event is an entry

    def connected(self, m, eid):
        """Whether the machine has been given the entry and all its ancestors."""
        return all(x in self.given[m] for x in self.u.chain(eid)) if eid in self.u.entries else False

    def proof(self, m):
        """(Draft 46: a half is held to steps 2 to 4 only, `half`.)
        The parent B of a fork proof that counts for this machine, or None: a valid
        entry it holds, with all its ancestors, whose parent is on its chain at or above
        its last re-root, where its chain has another child (4.1)."""
        chain = self.u.chain(self.head[m])
        at = {e: i for i, e in enumerate(chain)}
        best = None
        for eid in sorted(self.given[m]):
            if eid in at or not self.u.half(eid) or not self.connected(m, eid):
                continue
            prev = self.u.entries[eid][0]
            if prev in at and at[prev] + 1 < len(chain) and at[prev] >= at[self.base[m]]:
                if best is None or at[prev] < at[best]:
                    best = prev
        if best is None:
            # Draft 47: two bodies it holds for the position after its head, each passing
            # every step: a proof with B its head (it accepts neither).
            head = self.head[m]
            twins = [e for e in self.given[m] if e not in at and self.u.entries[e][0] == head and self.u.valid(e)]
            if len(twins) > 1:
                best = head
        return best

    def old_proof(self, m):
        chain = self.u.chain(self.head[m])
        at = {e: i for i, e in enumerate(chain)}
        for eid in self.given[m]:
            if eid in at or not self.u.half(eid) or not self.connected(m, eid):
                continue
            prev = self.u.entries[eid][0]
            if prev in at and at[prev] < at[self.base[m]]:
                return True
        return False

    def admitted(self, m):
        """C4a, C4b: the members of the head's state; frozen, less everyone that any
        valid entry it holds on any branch above B removes."""
        members = set(self.u.state(self.head[m])[0])
        if m in self.frozen:
            b = self.frozen[m]
            for eid in self.given[m]:
                if self.u.valid(eid) and self.connected(m, eid) and b in self.u.chain(eid):
                    gone = self.u.removes(eid)
                    if gone:
                        members.discard(gone)
        return members

    def flush(self):
        bad = ["C3b: %s holds a fork proof that counts at %s and did not freeze" % (m, b)
               for m, b in sorted(self.must_freeze.items()) if m not in self.frozen]
        bad += ["C3b: %s was shown %s, which it does not hold, and did not ask for it" % x
                for x in self.must_want]
        # 2.4, "if exactly one passes every step it is accepted"; C13a's first half (from a
        # frame or a file alike: this reads what the machine was GIVEN, by either). At the
        # end of a step a machine that is not frozen, and owes no freeze, holds no single
        # valid entry on its head that it has not accepted. (The round-2 audit, K1: a
        # machine that rejected everything used to satisfy this monitor.)
        for m in sorted(self.head):
            if m in self.frozen or m in self.must_freeze:
                continue
            next_ones = [e for e in sorted(self.given[m]) if self.u.entries[e][0] == self.head[m]
                         and self.u.valid(e) and self.connected(m, e)]
            if len(next_ones) == 1:
                bad.append("2.4/C13a: %s was given %s, the one valid entry on its head, and has not accepted it" % (m, next_ones[0]))
        self.must_freeze, self.must_want = {}, []
        return bad

    def feed(self, line):
        line = line.split("#", 1)[0].strip()
        if not line:
            return []
        out = line.startswith(">")
        w = line.lstrip("> ").split()
        kind, a = w[0], w[1:]
        bad = [] if out else self.flush()
        if kind == "DEF":
            self.u.define(a[0], a[1], int(a[2]), a[3], a[4])
        elif kind == "WALK":
            self.u.walk = int(a[0])
        elif kind == "BASE":
            self.base[a[0]] = a[1]
        elif kind == "START":
            m = a[0]
            self.head[m] = a[1]
            self.given[m] = set(self.u.chain(a[1]))
            self.base.setdefault(m, self.u.chain(a[1])[0])
        elif kind in ("DELIVER", "HEAD"):
            m, eid = a[0], a[1]
            self.stepping = kind == "DELIVER"
            if kind == "DELIVER":
                prev = self.u.entries[eid][0]
                # 2.4 (draft 47): an entry built on the head that fails step 2, 3 or 4 there
                # is rejected and not held. One that fails ONLY the epoch rule is kept: it
                # is half of a proof once the chain has a child at that parent.
                if not (prev == self.head[m] and not self.u.half(eid)):
                    self.given[m].add(eid)
                if self.u.entries[eid][3] == "ok" and prev != "-" and prev not in self.given[m]:
                    self.must_want.append((m, prev))
            elif eid not in self.given[m]:
                self.must_want.append((m, eid))
            b = self.proof(m)
            if b is not None and m not in self.frozen:
                self.must_freeze[m] = b
        elif kind == "ACCEPT":
            m, eid = a
            if eid not in self.given.get(m, ()):
                bad.append("C1a: %s accepted %s, which it was never given" % (m, eid))
            elif not self.u.valid(eid):
                bad.append("C1a/C12: %s accepted %s, which is not a valid entry" % (m, eid))
            elif self.u.entries[eid][0] != self.head[m]:
                bad.append("C1a: %s accepted %s, whose prev is not its head" % (m, eid))
            elif m in self.frozen or m in self.must_freeze:
                bad.append("C4d: %s accepted an entry while it holds a fork proof" % m)
            self.head[m] = eid
            # What it kept on this entry and that fails step 2, 3 or 4 there is rejected now (2.4).
            self.given[m] -= {x for x in self.given[m] if self.u.entries[x][0] == eid and not self.u.half(x)}
            b = self.proof(m)
            if b is not None and m not in self.frozen:
                self.must_freeze[m] = b     # a half or a second valid body it kept on this entry
            # C3a: one head per epoch, unless two bodies were co-signed for one parent.
            epoch = self.u.entries[eid][1]
            for other, h in self.head.items():
                if other == m or self.base.get(other) != self.base.get(m):
                    continue
                theirs = [e for e in self.u.chain(h) if self.u.entries[e][1] == epoch]
                if theirs and theirs[0] != eid and not self.double_signed():
                    bad.append("C3a: %s and %s hold different entries at epoch %d and no parent has two signed children" % (m, other, epoch))
        elif kind == "FREEZE":
            m, b = a
            want = self.proof(m)
            if want is None:
                bad.append("C4c: %s froze without a fork proof that counts" % m)
            else:
                self.frozen[m] = want
                self.must_freeze.pop(m, None)
        elif kind in ("WANT", "WANTLATER"):
            # 4.1: at most 64 steps of a walk in a round; past them the entry is still kept
            # and the ask for its parent waits. These traces have no clock: one round. A
            # step is an ask made because an ENTRY arrived (a `HEAD` frame's ask is not one).
            if self.stepping:
                n = self.steps.get(a[0], 0)
                if kind == "WANT" and n >= self.u.walk:
                    bad.append("4.1: %s asked for %s as step %d of one round; the limit is %d" % (a[0], a[1], n + 1, self.u.walk))
                if kind == "WANTLATER" and n < self.u.walk:
                    bad.append("4.1: %s put off its ask for %s after %d steps of %d" % (a[0], a[1], n, self.u.walk))
                if kind == "WANT":
                    self.steps[a[0]] = n + 1
            elif kind == "WANTLATER":
                bad.append("4.1: %s put off an ask that a HEAD frame called for: only a walk's steps are limited" % a[0])
            self.must_want = [x for x in self.must_want if x != (a[0], a[1])]
        elif kind == "STATE":
            m, head, h, frozen, admit = a
            if head != self.head[m]:
                bad.append("C1a: %s says its head is %s; its accepted entries end at %s" % (m, head, self.head[m]))
            elif h != state_hash(self.u.state(self.head[m])):
                bad.append("C1b: %s's state is not the state its head carries" % m)
            if (frozen == "1") != (m in self.frozen):
                bad.append("C4: %s says frozen=%s; the trace says %s" % (m, frozen, int(m in self.frozen)))
            got = set() if admit == "-" else set(admit.split(","))
            if m not in self.must_freeze and got != self.admitted(m):
                extra, missing = sorted(got - self.admitted(m)), sorted(self.admitted(m) - got)
                if extra:
                    bad.append("C4a/C4b: %s admits %s, which its working state does not" % (m, ",".join(extra)))
                if missing:
                    bad.append("C4a: %s does not admit %s, which its working state does" % (m, ",".join(missing)))
        elif kind == "ALARM":
            if not self.old_proof(a[0]):
                bad.append("C4c: %s raised the old-proof alarm with no such proof" % a[0])
        elif kind in ("KEEP", "REJECT"):
            mark, parent = self.u.entries[a[1]][3], self.u.entries[a[1]][0]
            if kind == "KEEP" and (mark == "badsig" or mark in WRONGKEY):
                bad.append("C1a: %s kept %s, whose signatures do not verify" % (a[0], a[1]))
            elif kind == "KEEP" and mark != "ok" and (parent == "-" or parent in self.given.get(a[0], ())):
                # A wrong state_hash can be judged only against the parent's state: an entry
                # whose parent the machine does not hold yet is kept while it asks (4.1).
                # (The round-2 audit: this used to fault such a KEEP as a signature fault.)
                bad.append("C1b: %s kept %s, which fails at its parent, and it holds the parent" % (a[0], a[1]))
            elif kind == "KEEP" and self.u.entries[a[1]][0] == self.head[a[0]] and not self.u.half(a[1]):
                # 2.4: an entry built on the head that fails step 2, 3 or 4 there is rejected.
                # (One that fails only the epoch rule is kept, draft 47.)
                bad.append("2.4: %s kept %s, which is built on its head and fails step 2, 3 or 4 there: it is rejected" % (a[0], a[1]))
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def double_signed(self):
        seen = {}
        for eid, (prev, _, _, mark) in self.u.entries.items():
            if mark == "ok" and self.u.half(eid):
                if prev in seen:
                    return True
                seen[prev] = eid
        return False

    def canon(self):
        return (tuple(sorted((m, tuple(sorted(g))) for m, g in self.given.items())),
                tuple(sorted(self.head.items())), tuple(sorted(self.frozen.items())),
                tuple(sorted(self.must_freeze.items())), tuple(sorted(self.must_want)), tuple(sorted(self.steps.items())))


MUTATIONS = {
    "prev-not-checked": "an entry is accepted though its prev is not the head",
    "epoch-not-checked": "an entry is accepted though its epoch is not the head's plus one",
    "signature-not-checked": "an entry whose signatures do not verify is accepted",
    "hash-not-checked": "an entry whose state_hash is wrong is accepted",
    "shared-key-accepted": "an entry that gives two records one key is accepted",
    "another-signer-key-accepted": "an entry co-signed by a signer key that is not the active one (another generation, or the standby) is accepted",
    "file-skips-the-checks": "an entry imported from a file is accepted without its signature check",
    "no-freeze": "a fork proof that counts does not freeze the machine",
    "freeze-on-an-old-proof": "a proof below the last re-root freezes the machine",
    "frozen-accepts": "a frozen machine accepts an ordinary entry",
    "epoch-only-failure-on-the-head-rejected": "an entry built on the head that fails only the epoch rule is rejected and not held (the rule before draft 47)",
    "two-valid-children-first-accepted": "of two valid bodies it kept for the position after its head, the first is accepted (and the machine freezes on the second)",
    "walk-without-limit": "a walk back takes more steps in a round than the limit",
    "wrong-epoch-half-ignored": "a second co-signed body on a parent is no proof if its epoch is not its parent's plus one (the rule before draft 46)",
    "wrong-epoch-half-removes": "a proof half whose epoch is not its parent's plus one counts as a valid entry: whoever it removes is out",
    "other-branch-removal-ignored": "a frozen machine still admits a member removed on another branch",
    "other-branch-add-admitted": "a frozen machine admits a member added only on another branch",
    "other-branch-rekey-ignored": "a frozen machine still admits a member whose device key another branch replaced (its old peer_id)",
    "no-walk-back": "a head the machine does not hold is not asked for",
    "old-branch-removal-applied": "a removal on a branch below the last re-root is applied (a proof there must change nothing)",
    "binding-not-applied": "a binding is accepted and the record keeps its old key (the state is not the head's)",
    "invalid-on-the-head-kept": "a signed entry built on the head that fails acceptance there is kept, not rejected",
    "valid-entry-rejected-from-a-frame": "every entry that arrives in a frame is rejected, valid or not",
    "valid-entry-rejected-from-a-file": "every entry imported from a file is rejected, valid or not",
    "kept-entries-never-accepted": "an entry kept while its parent was missing is not accepted when the parent comes",
    "invalid-half-freezes": "an entry that is not valid at its parent counts as half of a proof",
}


class Machine:
    """Sections 2.4, 4.1 and 4.2 for one machine."""

    def __init__(self, name, universe, mutation=None):
        self.name, self.u, self.m = name, universe, mutation
        self.head = None
        self.base = None
        self.held = set()                       # every entry it has, on its chain or kept
        self.frozen = None                      # B
        self.alarmed = False
        self.steps = 0                          # steps of its walk back in this round (4.1)

    def start(self, head, base):
        self.head, self.base = head, base
        self.held = set(self.u.chain(head))

    def chain(self):
        return self.u.chain(self.head)

    def ok_here(self, eid, by_file=False):
        """2.4 steps 1 to 3 for an entry whose ancestors it holds."""
        return self.state_of(eid, new=eid, by_file=by_file) is not None

    def after(self, parent, change):
        st = apply_change(parent, change)
        if st is not None and self.m == "binding-not-applied" and change.startswith("bind"):
            return parent
        if st is None and self.m == "shared-key-accepted" and change.startswith(("add", "bind")):
            members = dict(parent[0])
            name, key = change.split(":")[1].split("=")
            members[name] = key
            st = (members, set(parent[1]))
        return st

    def state_of(self, eid, new=None, by_file=False, half=False):
        """The state at an entry it holds (or at `new`, which it is about to take),
        computed by the machine itself with every check of 2.4 on the way; None if the
        entry or an ancestor fails one, or it lacks an ancestor."""
        st = ({}, set())
        last = None
        for e in ([] if eid == "-" else self.u.chain(eid)):
            if e not in self.held and e != new:
                return None
            prev, epoch, change, mark = self.u.entries[e]
            if mark in WRONGKEY and self.m != "another-signer-key-accepted":
                return None
            if mark == "badsig" and not (self.m == "signature-not-checked"
                                         or (self.m == "file-skips-the-checks" and (by_file or e != new))):
                return None
            if mark == "badhash" and self.m != "hash-not-checked":
                return None
            if last is not None and epoch != last + 1 and self.m != "epoch-not-checked" and not (half and e == eid):
                return None                     # (a proof's half is not asked the epoch rule, 4.1)
            st = self.after(st, change)
            if st is None:
                return None
            last = epoch
        return st

    def working(self):
        st = self.state_of(self.head)
        members = set(st[0])
        if self.frozen is not None or self.m == "old-branch-removal-applied":
            for e in self.held:
                if e in self.chain() or (self.frozen is not None and self.frozen not in self.u.chain(e)):
                    continue
                if self.state_of(e, half=self.m == "wrong-epoch-half-removes") is None:
                    continue                    # a half with another epoch is no valid entry: it removes nobody
                gone = self.u.removes(e)
                rekey = self.u.entries[e][2].startswith("rekey:")
                if gone and self.m != ("other-branch-rekey-ignored" if rekey else "other-branch-removal-ignored"):
                    members.discard(gone)
                if self.m == "other-branch-add-admitted" and self.u.entries[e][2].startswith("add:"):
                    members.add(self.u.entries[e][2][4:].split("=")[0])
        return st, members

    def emit_state(self, emit):
        st, members = self.working()
        emit("> STATE %s %s %s %d %s" % (self.name, self.head, state_hash(st),
                                         int(self.frozen is not None), ",".join(sorted(members)) or "-"))

    def look_for_a_proof(self, emit):
        """4.1: an entry it holds whose parent is on its chain, where the chain goes
        another way."""
        chain = self.chain()
        at = {e: i for i, e in enumerate(chain)}
        for e in sorted(self.held):
            if e in at:
                continue
            prev = self.u.entries[e][0]
            if prev not in at or at[prev] + 1 >= len(chain):
                continue
            if self.state_of(e, half=self.m != "wrong-epoch-half-ignored") is None and self.m != "invalid-half-freezes":
                continue
            if at[prev] >= at[self.base]:
                if self.frozen is None and self.m != "no-freeze":
                    self.frozen = prev
                    emit("> FREEZE %s %s" % (self.name, prev))
            elif self.m == "freeze-on-an-old-proof" and self.frozen is None:
                self.frozen = prev
                emit("> FREEZE %s %s" % (self.name, prev))
            elif not self.alarmed:
                self.alarmed = True
                emit("> ALARM %s old-proof %s" % (self.name, prev))

    def deliver(self, eid, by_file, emit):
        prev, epoch, change, mark = self.u.entries[eid]
        if eid in self.held:
            return
        if self.m == ("valid-entry-rejected-from-a-file" if by_file else "valid-entry-rejected-from-a-frame"):
            emit("> REJECT %s %s" % (self.name, eid))
            return
        bad_sig = (mark in WRONGKEY and self.m != "another-signer-key-accepted") or mark == "badsig" and not (self.m == "signature-not-checked"
                                            or (self.m == "file-skips-the-checks" and by_file))
        if bad_sig:
            emit("> REJECT %s %s" % (self.name, eid))
            return
        if prev != "-" and prev not in self.held:
            # Not connected yet: held in memory for the walk, and its parent asked for.
            self.held.add(eid)
            emit("> KEEP %s %s" % (self.name, eid))
            if self.steps < self.u.walk or self.m == "walk-without-limit":
                self.steps += 1
                emit("> WANT %s %s" % (self.name, prev))
            else:
                emit("> WANTLATER %s %s" % (self.name, prev))   # 4.1: the round's steps are used
            return
        extends = prev == self.head or (self.m == "prev-not-checked" and prev in self.chain())
        if extends and (self.frozen is None or self.m == "frozen-accepts") and self.ok_here(eid, by_file):
            self.held.add(eid)
            self.head = eid
            emit("> ACCEPT %s %s" % (self.name, eid))
            self.look_for_a_proof(emit)         # a half it kept on the old head now has a sibling on the chain
            self.catch_up(emit)
        elif prev == self.head and not self.ok_here(eid, by_file) and self.m != "invalid-on-the-head-kept" \
                and (self.state_of(eid, new=eid, by_file=by_file, half=True) is None or self.m == "epoch-only-failure-on-the-head-rejected"):
            # 2.4: built on the head and failing step 2, 3 or 4 there: rejected, whatever it
            # is signed with. (Failing only the epoch rule, it is kept below: draft 47.)
            emit("> REJECT %s %s" % (self.name, eid))
            return
        elif mark == "ok" or self.ok_here(eid, by_file):
            self.held.add(eid)
            emit("> KEEP %s %s" % (self.name, eid))
            self.catch_up(emit)
        else:
            emit("> REJECT %s %s" % (self.name, eid))
            return
        self.look_for_a_proof(emit)

    def catch_up(self, emit):
        """Entries it kept that now extend its head are applied in order (8.2)."""
        moved = self.m != "kept-entries-never-accepted"
        while moved and (self.frozen is None or self.m == "frozen-accepts"):
            moved = False
            # 2.4 (draft 47): every entry it kept whose parent is now its head is judged
            # there before any is accepted, so the order they came in decides nothing. One
            # that fails step 2, 3 or 4 is rejected and not held; one that fails only the
            # epoch rule stays, as half of a proof.
            here = [e for e in sorted(self.held) if self.u.entries[e][0] == self.head and e not in self.chain()]
            for e in here:
                if self.state_of(e, half=True) is None or (not self.ok_here(e) and self.m == "epoch-only-failure-on-the-head-rejected"):
                    self.held.discard(e)
                    emit("> REJECT %s %s" % (self.name, e))
            good = [e for e in here if e in self.held and self.ok_here(e)]
            if len(good) > 1 and self.m != "two-valid-children-first-accepted":
                # Two bodies for the next position, each passing every step: a fork proof
                # with B the head. It accepts neither.
                if self.m != "no-freeze":
                    self.frozen = self.head
                    emit("> FREEZE %s %s" % (self.name, self.head))
                return
            if good:
                self.head = good[0]
                emit("> ACCEPT %s %s" % (self.name, good[0]))
                self.look_for_a_proof(emit)
                moved = True

    def step(self, ev):
        k, lines = ev[0], []
        emit = lines.append
        if k == "DELIVER":
            _, eid, by_file = ev
            if eid in self.held:
                return None
            emit("DELIVER %s %s%s" % (self.name, eid, " file" if by_file else ""))
            self.deliver(eid, by_file, emit)
        elif k == "HEAD":
            eid = ev[1]
            if eid in self.held:
                return None
            emit("HEAD %s %s" % (self.name, eid))
            if self.m != "no-walk-back":
                emit("> WANT %s %s" % (self.name, eid))
        self.emit_state(emit)
        return lines

    def canon(self):
        return (self.head, tuple(sorted(self.held)), self.frozen, self.alarmed, self.steps)


# ------------------------------------------------------------------ configurations

BIRTH = ("e0", "-", 0, "birth:a=ka,b=kb,c=kc", "ok")


class Config:
    """One bounded world: the entries that exist, where each machine starts, and its
    last re-root. `files` adds delivery by file of every entry (C13a)."""

    def __init__(self, name, entries, machines, files=False, heads=True):
        self.name, self.entries, self.machines = name, [BIRTH] + entries, machines
        self.files, self.heads = files, heads
        self.walk = 64                          # the walk's steps a round (a world may scale it)


WALKS = Config("L: a branch of four beside the chain, delivered in every order; the walk's limit scaled to 2 steps [64]",
               [("e1", "e0", 1, "bind:a=ka2", "ok"), ("f1", "e0", 1, "remove:b", "ok"), ("f2", "f1", 2, "add:x=kx", "ok"),
                ("f3", "f2", 3, "add:y=ky", "ok"), ("f4", "f3", 4, "add:z=kz", "ok")],
               {"m1": ("e0", "e0")}, heads=False)
WALKS.walk = 2
CONFIGS = [
    Config("A: one chain of three entries; two machines; every order of delivery",
           [("e1", "e0", 1, "remove:c", "ok"), ("e2", "e1", 2, "add:d=kd", "ok"),
            ("e3", "e2", 3, "bind:a=ka2", "ok")],
           {"m1": ("e0", "e0"), "m2": ("e0", "e0")}),
    Config("B: a fork at entry 0 (a signer key signed twice): a removal on one branch, an add on the other",
           [("e1", "e0", 1, "remove:c", "ok"), ("e2", "e1", 2, "add:d=kd", "ok"),
            ("f1", "e0", 1, "add:x=kx", "ok"), ("f2", "f1", 2, "remove:b", "ok")],
           {"m1": ("e0", "e0"), "m2": ("e0", "e0")}),
    Config("C: a fork two entries back, found by walking back from a head",
           [("e1", "e0", 1, "bind:a=ka2", "ok"), ("e2", "e1", 2, "remove:c", "ok"),
            ("f2", "e1", 2, "remove:b", "ok"), ("f3", "f2", 3, "add:x=kx", "ok")],
           {"m1": ("e1", "e0"), "m2": ("e1", "e0")}),
    Config("D: entries that must be refused: a bad signature, a wrong state_hash, a shared key, a skipped epoch; by frame and by file",
           [("e1", "e0", 1, "remove:c", "ok"), ("s1", "e0", 1, "add:x=kx", "badsig"),
            ("h1", "e0", 1, "add:y=ky", "badhash"), ("k1", "e0", 1, "add:z=ka", "ok"),
            ("p2", "e0", 2, "add:w=kw", "ok"), ("e2", "e1", 2, "bind:b=ka", "ok")],
           {"m1": ("e0", "e0")}, files=True),
    Config("E: a fork below the machine's last re-root (it counts for nothing), and one above it",
           [("e1", "e0", 1, "bind:a=ka2", "ok"), ("e2", "e1", 2, "remove:c", "ok"),
            ("old", "e0", 1, "remove:b", "ok"), ("f3", "e2", 3, "add:x=kx", "ok"),
            ("e3", "e2", 3, "add:d=kd", "ok")],
           {"m1": ("e2", "e1")}),
    Config("F: the fork of B with an invalid entry on one branch (half of no proof), by frame and by file",
           [("e1", "e0", 1, "remove:c", "ok"), ("f1", "e0", 1, "add:x=ka", "ok"),
            ("g1", "e0", 1, "add:y=ky", "badsig"), ("f2", "f1", 2, "remove:b", "ok")],
           {"m1": ("e0", "e0")}, files=True),
    Config("G: entries co-signed by a signer key that is not the active one (another generation; the standby), by frame and by file",
           [("e1", "e0", 1, "remove:c", "ok"), ("o1", "e0", 1, "add:x=kx", "oldgen"), ("b1", "e0", 1, "add:y=ky", "standby"), ("d1", "e0", 1, "add:w=kw", "devkey")],
           {"m1": ("e0", "e0")}, files=True),
    Config("I: a second co-signed body on entry 0 whose epoch is not its parent's plus one, a removal (draft 46: a proof half, and no valid entry)",
           [("e1", "e0", 1, "bind:a=ka2", "ok"), ("x1", "e0", 7, "remove:b", "ok"), ("e2", "e1", 2, "add:d=kd", "ok")],
           {"m1": ("e0", "e0"), "m2": ("e0", "e0")}),
    Config("J: a body with a wrong epoch that arrives BEFORE its parent, then the parent and the parent's true child",
           [("e1", "e0", 1, "bind:a=ka2", "ok"), ("x2", "e1", 7, "remove:b", "ok"), ("e2", "e1", 2, "add:d=kd", "ok")],
           {"m1": ("e0", "e0")}),
    Config("K: two valid bodies for one position, and their parent, in every order (draft 47)",
           [("e1", "e0", 1, "bind:a=ka2", "ok"), ("e2", "e1", 2, "add:d=kd", "ok"), ("f2", "e1", 2, "remove:b", "ok")],
           {"m1": ("e0", "e0")}),
    WALKS,
    Config("H: a key replacement (0x04) on each branch of a fork at entry 0: accepted on the machine's own chain, and on the other branch it takes the old peer_id out",
           [("e1", "e0", 1, "rekey:a=a2", "ok"), ("f1", "e0", 1, "rekey:b=b2", "ok"),
            ("f2", "f1", 2, "remove:c", "ok")],
           {"m1": ("e0", "e0"), "m2": ("e0", "e0")})
]


def start(cfg, mutation=None):
    u = Universe()
    mon = Monitor()
    lines = []
    if cfg.walk != 64:
        u.walk = cfg.walk
        lines.append("WALK %d" % cfg.walk)
    for e in cfg.entries:
        u.define(*e)
        lines.append("DEF %s %s %d %s %s" % e)
    machines = {}
    for name, (head, base) in sorted(cfg.machines.items()):
        machines[name] = Machine(name, u, mutation)
        machines[name].start(head, base)
        lines += ["BASE %s %s" % (name, base), "START %s %s" % (name, head)]
    for line in lines:
        assert not mon.feed(line), line
    return machines, mon, lines


def events(cfg, machines):
    evs = []
    for name in sorted(machines):
        for e in cfg.entries:
            evs.append((name, ("DELIVER", e[0], False)))
            if cfg.files:
                evs.append((name, ("DELIVER", e[0], True)))
            if cfg.heads:
                evs.append((name, ("HEAD", e[0])))
    return evs


def explore(cfg, mutation=None, limit=2000000, only=None):
    """Breadth first over every order of events. Returns (states, transitions, found).
    `only`: every rule of the monitor but those whose message starts so is silenced (to
    show that one rule fires by itself, where others would fire first)."""
    machines, mon, head = start(cfg, mutation)
    digest = lambda ms, o: hashlib.blake2b(
        repr((tuple(sorted((n, m.canon()) for n, m in ms.items())), o.canon())).encode(), digest_size=16).digest()
    first = digest(machines, mon)
    parent = {first: None}
    queue = deque([(first, pickle.dumps((machines, mon), pickle.HIGHEST_PROTOCOL))])
    transitions = 0

    def trace(key, last):
        evs = []
        while parent[key] is not None:
            key, ev = parent[key]
            evs.append(ev)
        ms, _, lines = start(cfg, mutation)
        for name, ev in reversed(evs):
            lines += ms[name].step(ev)
        return lines + last

    while queue:
        here, blob = queue.popleft()
        for name, ev in events(cfg, pickle.loads(blob)[0]):
            ms, o = pickle.loads(blob)
            try:
                lines = ms[name].step(ev)
            except (KeyError, TypeError):
                # Only with rules silenced: a mutated machine carried past the fault that
                # would have stopped the search can reach a state its own code has no
                # answer for. That branch ends there. In a normal run this is a failure.
                if only is None:
                    raise
                continue
            if lines is None:
                continue
            transitions += 1
            for n, line in enumerate(lines):
                try:
                    bad = [b for b in o.feed(line) if only is None or b.startswith(only)]
                except (KeyError, TypeError):
                    if only is None:
                        raise
                    lines = None
                    break
                if bad:
                    return len(parent), transitions, (bad[0], trace(here, lines[:n + 1]))
            if lines is None:
                continue                        # that branch ended (see above)
            bad = [b for b in o.flush() if only is None or b.startswith(only)]
            if bad:
                return len(parent), transitions, (bad[0], trace(here, lines))
            key = digest(ms, o)
            if key not in parent:
                if len(parent) >= limit:
                    return len(parent), transitions, ("STATE LIMIT REACHED: not exhaustive", [])
                parent[key] = (here, (name, ev))
                queue.append((key, pickle.dumps((ms, o), pickle.HIGHEST_PROTOCOL)))
    return len(parent), transitions, None


def judge(path):
    import control_trace
    mon, failed, n, line = Monitor(), 0, 0, ""
    try:
        with open(path) as f:
            for n, line in enumerate(f, 1):
                if line.strip() == "RESET":
                    failed += len(mon.flush())
                    mon = Monitor()
                    continue
                for bad in mon.feed(line):
                    failed += 1
                    print("line %d: %s\n    %s" % (n, bad, line.strip()))
        for bad in mon.flush():
            failed += 1
            print("at the end: %s" % bad)
    except Exception as err:                    # noqa: BLE001 - any fault of the log's form ends the judging, said plainly
        return control_trace.not_judged(n, line, err)
    print("RESULT: %s" % ("the trace keeps the properties of part KA" if not failed else "%d VIOLATIONS" % failed))
    return 1 if failed else 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "--monitor":
        return judge(argv[1])
    if len(argv) >= 2 and argv[0] == "--walks":       # --walks <file> [count] [steps] [seed]
        import control_trace

        class Walker:                           # the machines of one world, as one actor
            def __init__(self, machines):
                self.machines = machines

            def step(self, e):
                return self.machines[e[0]].step(e[1]) or []

        def begin(cfg):
            machines, mon, lines = start(cfg)
            return Walker(machines), mon, lines
        n = [int(x) for x in argv[2:5]] + [20, 40, 1][len(argv[2:5]):]
        return control_trace.walks(begin, lambda cfg, a: events(cfg, a.machines), CONFIGS, n[0], n[1], n[2], argv[1])
    configs = CONFIGS
    if "--only" in argv:
        pick = argv[argv.index("--only") + 1].split(",")
        configs = [c for c in CONFIGS if c.name[:1] in pick]
    ok = True
    for cfg in configs:
        states, transitions, found = explore(cfg)
        print("config %s\n  states=%d transitions=%d" % (cfg.name, states, transitions))
        if found:
            ok = False
            print("  VIOLATION: %s" % found[0])
            for line in found[1][-25:]:
                print("    " + line)
        else:
            print("  every property holds on every transition", flush=True)
    names = MUTATIONS if "--mutations" not in argv else \
        {k: v for k, v in MUTATIONS.items() if k in argv[argv.index("--mutations") + 1].split(",")}
    for name in names:
        hit = None
        for cfg in configs:
            _, _, found = explore(cfg, name, 200000)
            if found and not found[0].startswith("STATE LIMIT"):
                hit = (cfg.name[:1], len([x for x in found[1] if not x.startswith(">") and not x.startswith(("DEF", "BASE", "START"))]), found[0])
                break
        if hit is None:
            ok = False
            print("mutation %-30s NOT CAUGHT in any configuration" % name)
        else:
            print("mutation %-30s caught in config %s, %d events: %s" % (name, hit[0], hit[1], hit[2]))
    # C3a (one head per epoch) follows from the accept rules, so every machine fault that
    # breaks it is caught by one of them first. Its own teeth: the other rules silenced.
    hit = None
    # A world for it: a valid entry and a sibling with a bad signature, and TWO machines
    # (configuration D has the bad sibling and one machine, so nothing to differ from).
    two = Config("C3a's world: a valid entry and a sibling with a bad signature, two machines",
                 [("e1", "e0", 1, "remove:c", "ok"), ("s1", "e0", 1, "add:x=kx", "badsig")],
                 {"m1": ("e0", "e0"), "m2": ("e0", "e0")})
    _, _, found = explore(two)
    if found:
        ok = False
        print("  C3a's world, unmutated: %s" % found[0])
    for name in ("prev-not-checked", "epoch-not-checked", "signature-not-checked"):
        for cfg in configs + [two]:
            _, _, found = explore(cfg, name, 200000, only="C3a")
            if found and found[0].startswith("C3a"):
                hit = hit or (name, cfg.name.split(":")[0], found[0])
    print("C3a ALONE (every other rule silenced): %s" % ("fires for the mutation %s in config %s: %s" % hit if hit else "NEVER FIRES"), flush=True)
    ok = ok and bool(hit)
    print("RESULT: %s" % ("every configuration holds, every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
