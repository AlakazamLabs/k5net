#!/usr/bin/env python3
"""The control plane, PART KB, THE RE-ROOT (spec/k5p-control-v1.md draft 26, section 4.3).

What a machine does with re-roots, in every order of arrival: two-token and held forms,
holds, vetoes and objections, the hub exchange at a hold's end, ordinary entries against
a held re-root, forks, two and three re-roots from one base, signer keys retired and
brand-new, carried removals, restarts, the recovery key. The property table
 says which sentence of section 11 each rule is.

THE RULE FOR AN ENTRY ON A HELD RE-ROOT'S PREV is rule K of drafts 25 and 26 ("keep": the entry
is accepted and the re-root kept). Three others stay runnable, to show what each does:
draft 24's rule, option (b), and (b) narrowed. Every result line says which rule it is of.

Same three parts as control_check.py. THE MONITOR states, from the trace alone:
  APPLY  a two-token re-root: its approvers are tokens of the machine's base, its
         co-signer a signer key of the base, and it is above the machine's head in the
         order (epoch, then entry id).
         a held re-root: the same, and its hold has run on that machine's clock, the
         machine has had a whole answer from the hubs since the hold ended, no veto of
         an approving key has reached it while that base lasts, and it never dropped it.
  OWED   a machine that is given a two-token re-root of its base that is above its head
         applies it in that step. Nothing a single token can make stands in its way.

TWO READINGS of section 4.3 step 1 ("epoch is above every valid entry the machine holds,
on any branch"), a switch in the rule model: does a HELD re-root count as such an entry?

Trace lines (`>` = what a machine did):
  DEF <id> <epoch> <approvers,> <cosigner> <admin list,> <signer keys,>
  BASE <machine> <id>
  DELIVER <machine> <id>        a re-root arrives (a frame or a file)
  TICK <machine>                one unit of that machine's continuous clock
  VETO <machine> <key>          a veto of <key>, by another token of the base, arrives
  PUBLISH <key>                 the hubs hold a veto of <key>
  PUBLISH <hub>:<key>           (worlds with separate hubs) the veto reaches that hub, from
                                the owner or passed on by another hub
  > PASS <hub> <hub2>:<key>     the hub sends it to another hub, at once (draft 26)
  HUBS <machine>                a whole GET_HELD answer from more than half of the hubs
  HEAD <machine> <id> <fetched|unfetched>   a peer's HEAD names that re-root as its last; the machine
                                fetches it by name if it lacks it (what a delivery would write follows), or nobody gives it
  > UNFETCHED <machine> <id>    it counts a re-root named and not delivered (no alarm; `k5net doctor` shows it)
  > APPLY <machine> <id>   > HOLD <machine> <id>   > DROP <machine> <id>   > REFUSE <machine> <id>
"""
import hashlib
import pickle
import sys
from collections import deque

HOLD = 2                                        # a held form's hold, in ticks (scaled)
HELD = ("held", "new")


class World:
    def __init__(self):
        self.r = {}                             # id -> (epoch, approvers, cosign, admin, signers, prev)
        self.o = {}                             # ordinary entries: id -> (prev, epoch, co-signing key)
        self.rm = {}                            # ordinary entry id -> the member it removes
        self.rk = {}                            # ordinary entry id -> the NEW identity, when it replaces rm's device key (0x04)
        self.allowed = {"one", "with", "alone"}  # the held forms whose hold is not 0 (3.2)
        self.hubs = ()                          # the hub list, when hubs are separate parties
        self.hostile = ()                       # hubs that answer GET_HELD with nothing
        self.carry = True                       # whether a re-root's list of vetoes counts (off: draft 25's rule, for comparison)
        self.lists = {}                         # re-root id -> the vetoes it carries, as "key@by" (draft 46)
        self.members = {}                       # re-root id -> the members its state lists

    def admitted(self, head, base, carried):
        """Who a machine admits: the members of its last re-root's state, less those
        removed on its chain since, less every one on its carried-removal list (4.3)."""
        out = set(self.members.get(base, ()))
        for oid in self.chain(head):
            out.discard(self.rm.get(oid))
            if oid in self.rk:                  # a key replacement: the old identity out, the new one in
                out.add(self.rk[oid])
        return out - set(carried)

    def epoch(self, eid):
        return self.o[eid][1] if eid in self.o else self.r[eid][0]

    def chain(self, head):
        """The ordinary entries from the last re-root (not included) up to `head`."""
        out = []
        while head in self.o:
            out.append(head)
            head = self.o[head][0]
        return out[::-1]

    def fork_parent(self, head, base, held):
        """4.1: the parent of a fork proof that counts: an ordinary entry among `held`,
        signed by the base's active key at the epoch after its parent, whose parent is on
        the chain at or above the last re-root, where the chain has another child."""
        chain = [base] + self.chain(head)
        for oid in sorted(held):
            if oid in chain or oid not in self.o:
                continue
            prev, epoch, key = self.o[oid]
            if prev in chain and chain.index(prev) + 1 < len(chain) \
                    and epoch == self.epoch(prev) + 1 and key == self.r[base][4][0]:
                return prev
        return None

    def base_of(self, eid):
        """The last re-root at or below an entry on a chain."""
        while eid in self.o:
            eid = self.o[eid][0]
        return eid

    def above(self, a, b):
        """Whether re-root a is above entry b: by epoch, then by entry id (the proposal)."""
        return (self.r[a][0], a) > (self.epoch(b), b)

    def passes(self, rid, base, known=()):
        """Steps 2 to 4 against a base; returns the form: 'two', 'held' (one token: a
        hold, void on a veto of its key), 'new' (a brand-new signer key, 5.4: two tokens,
        a hold, void on an objection) or None. `known` is every signer key some state the
        machine ever held named: one of those that is not the base's is retired."""
        epoch, approvers, cosign, admin, signers = self.r[rid][:5]
        b_admin, b_signers = self.r[base][3], self.r[base][4]
        tokens = [k for k in approvers if k != "rk"]
        if not approvers or any(k not in b_admin for k in approvers) or len([k for k in admin if k != "rk"]) < 2:
            return None
        if "rk" in approvers and "rk" in admin:
            return None                         # a recovery key is used once (4.3 step 2, C18e)
        slow = "one" if len(approvers) == 1 and tokens else "with" if tokens else "alone"
        if len(tokens) < 2 and slow not in self.allowed:
            return None                         # a form whose hold is 0 is not allowed (C18d)
        if cosign in b_signers:
            return "two" if len(tokens) == 2 else "held"
        if cosign in known:
            return None                         # step 3: a retired signer key is refused
        return "new" if len(tokens) == 2 else None

    def counts(self, v, base, past=(), carry=True, part1=False):
        """Whether a veto or an objection the machine is GIVEN counts at a machine whose
        last re-root is `base`, and as what. A veto `key@base@by` is taken only for the
        machine's own base (4.3, draft 46): from an older base it reaches a machine only
        through the list a re-root carries (`listed`). An objection `obj:rid@key` counts
        if `key` is the base's active or standby signer key and `rid` was approved by two
        tokens of the base (5.4, draft 65: the object carries those two key records, and
        marks them; the mark is the pair, whatever `rid` is).
        `part1` is the rule this replaced, a mutation only: a veto object of an older
        base still counts if every re-root the machine applied since lists both keys."""
        parts = v.split("@")
        if parts[0].startswith("obj:"):
            pair = self.pair(parts[0][4:])
            if parts[1] not in self.r[base][4] or pair is None or any(k not in self.r[base][3] for k in pair):
                return None
            return "obj!" + ",".join(pair)
        if parts[1] == base:
            return parts[0]
        if part1 and carry and parts[1] in past:
            since = [x for x in set(past) | {base} if self.r[x][0] > self.r[parts[1]][0]]
            if all(parts[0] in self.r[x][3] and parts[2] in self.r[x][3] for x in since):
                return parts[0]
        return None

    def listed(self, rid):
        """The keys vetoed by the list the re-root `rid` carries: in force at every machine
        that applies it, whatever veto objects that machine holds (4.3, draft 46)."""
        return {x.split("@")[0] for x in self.lists.get(rid, ())} if self.carry else set()

    def pair(self, rid):
        """The two token keys that approved `rid`, in order; None if it has another form."""
        approvers = self.r[rid][1]
        return tuple(sorted(approvers)) if len(approvers) == 2 and "rk" not in approvers else None

    def void_keys(self, rid, form):
        """What makes a held re-root void: a veto of an approving key; for one held for a
        brand-new signer key, an objection that marks one of its approving keys (5.4,
        draft 65), whichever re-root that objection named. An objection's mark is the
        pair of keys it carries: every pair in this world that shares a key with `rid`'s."""
        if form != "new":
            return self.r[rid][1]
        mine = set(self.r[rid][1])
        pairs = {self.pair(x) for x in self.r}
        return tuple(sorted("obj!" + ",".join(p) for p in pairs if p is not None and set(p) & mine))


class Monitor:
    def __init__(self, refuse_on_held_prev="keep"):      # the spec's rule (K, drafts 25 on) unless a run names another
        self.w = World()
        # What an entry on a held re-root's prev means: False = the rule as written (the
        # entry is accepted and the re-root dropped); True = option (b), it is set aside
        # while the re-root is held; "narrow" = (b) only for a re-root whose prev was the
        # machine's head when it arrived, otherwise the entry is accepted and the re-root
        # kept; "keep" = always accepted and the re-root always kept.
        self.b = refuse_on_held_prev
        self.athead = {}                        # (machine, held id) -> its prev was the head on arrival
        self.owed_acc = []                      # (machine, ordinary id) owed an ACCEPT
        self.ogiven = {}                        # machine -> ordinary entries it was given
        self.known = {}                         # machine -> every signer key a state it held named
        self.carried = {}                       # machine -> members some valid entry it held removed
        self.owed_alarm = []                    # (machine, re-root) owed a re-root conflict alarm
        self.seenm, self.holding = {}, {}       # machine -> re-roots whose bytes it has; those it holds now
        self.pending_head, self.noted = None, False     # the HEAD event being answered: (machine, re-root, fetched|unfetched)
        self.owed_shown = []                    # (machine, held re-root) owed its alarm (C8s)
        self.owed_apply = set()                 # (machine, held re-root) owed an APPLY (C24)
        self.owed_hold = set()                  # (machine, re-root of a held form) owed a HOLD (4.3 step 2)
        self.past = {}                          # machine -> the re-roots it has had as its last
        self.vheld = {}                         # machine -> every veto and objection it was given
        self.hubs_after = {}                    # (machine, held re-root) -> hubs that answered after its hold
        self.alarmed = set()
        self.frozen = set()                     # machines that hold a fork proof that counts
        self.owed_freeze = set()
        self.base, self.head = {}, {}
        self.given = {}                         # machine -> {id: ticks since first given}
        self.asked = {}                         # machine -> ids with a hub answer after the hold
        self.vetoed = {}                        # machine -> keys vetoed for its base
        self.dropped = {}                       # machine -> ids it may never apply in this base
        self.published = set()
        self.owed_pass = set()                  # (hub, other hub:veto) owed a PASS
        self.owed = []                          # (machine, id)

    def flush(self):
        bad = ["OWED: %s was given the two-token re-root %s of its base, above its head, and did not apply it" % x
               for x in self.owed]
        self.owed = []
        bad += ["C3b: %s holds a fork proof that counts and did not freeze" % m
                for m in sorted(self.owed_freeze) if m not in self.frozen]
        self.owed_freeze = set()
        bad += ["4.3: %s was given %s, a re-root it can't move to though it outranks its own, and raised no re-root conflict alarm" % x
                for x in self.owed_alarm]
        self.owed_alarm = []
        if self.pending_head:
            m, rid, mode = self.pending_head
            if self.head_due(m, rid):
                bad.append("8.1: a peer's HEAD named %s as its last re-root; %s holds its bytes, is not on it, never was, does not hold it now, and raised no re-root conflict alarm" % (rid, m))
            if mode == "unfetched" and rid not in self.seenm[m] and not self.noted:
                bad.append("8.1: a peer's HEAD named %s, which nobody delivers to %s, and it was not counted (k5net doctor shows the count)" % (rid, m))
            self.pending_head, self.noted = None, False
        bad += ["C8s: %s holds the re-root %s and raised no alarm for it" % x for x in self.owed_shown]
        bad += ["C24: the hold of %s's re-root %s has run, the hubs answered, nothing voids it, it is above its head, and it was not applied" % x
                for x in sorted(self.owed_apply)]
        self.owed_apply = set()
        bad += ["4.3: %s was given %s, a held form of its base, above its head, covered by no veto in force, and does not hold it" % x
                for x in sorted(self.owed_hold)]
        self.owed_hold = set()
        self.owed_shown = []
        bad += ["OWED: %s was given the entry %s, which extends its head with nothing held on its prev, and did not accept it" % x
                for x in self.owed_acc]
        self.owed_acc = []
        bad += ["4.3: the hub %s received a veto and did not pass it on at once: %s" % x for x in sorted(self.owed_pass)]
        self.owed_pass = set()
        return bad

    def head_due(self, m, rid):
        """8.1 (draft 36): the alarm a peer's HEAD raises, once for each re-root."""
        return rid in self.seenm[m] and rid != self.base[m] and rid not in self.past[m] \
            and rid not in self.holding[m] and (m, rid) not in self.alarmed

    def blocking(self, m, prev):
        """The held re-roots that make the machine set an entry on `prev` aside."""
        live = [r for r in self.given[m] if r in self.w.r and r not in self.dropped[m]
                and self.w.passes(r, self.base[m], self.known[m]) in HELD and self.w.r[r][5] == prev]
        if self.b is True:
            return live
        if self.b == "narrow":
            return [r for r in live if self.athead.get((m, r))]
        return []

    def owe_applies(self, m):
        """C24's second half: a held re-root whose hold has run, for which the hubs have
        answered since, that nothing voids and that is still above the head, IS applied."""
        for rid, t in self.given[m].items():
            if self.w.passes(rid, self.base[m], self.known[m]) in HELD and t >= HOLD and rid in self.asked[m] \
                    and rid not in self.dropped[m] and self.w.above(rid, self.head[m]):
                self.owed_apply.add((m, rid))

    def veto(self, m, v):
        self.vheld.setdefault(m, set()).add(v)
        key = self.w.counts(v, self.base[m], self.past[m])
        if key is None:
            return                              # of another base, or by a key that is not the base's
        self.vetoed[m].add(key)
        for rid in self.given[m]:
            form = self.w.passes(rid, self.base[m], self.known[m])
            if form in HELD and key in self.w.void_keys(rid, form):
                self.dropped[m].add(rid)

    def feed(self, line):
        line = line.split("#", 1)[0].strip()
        if not line:
            return []
        out = line.startswith(">")
        w = line.lstrip("> ").split()
        kind, a = w[0], w[1:]
        bad = [] if out else self.flush()
        if kind == "DEF":
            f = lambda x: tuple(k for k in x.split(",") if k and k != "-")
            self.w.r[a[0]] = (int(a[1]), f(a[2]), a[3], f(a[4]), f(a[5]), a[6] if len(a) > 6 else "-")
            if len(a) > 7:
                self.w.members[a[0]] = f(a[7])
        elif kind == "CARRIES":                 # CARRIES <re-root> <key@by,...>: the vetoes its change lists
            self.w.lists[a[0]] = tuple(x for x in a[1].split(",") if x and x != "-")
        elif kind == "ORD":
            self.w.o[a[0]] = (a[1], int(a[2]), a[3])
            if len(a) > 4:                      # `c`: it removes c. `c=c2`: it replaces c's device key; c2 is the new identity
                old, _, new = a[4].partition("=")
                self.w.rm[a[0]] = old
                if new:
                    self.w.rk[a[0]] = new
        elif kind == "ADMIT":
            m = a[0]
            got = set() if a[1] == "-" else set(a[1].split(","))
            want = self.w.admitted(self.head[m], self.base[m], self.carried.get(m, ()))
            if got - want:
                bad.append("C5f/C15d: %s admits %s, which an entry it held removed (or its state does not list)" % (m, ",".join(sorted(got - want))))
            elif want - got:
                bad.append("C1a: %s does not admit %s, which its state lists and nothing it held removed" % (m, ",".join(sorted(want - got))))
        elif kind == "ACCEPT":
            m, oid = a
            prev, epoch, key = self.w.o[oid]
            live = [r for r in self.given[m] if r in self.w.r and r not in self.dropped[m]
                    and self.w.passes(r, self.base[m], self.known[m]) in HELD and self.w.r[r][5] == prev]
            self.owed_acc = [x for x in self.owed_acc if x != (m, oid)]
            if m in self.frozen or m in self.owed_freeze:
                bad.append("C4d: %s accepted an ordinary entry while it holds a fork proof" % m)
            elif prev != self.head[m] or epoch != self.w.epoch(self.head[m]) + 1:
                bad.append("C1a: %s accepted %s, which does not extend its head" % (m, oid))
            elif key != self.w.r[self.base[m]][4][0]:
                bad.append("C1c: %s accepted %s, not co-signed by its base's active signer key" % (m, oid))
            elif self.blocking(m, prev):
                bad.append("(b): %s accepted an ordinary entry on the prev of the held re-root %s it holds" % (m, self.blocking(m, prev)[0]))
            else:
                self.head[m] = oid
                if self.b is False:
                    # 4.3 as written: something was signed on the head H was built on,
                    # so H is dropped for good.
                    self.dropped[m].update(live)
        elif kind == "BASE":
            m = a[0]
            self.base[m] = self.head[m] = a[1]
            self.known[m] = set(self.w.r[a[1]][4])
            self.past[m] = {a[1]}
            self.seenm[m], self.holding[m] = {a[1]}, set()
            self.given[m], self.asked[m], self.vetoed[m], self.dropped[m] = {}, set(), set(), set()
        elif kind == "DELIVER" and a[1] in self.w.o:
            m, oid = a
            prev, epoch, key = self.w.o[oid]
            self.ogiven.setdefault(m, set()).add(oid)
            if key == self.w.r[self.base[m]][4][0] and self.w.base_of(oid) == self.base[m] and oid in self.w.rm:
                self.carried.setdefault(m, set()).add(self.w.rm[oid])    # it holds a valid removal
            if self.w.fork_parent(self.head[m], self.base[m], self.ogiven[m]) is not None:
                if m not in self.frozen:
                    self.owed_freeze.add(m)
            elif prev == self.head[m] and epoch == self.w.epoch(prev) + 1 and m not in self.frozen \
                    and key == self.w.r[self.base[m]][4][0] and not self.blocking(m, prev):
                self.owed_acc.append((m, oid))
        elif kind == "HEAD":
            m, rid, mode = a
            if mode == "fetched" and rid not in self.seenm[m]:
                bad += self.feed("DELIVER %s %s" % (m, rid))      # it fetches it by name: a delivery
            self.pending_head, self.noted = (m, rid, mode), False
        elif kind == "UNFETCHED":
            if not (self.pending_head == (a[0], a[1], "unfetched") and a[1] not in self.seenm[a[0]]):
                bad.append("8.1: %s counted %s as a re-root named and not delivered, and it has its bytes or no HEAD named it" % (a[0], a[1]))
            self.noted = True
        elif kind == "DELIVER":
            m, rid = a
            self.seenm[m].add(rid)
            form = self.w.passes(rid, self.base[m], self.known[m])
            # A re-root it can't move to (4.3, 8.1): its base's keys did not sign it though
            # it is above; or they did, and it outranks the machine's last re-root, and
            # ordinary entries the machine holds stand above it.
            # 4.3 (draft 34): above its own last re-root and it can't move to it (keys, form,
            # or not above an entry it holds): it can't be an old one. At or below: nothing.
            stuck = self.w.above(rid, self.base[m]) and (form is None or not self.w.above(rid, self.head[m]))
            # The alarm is for a refusal under the four steps only (draft 35): a re-root it
            # dropped for good, or that a veto in force covers, is known already and raises none.
            known = rid in self.dropped[m] or (form in HELD and any(k in self.vetoed[m] for k in self.w.void_keys(rid, form)))
            if stuck and not known and rid not in self.past[m] and (m, rid) not in self.alarmed:
                self.owed_alarm.append((m, rid))
            if form in HELD and rid not in self.given[m]:
                # 4.3, "at most one per approving key": one that shares a key with a held
                # re-root the machine has is refused, and is not held.
                live = [r for r in self.given[m] if r not in self.dropped[m]
                        and self.w.passes(r, self.base[m], self.known[m]) in HELD]
                if any(set(self.w.r[r][1]) & set(self.w.r[rid][1]) for r in live):
                    return bad
                if not self.w.above(rid, self.head[m]):
                    return bad                  # step 1: not above its head, so not held
            if rid not in self.given[m]:
                self.athead[(m, rid)] = self.w.r[rid][5] == self.head[m]
                # 4.3 step 2: a held form of its base, above its head, sharing no key with
                # one it holds, that no veto in force covers and that it has not dropped, IS
                # held. (The round-2 audit: nothing owed a HOLD, so a machine that refused
                # such a re-root for a veto that had ended was faulted by nothing: with
                # nothing held, no time passes in a trace and C24's APPLY never came due.)
                # (Under the spec's rule only: the runs that judge an older rule or an
                # option not adopted keep their own first fault.)
                if self.b == "keep" and form in HELD and rid not in self.dropped[m] \
                        and not any(k in self.vetoed[m] for k in self.w.void_keys(rid, form)):
                    self.owed_hold.add((m, rid))
            self.given[m].setdefault(rid, 0)
            if form == "two" and self.w.above(rid, self.head[m]):
                self.owed.append((m, rid))
            if form in HELD and any(k in self.vetoed[m] for k in self.w.void_keys(rid, form)):
                self.dropped[m].add(rid)
        elif kind == "TICK":
            for rid in self.given[a[0]]:
                self.given[a[0]][rid] += 1
        elif kind == "VETO":
            self.veto(a[0], a[1])
        elif kind == "PUBLISH":
            hub, _, key = a[0].partition(":")
            if hub in self.w.hubs and hub not in self.w.hostile and a[0] not in self.published:
                self.owed_pass |= {(hub, h + ":" + key) for h in self.w.hubs if h != hub}
            self.published.add(a[0])
        elif kind == "PASS":
            self.owed_pass.discard((a[0], a[1]))
        elif kind == "HUBS":
            m = a[0]
            for key in sorted(self.published):
                self.veto(m, key)
            for rid, t in self.given[m].items():
                if t >= HOLD:
                    self.asked[m].add(rid)
                    if self.w.passes(rid, self.base[m], self.known[m]) in HELD and not self.w.above(rid, self.head[m]):
                        self.dropped[m].add(rid)        # the four steps again: no longer above
            self.owe_applies(m)
        elif kind == "APPLY":
            m, rid = a
            form = self.w.passes(rid, self.base[m], self.known[m]) if rid in self.given[m] else None
            if rid not in self.given[m]:
                bad.append("C1a: %s applied %s, which it was never given" % (m, rid))
            elif form in HELD and rid in self.dropped[m] and not any(k in self.vetoed[m] for k in self.w.void_keys(rid, form)):
                bad.append("C19b/C21: %s applied the held re-root %s, which it had dropped for an entry on its prev" % (m, rid))
            elif form is None:
                bad.append("C5b/C5g: %s applied %s, whose approvers or co-signer are not its base's" % (m, rid))
            elif not self.w.above(rid, self.head[m]):
                bad.append("C5e: %s applied %s, which is not above its head" % (m, rid))
            elif form in HELD:
                if rid in self.dropped[m]:
                    bad.append("C18c/C19: %s applied the held re-root %s after a veto of its approving key" % (m, rid))
                elif self.given[m][rid] < HOLD:
                    bad.append("C18b: %s applied the held re-root %s before its hold had run" % (m, rid))
                elif rid not in self.asked[m]:
                    bad.append("C20x: %s applied the held re-root %s without asking the hubs after its hold" % (m, rid))
            self.owed = [x for x in self.owed if x != (m, rid)]
            self.owed_apply = {x for x in self.owed_apply if x[0] != m}
            if not bad:
                self.known[m] |= set(self.w.r[rid][4])
                self.past[m].add(rid)
                # 4.3 (draft 39): the conflict alarms are counted since the last re-root.
                self.alarmed = {x for x in self.alarmed if x[0] != m}
                carried_over = sorted(self.vheld.get(m, ()))
                self.hubs_after = {k: v for k, v in self.hubs_after.items() if k[0] != m}
                self.frozen.discard(m)          # a re-root ends the freeze (4.3)
                self.ogiven[m] = set()
                self.base[m] = self.head[m] = rid
                self.holding[m] = set()
                self.given[m], self.asked[m], self.vetoed[m], self.dropped[m] = {}, set(), set(), set()
                self.vetoed[m] = set(self.w.listed(rid))    # exactly what the re-root carries (draft 46)
                for v in carried_over:          # and any it was given for this very re-root as base
                    self.veto(m, v)

        elif kind == "FREEZE":
            m = a[0]
            if self.w.fork_parent(self.head[m], self.base[m], self.ogiven.get(m, ())) is None:
                bad.append("C4c: %s froze without a fork proof that counts" % m)
            else:
                self.frozen.add(m)
        elif kind == "ALARM" and a[1] == "held":
            self.owed_shown = [x for x in self.owed_shown if x != (a[0], a[2])]
        elif kind == "ALARM":
            if self.pending_head and self.pending_head[:2] == (a[0], a[2]) and self.head_due(a[0], a[2]):
                pass                            # the HEAD's alarm (8.1)
            elif (a[0], a[2]) not in self.owed_alarm:
                bad.append("4.3: %s raised the re-root conflict alarm for %s, which is at or below its own last re-root, or which it could move to, or which it dropped or a veto covers, or for which it has raised it already" % (a[0], a[2]))
            self.alarmed.add((a[0], a[2]))
            self.owed_alarm = [x for x in self.owed_alarm if x != (a[0], a[2])]
        elif kind == "HUBLIST":
            self.w.hubs = tuple(a)
        elif kind == "HOSTILE":
            self.w.hostile = tuple(a)
        elif kind == "FORMS":
            self.w.allowed = set(a)
        elif kind == "ASK":
            m, hub = a[0], a[1]
            for key in ([] if a[2] == "-" else a[2].split(",")):
                self.veto(m, key)
            for rid, t in self.given[m].items():
                if t >= HOLD:
                    got = self.hubs_after.setdefault((m, rid), set())
                    got.add(hub)
                    if len(got) > len(self.w.hubs) // 2:
                        self.asked[m].add(rid)
                        if self.w.passes(rid, self.base[m], self.known[m]) in HELD and not self.w.above(rid, self.head[m]):
                            self.dropped[m].add(rid)
            self.owe_applies(m)
        elif kind == "BADOBJ":
            pass                                # an objection by a key that is not the base's: nothing
        elif kind == "DROP":
            self.holding[a[0]].discard(a[1])
            if a[1] not in self.dropped[a[0]]:
                # Was it dropped for a veto that has ENDED? Then say so: the rule broken is
                # 4.3's "a veto ends when a re-root drops either key", not C24.
                ended = [v for v in sorted(self.vheld.get(a[0], ())) if not v.startswith("obj:")
                         and v.split("@")[0] in self.w.r[a[1]][1]
                         and v.split("@")[0] not in self.vetoed[a[0]]
                         and self.w.counts(v, self.base[a[0]], self.past[a[0]], True, True)]
                if ended:
                    bad.append("4.3: %s dropped the held re-root %s for the veto %s of an older base, which its last re-root does not carry: only the re-root's list keeps a veto in force across it" % (a[0], a[1], ended[0]))
                else:
                    bad.append("C24: %s dropped the held re-root %s with no veto, objection, entry or failed check" % (a[0], a[1]))
        elif kind == "RESTART":
            # What is on disk stays (held re-roots with their time, vetoes, what was
            # dropped). The hubs' answers do not: "the answers that have come are kept in
            # memory only: a machine that restarts asks every hub again" (4.3, draft 39).
            # So an APPLY after a restart needs answers that came after it. (The round-2
            # audit, R1: this branch did nothing, and such an APPLY was not faulted.)
            m = a[0]
            self.asked[m] = set()
            self.hubs_after = {k: v for k, v in self.hubs_after.items() if k[0] != m}
        elif kind == "HOLD":
            m, rid = a
            self.holding[m].add(rid)
            self.owed_hold.discard((m, rid))
            self.owed_shown.append((m, rid))
            if rid not in self.given[m]:
                bad.append("4.3: %s holds %s, which shares an approving key with a re-root it holds, or is not above its head" % (m, rid))
            if self.w.passes(rid, self.base[m], self.known[m]) not in HELD:
                bad.append("C5b/C5g: %s holds %s to apply it later, and its approvers or co-signer are not its base's (or its form needs no hold)" % (m, rid))
        elif kind in ("REFUSE", "ASIDE", "KEEP"):
            pass
        else:
            raise ValueError("unknown trace line: " + line)
        return bad

    def canon(self):
        return (tuple(sorted(self.base.items())), tuple(sorted(self.head.items())),
                tuple(sorted((m, tuple(sorted((r, min(t, HOLD)) for r, t in g.items()))) for m, g in self.given.items())),
                tuple(sorted((m, tuple(sorted(v))) for m, v in self.asked.items())),
                tuple(sorted((m, tuple(sorted(v))) for m, v in self.vetoed.items())),
                tuple(sorted((m, tuple(sorted(v))) for m, v in self.dropped.items())),
                tuple(sorted(self.published)), tuple(sorted(self.owed_acc)), tuple(sorted(self.frozen)),
                tuple(sorted((m, tuple(sorted(g))) for m, g in self.ogiven.items())),
                tuple(sorted((m, tuple(sorted(g))) for m, g in self.carried.items())), tuple(sorted(self.alarmed)), tuple(sorted(self.owed_apply)),
                tuple(sorted((m, tuple(sorted(v))) for m, v in self.past.items())),
                tuple(sorted((m, tuple(sorted(v))) for m, v in self.seenm.items())), tuple(sorted((m, tuple(sorted(v))) for m, v in self.holding.items())),
                tuple(sorted((k, tuple(sorted(v))) for k, v in self.hubs_after.items())),
                tuple(sorted(k for k, v in self.athead.items() if v)))


MUTATIONS = {
    "alarm-for-a-reroot-below-its-own": "a delivered re-root at or below the machine's own last re-root, which it refuses, raises the conflict alarm",
    "no-head-alarm": "a peer's HEAD naming a re-root the machine has and cannot move to raises no alarm",
    "head-alarm-for-a-peer-behind": "a HEAD naming a re-root in the machine's own past raises the alarm (every machine ahead of a sleeper would alarm)",
    "head-alarm-for-a-held-reroot": "a HEAD naming a re-root the machine is holding raises the alarm",
    "head-alarm-with-no-bytes": "a HEAD naming a re-root nobody delivers raises the alarm (a peer could raise alarms at will)",
    "unfetched-head-not-counted": "a HEAD naming a re-root nobody delivers is not counted",
    "alarm-for-a-dropped-reroot": "a re-root the machine dropped for good, offered again and refused, raises the conflict alarm",
    "no-alarm-for-bad-keys-below-its-head": "a re-root above its own last re-root with keys that are not its base's raises the alarm only if it is also above its head (the model before draft 34)",
    "held-applied-at-once": "a one-token re-root is applied without its hold",
    "veto-ignored": "a held re-root is applied though a veto of its approving key arrived",
    "veto-forgotten-on-return": "a re-root dropped for a veto is taken again when it is offered later",
    "hub-answers-survive-a-restart": "after a restart a held re-root is applied on the hubs' answers from before it",
    "veto-revives-on-a-relist": "a veto that ended when a re-root dropped its key is in force again when a later re-root lists the key (the list is not authoritative)",
    "no-hub-exchange": "a held re-root is applied at the end of its hold without asking the hubs",
    "dropped-key-accepted": "a re-root approved by a key the machine's base no longer lists is applied",
    "lower-epoch-applied": "a re-root that is not above the head is applied",
    "held-kept-over-an-entry": "a held re-root is kept, and later applied, though an entry was accepted on its prev (the rule as written)",
    "entry-on-a-held-prev-accepted": "under option (b): an ordinary entry on the prev of a held re-root is accepted",
    "set-aside-is-for-good": "under option (b): an entry set aside is not taken again when the held re-root has left",
    "no-freeze-here": "a fork proof that counts does not freeze the machine (with re-roots about)",
    "frozen-accepts": "a frozen machine accepts an ordinary entry",
    "frozen-refuses-a-reroot": "a frozen machine refuses the re-root that would end its freeze",
    "retired-signer-accepted": "a re-root co-signed by a signer key that the machine's re-root retired is applied",
    "new-signer-with-one-token": "a re-root naming a brand-new signer key is held and applied with one token",
    "new-signer-at-once": "a re-root naming a brand-new signer key is applied without its hold",
    "carried-removal-forgotten": "a machine admits a member its re-root's state lists though an entry it held removed it",
    "replaced-key-comes-back": "the old identity of a key replacement is not carried: a re-root that lists it again has it admitted",
    "veto-lost-on-restart": "a veto, and what was dropped for it, is forgotten when the machine restarts",
    "hold-finished-by-a-restart": "a restart ends a hold early, hub exchange and all",
    "no-conflict-alarm": "a re-root above its own that its base's keys did not sign raises no alarm",
    "any-objection-counts": "an objection by a key that is not a signer key of the base drops the re-root",
    "held-silently": "a held re-root is held with no alarm (the owner's chance to veto)",
    "one-hub-is-enough": "a held re-root is applied after one hub's answer where more than half are needed",
    "form-not-allowed-applied": "a held form whose hold is 0 in the base is held and applied",
    "recovery-key-reused": "a re-root approved by the recovery key and listing that same key is applied",
    "draft24-drop-under-k": "draft 24's rule kept: a held re-root is dropped for an entry on its prev, and says so",
    "draft24-drop-silently": "the same with no DROP line: the held re-root is forgotten and never applied",
    "two-held-by-one-key": "a second held re-root by one approving key is held beside the first",
    "hold-restarts-on-a-second-delivery": "a hold starts again from zero whenever the re-root is delivered again",
    "old-base-veto-honoured": "a veto made for an earlier base is honoured after a re-root",
"veto-object-outlives-its-base": "a veto object of an older base stays in force across a re-root that keeps both keys though the re-root does not carry it (draft 26's rule)",
    "alarm-list-kept-across-a-reroot": "the conflict alarm for a re-root is not raised again after a re-root is applied (the model's own rule before the audit)",
    "veto-ends-with-its-base": "a veto the re-root carries is not in force after it is applied (draft 25's rule)",
    "hub-keeps-a-veto": "a hub that receives a veto does not pass it to the other hubs",
    "held-blocks-two-tokens": "a held re-root with a higher epoch makes the machine refuse a two-token re-root",
}


class Machine:
    def __init__(self, name, world, mutation=None, held_counts=False, tie_rule=True, option_b=False):
        self.name, self.w, self.m, self.b = name, world, mutation, option_b
        self.held_counts, self.tie_rule = held_counts, tie_rule
        self.base = self.head = None
        self.held = {}                          # id -> ticks
        self.asked = set()
        self.vetoed = set()
        self.dropped = set()
        self.refused = set()                    # ordinary entries set aside while it held a re-root on their prev
        self.aside = set()                      # those still waiting
        self.athead = set()                     # held re-roots whose prev was its head when they arrived
        self.seen = set()                       # everything it was ever given
        self.kept = set()                       # ordinary entries it holds off its chain
        self.known = set()                      # every signer key a state it held named
        self.carried = set()                    # the carried-removal list (4.3): never shrinks
        self.alarmed = set()
        self.frozen = False
        self.hubs_after = {}                    # held re-root -> hubs that answered after its hold
        self.past = set()                       # the re-roots it has had as its last
        self.ghost = {}                         # one mutation: held re-roots it forgot, and their time
        self.vetoes_before = {}                 # re-root -> the vetoes it had been given when it applied it
        self.hubs_at_first_ask = None

    def above(self, a, b):
        if self.tie_rule:
            return self.w.above(a, b)
        return self.w.r[a][0] > self.w.epoch(b)

    def step1(self, rid):
        if self.m == "lower-epoch-applied":
            return True
        if not self.above(rid, self.head):
            return False
        if self.held_counts or self.m == "held-blocks-two-tokens":
            return all(self.above(rid, h) for h in self.held if h != rid)
        return True

    def form(self, rid):
        if self.frozen and self.m == "frozen-refuses-a-reroot":
            return None
        known = set() if self.m == "retired-signer-accepted" else self.known
        f = self.w.passes(rid, self.base, known)
        if self.m == "retired-signer-accepted" and f == "new" and self.w.r[rid][2] in self.known:
            f = "two"
        if f is None and self.m == "new-signer-with-one-token" and self.w.r[rid][2] not in self.known \
                and len(self.w.r[rid][1]) == 1 and self.w.r[rid][1][0] in self.w.r[self.base][3]:
            f = "new"
        if f == "new" and self.m == "new-signer-at-once":
            f = "two"
        if f is None and self.m == "form-not-allowed-applied" and len(self.w.r[rid][1]) == 1 \
                and self.w.r[rid][1][0] in self.w.r[self.base][3] and "rk" not in self.w.r[rid][3]:
            f = "held"
        if f is None and self.m == "recovery-key-reused" and "rk" in self.w.r[rid][1] and "rk" in self.w.r[rid][3]:
            f = "held"
        if f is None and self.m == "dropped-key-accepted" and len(self.w.r[rid][3]) >= 2:
            f = "two" if len(self.w.r[rid][1]) == 2 else "held"
        return f

    def apply(self, rid, emit):
        emit("> APPLY %s %s" % (self.name, rid))
        self.vetoes_before[rid] = tuple(sorted(v for v in self.seen if v.startswith("veto:")))
        self.kept, self.frozen = set(), False
        self.past.add(rid)
        if self.m != "alarm-list-kept-across-a-reroot":
            self.alarmed = set()                # counted since the last re-root (4.3, draft 39)
        self.ghost = {}
        self.hubs_after = {}
        self.known |= set(self.w.r[rid][4])
        self.base = self.head = rid
        self.held, self.asked, self.vetoed, self.dropped = {}, set(), set(), set()
        # The vetoes in force from older bases are EXACTLY those the re-root carries
        # (draft 46); an object on disk counts only if it is for this re-root as base.
        self.vetoed = {k for k in (self.cnt(v[5:], rid) for v in self.seen if v.startswith("veto:")) if k}
        if self.m != "veto-ends-with-its-base":
            self.vetoed |= self.w.listed(rid)
        if self.m == "veto-revives-on-a-relist":
            # The mistake the first audit found on both sides: a veto object it holds counts
            # again as soon as a re-root's admin list has both its keys, whatever happened between.
            for v in self.seen:
                if v.startswith("veto:") and not v[5:].startswith("obj:"):
                    vetoed, _, by = v[5:].split("@")
                    if vetoed in self.w.r[rid][3] and by in self.w.r[rid][3]:
                        self.vetoed.add(vetoed)

    def cnt(self, v, base=None):
        return self.w.counts(v, base or self.base, self.past, True, self.m == "veto-object-outlives-its-base")

    def try_held(self, emit):
        for rid in sorted(self.held):
            ready = self.held[rid] >= HOLD and (rid in self.asked or self.m == "no-hub-exchange")
            if ready and self.form(rid) and self.step1(rid):
                self.apply(rid, emit)
                return
            if ready and not self.step1(rid):
                # The four steps again at the hold's end: no longer above what it holds.
                del self.held[rid]
                self.dropped.add(rid)
                emit("> DROP %s %s" % (self.name, rid))
                return

    def take(self, oid, emit):
        """An ordinary entry that extends the head: accepted, or set aside (option (b))."""
        prev = self.w.o[oid][0]
        live = [h for h in self.held if self.w.r[h][5] == prev]
        block = live if self.b is True else [h for h in live if h in self.athead] if self.b == "narrow" else []
        if block and self.m != "entry-on-a-held-prev-accepted":
            emit("> ASIDE %s %s" % (self.name, oid))    # and it asks the sender GET_HELD
            self.refused.add(oid)
            if self.m != "set-aside-is-for-good":
                self.aside.add(oid)
            return
        self.aside.discard(oid)
        self.head = oid
        emit("> ACCEPT %s %s" % (self.name, oid))
        if self.m == "draft24-drop-silently":
            for h in live:
                self.ghost[h] = self.held.pop(h)
        if (self.b is False and self.m != "held-kept-over-an-entry") or self.m == "draft24-drop-under-k":
            for h in live:
                del self.held[h]
                self.dropped.add(h)
                emit("> DROP %s %s" % (self.name, h))

    def retry(self, emit):
        """A held re-root left: entries set aside for it are taken again."""
        for oid in sorted(self.aside):
            prev, epoch, key = self.w.o[oid]
            if prev == self.head and epoch == self.w.epoch(self.head) + 1 and key == self.w.r[self.base][4][0]:
                self.take(oid, emit)
        self.aside = {x for x in self.aside if self.w.base_of(x) == self.base}

    def step(self, ev, published):
        lines = self.step_inner(ev, published)
        if lines:
            self.retry(lines.append)
            if self.w.members:
                carried = () if self.m == "carried-removal-forgotten" else self.carried
                lines.append("> ADMIT %s %s" % (self.name, ",".join(sorted(self.w.admitted(self.head, self.base, carried))) or "-"))
        return lines

    def step_inner(self, ev, published):
        k, lines = ev[0], []
        emit = lines.append
        if k == "DELIVER" and ev[1] in self.w.o:
            oid = ev[1]
            prev, epoch, key = self.w.o[oid]
            if oid == self.head or oid in self.kept or oid in self.w.chain(self.head):
                return None
            if key != self.w.r[self.base][4][0] or self.w.base_of(oid) != self.base:
                if oid in self.seen:
                    return None
                # Not an entry of its base's chain (it has applied a re-root since): it was
                # given it all the same, and does nothing with it.
                self.seen.add(oid)
                emit("DELIVER %s %s" % (self.name, oid))
                emit("> REFUSE %s %s" % (self.name, oid))
                return lines
            if oid in self.w.rm and not (self.m == "replaced-key-comes-back" and oid in self.w.rk):
                self.carried.add(self.w.rm[oid])        # a valid removal it holds, on any branch; and the OLD identity of a key replacement (draft 39)
            if prev != self.head or epoch != self.w.epoch(self.head) + 1 or self.frozen:
                # Not the next entry: kept, and looked at as half of a fork proof (4.1).
                emit("DELIVER %s %s" % (self.name, oid))
                self.seen.add(oid)
                if self.frozen and self.m == "frozen-accepts" and prev == self.head:
                    self.head = oid
                    emit("> ACCEPT %s %s" % (self.name, oid))
                    return lines
                self.kept.add(oid)
                emit("> KEEP %s %s" % (self.name, oid))
                if not self.frozen and self.m != "no-freeze-here" \
                        and self.w.fork_parent(self.head, self.base, self.kept) is not None:
                    self.frozen = True
                    emit("> FREEZE %s" % self.name)
                return lines
            emit("DELIVER %s %s" % (self.name, oid))
            self.seen.add(oid)
            if self.m == "set-aside-is-for-good" and oid in self.refused:
                emit("> REFUSE %s %s" % (self.name, oid))
                return lines
            self.take(oid, emit)
            return lines
        if k == "DELIVER":
            rid = ev[1]
            emit("DELIVER %s %s" % (self.name, rid))
            self.seen.add(rid)
            form = self.form(rid)
            if rid in self.held and self.m == "hold-restarts-on-a-second-delivery" and self.held[rid] > 0:
                self.held[rid] = 0
                self.asked.discard(rid)
                self.hubs_after.pop(rid, None)
                return lines
            if rid == self.head or rid in self.held:
                return None
            if (rid in self.dropped and self.m != "veto-forgotten-on-return") or form is None or not self.step1(rid):
                emit("> REFUSE %s %s" % (self.name, rid))
                # A re-root it can't move to: a peer may be on it (the re-root conflict alarm).
                stuck = self.w.above(rid, self.base) and (form is None or not self.w.above(rid, self.head)) \
                    or (self.m == "alarm-for-a-reroot-below-its-own" and form is None)
                if self.m == "no-alarm-for-bad-keys-below-its-head" and form is None and not self.w.above(rid, self.head):
                    stuck = False
                if rid in self.dropped or (form is not None and any(k2 in self.vetoed for k2 in self.w.void_keys(rid, form))):
                    stuck = self.m == "alarm-for-a-dropped-reroot"     # known already: no alarm (draft 35)
                if stuck and rid not in self.past \
                        and rid not in self.alarmed and self.m != "no-conflict-alarm":
                    self.alarmed.add(rid)
                    emit("> ALARM %s conflict %s" % (self.name, rid))
            elif form == "two" or self.m == "held-applied-at-once":
                self.apply(rid, emit)
            elif any(k2 in self.vetoed for k2 in self.w.void_keys(rid, form)) and self.m not in ("veto-ignored", "veto-forgotten-on-return"):
                self.dropped.add(rid)
                emit("> REFUSE %s %s" % (self.name, rid))
            elif any(set(self.w.r[h][1]) & set(self.w.r[rid][1]) for h in self.held) and self.m != "two-held-by-one-key":
                emit("> REFUSE %s %s" % (self.name, rid))       # one per approving key
            else:
                self.held[rid] = 0
                if self.w.r[rid][5] == self.head:
                    self.athead.add(rid)
                emit("> HOLD %s %s" % (self.name, rid))
                if self.m != "held-silently":
                    emit("> ALARM %s held %s" % (self.name, rid))
        elif k == "HEAD":
            # 8.1 (draft 36): a peer's HEAD names rid as its last re-root. The machine fetches it
            # by name if it lacks the bytes (a delivery), and then raises the conflict alarm, once
            # for each re-root, if it has the bytes and rid is not its own last re-root, not in
            # its own past, and not held by it now.
            rid, fetched = ev[1], ev[2]
            emit("HEAD %s %s %s" % (self.name, rid, "fetched" if fetched else "unfetched"))
            if rid not in self.seen:
                if fetched:
                    lines += (self.step_inner(("DELIVER", rid), published) or [None])[1:]
                elif self.m != "unfetched-head-not-counted":
                    emit("> UNFETCHED %s %s" % (self.name, rid))
            m = self.m
            due = (rid in self.seen or m == "head-alarm-with-no-bytes") and rid != self.base \
                and (rid not in self.past or m == "head-alarm-for-a-peer-behind") \
                and (rid not in self.held or m == "head-alarm-for-a-held-reroot")
            if due and rid not in self.alarmed and m not in ("no-head-alarm", "no-conflict-alarm"):
                self.alarmed.add(rid)
                emit("> ALARM %s conflict %s" % (self.name, rid))
        elif k == "TICK":
            clocks = dict(self.held, **self.ghost)
            if not clocks or all(t >= HOLD for t in clocks.values()):
                return None
            emit("TICK %s" % self.name)
            for rid in self.held:
                self.held[rid] += 1
            for rid in self.ghost:
                self.ghost[rid] += 1
            if self.m == "no-hub-exchange":
                self.try_held(emit)
        elif k == "BADOBJ":
            rid = ev[1]
            if rid not in self.held:
                return None
            emit("BADOBJ %s %s" % (self.name, rid))
            if self.m == "any-objection-counts":
                del self.held[rid]
                self.dropped.add(rid)
                emit("> DROP %s %s" % (self.name, rid))
        elif k == "RESTART":
            if not (self.held or self.vetoed or self.dropped):
                return None
            emit("RESTART %s" % self.name)
            if self.m != "hub-answers-survive-a-restart":
                self.asked = set()              # it asks the hubs again after a restart
                self.hubs_after = {}
            if self.m == "veto-lost-on-restart":
                self.vetoed, self.dropped = set(), set()
            if self.m == "hold-finished-by-a-restart":
                self.held = {r: HOLD for r in self.held}
                self.asked = set(self.held)
        elif k == "ASK":
            hub = ev[1]
            answer = [] if hub in self.w.hostile else sorted(x.split(":", 1)[1] for x in published if x.startswith(hub + ":"))
            ended = [r for r, t in self.held.items() if t >= HOLD and hub not in self.hubs_after.get(r, ())]
            new = [self.cnt(v) for v in answer]
            if not ended and not (set(x for x in new if x) - self.vetoed):
                return None
            emit("ASK %s %s %s" % (self.name, hub, ",".join(answer) or "-"))
            if ended and self.hubs_at_first_ask is None:
                # What every hub held when it first asked after a hold ended (for a goal).
                self.hubs_at_first_ask = tuple(sorted(published))
            self.seen.update("veto:" + k2 for k2 in answer)
            for key in [x for x in new if x]:
                self.vetoed.add(key)
                if self.m != "veto-ignored":
                    for rid in [h for h in self.held if key in self.w.void_keys(h, self.form(h))]:
                        del self.held[rid]
                        self.dropped.add(rid)
                        emit("> DROP %s %s" % (self.name, rid))
            need = 1 if self.m == "one-hub-is-enough" else len(self.w.hubs) // 2 + 1
            for rid in [r for r, t in self.held.items() if t >= HOLD]:
                got = self.hubs_after.setdefault(rid, set())
                got.add(hub)
                if len(got) >= need:
                    self.asked.add(rid)
            self.try_held(emit)
        elif k in ("VETO", "HUBS"):
            given = [ev[1]] if k == "VETO" else sorted(published)
            honoured = lambda v: v.split("@")[0] if self.m == "old-base-veto-honoured" and not v.startswith("obj:") \
                else self.cnt(v)
            if k == "VETO" and "veto:" + ev[1] in self.seen and (honoured(ev[1]) is None or honoured(ev[1]) in self.vetoed):
                return None
            emit("VETO %s %s" % (self.name, ev[1]) if k == "VETO" else "HUBS %s" % self.name)
            self.seen.update("veto:" + k2 for k2 in given)
            for key in [honoured(v) for v in given if honoured(v) is not None]:
                self.vetoed.add(key)
                if self.m != "veto-ignored":
                    for rid in [h for h in self.held if key in self.w.void_keys(h, self.form(h))]:
                        del self.held[rid]
                        self.dropped.add(rid)
                        emit("> DROP %s %s" % (self.name, rid))
            if k == "HUBS":
                self.asked |= {r for r, t in self.held.items() if t >= HOLD}
                self.try_held(emit)
        return lines

    def canon(self):
        return (self.base, self.head, tuple(sorted((r, min(t, HOLD)) for r, t in self.held.items())),
                tuple(sorted(self.asked)), tuple(sorted(self.vetoed)), tuple(sorted(self.dropped)),
                tuple(sorted(self.refused)), tuple(sorted(self.aside)), tuple(sorted(self.athead)),
                tuple(sorted(self.seen)), tuple(sorted(self.kept)), self.frozen, tuple(sorted(self.carried)),
                tuple(sorted(self.alarmed)), tuple(sorted((k, tuple(sorted(v))) for k, v in self.hubs_after.items())),
                tuple(sorted(self.past)), tuple(sorted((k, min(v, HOLD)) for k, v in self.ghost.items())),
                tuple(sorted(self.vetoes_before.items())), self.hubs_at_first_ask)


# The base: three tokens, of which t3 is the stolen one; signer keys s1 (active), s2.
E0 = ("e0", 0, "-", "s1", "t1,t2,t3", "s1,s2")


class Config:
    def __init__(self, name, reroots, vetoes=("t3@e0@t1",), machines=("m1", "m2"), ords=()):
        self.name, self.reroots, self.vetoes, self.machines = name, [E0] + reroots, vetoes, machines
        self.ords = list(ords)
        # C26: machines given the same things end on the same last re-root, EXCEPT in the
        # ends a world names here (each a set of last re-roots the spec says may stand
        # side by side). Any other pair of ends fails.
        self.ends = []
        self.restarts = False
        self.heads = False                      # peers' HEAD frames naming each re-root, fetched or not
        self.badobj = ()                        # re-roots a key that is not the base's objects to
        self.hubs, self.hostile, self.forms = (), (), None
        self.carry = True
        self.lists = {}                         # re-root -> the vetoes it carries ("key@by")


OWNER = ("own", 5, "t1,t2", "s1", "t1,t2,t4", "s1,s2")       # two tokens: drops t3
CONFIGS = [
    Config("A: the owner's two-token re-root and the thief's held one at a HIGHER epoch, either first",
           [OWNER, ("thief", 9, "t3", "s1", "t3,tx", "s1,s2")]),
    Config("B: the same at the SAME epoch, the thief's with the higher entry id (it wins the tie)",
           [OWNER, ("zthief", 5, "t3", "s1", "t3,tx", "s1,s2")]),
    Config("C: the thief's at the same epoch with the lower entry id",
           [OWNER, ("athief", 5, "t3", "s1", "t3,tx", "s1,s2")]),
    Config("D: two two-token re-roots from one base at the same epoch (C15b with a tie), either first",
           [OWNER, ("own2", 5, "t1,t2", "s1", "t1,t2,t5", "s1,s2")], vetoes=()),
    Config("E: two two-token re-roots at different epochs, either first (C15b)",
           [OWNER, ("own9", 9, "t1,t2", "s1", "t1,t2,t5", "s1,s2")], vetoes=()),
    Config("F: only held re-roots: the thief's and, after the thief vetoed nothing, the owner's one-token one; vetoes of each",
           [("h1", 5, "t1", "s1", "t1,t2", "s1,s2"), ("h3", 7, "t3", "s1", "t3,tx", "s1,s2")], vetoes=("t1@e0@t3", "t3@e0@t1")),
]


# Family 6: the owner has one usable token (t1) and replaces a compromised active signer
# (s1) by a held re-root co-signed by the standby key (s2). The compromised signer signs
# ordinary entries with s1; it needs no token (a binding of its own machine).
H1 = ("h1", 100, "t1", "s2", "t1,t9", "s2,s3", "e0")
H2 = ("h2", 200, "t1", "s2", "t1,t9", "s2,s3", "x1")
SIGNER = Config("G: the owner's held re-root against a compromised signer's entries on its prev, twice",
                [H1, H2], vetoes=(), machines=("m1",), ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
SIGNER2 = Config("H: the same with two machines (who gets which first)",
                 [H1], vetoes=(), ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
# The cost of option (b): a thief's held re-root (t3), an honest entry on its prev, the
# owner's veto. With three tokens, and with two (the owner t1, the thief t2).
THIEF3 = Config("I: a thief's held re-root, an honest entry on its prev, the owner's veto (three tokens)",
                [("ht", 100, "t3", "s1", "t3,tx", "s1,s2", "e0")], vetoes=("t3@e0@t1",), machines=("m1",),
                ords=[("x1", "e0", 1, "s1")])
E0_TWO = ("e0", 0, "-", "s1", "t1,t2", "s1,s2")
THIEF2 = Config("J: the same in a network of two tokens (the owner's t1, the thief's t2)",
                [("ht", 100, "t2", "s1", "t2,tx", "s1,s2", "e0")], vetoes=("t2@e0@t1",), machines=("m1",),
                ords=[("x1", "e0", 1, "s1")])
THIEF2.reroots[0] = E0_TWO
# Q3: a held re-root built with an epoch no higher than its own prev's (no honest tool
# does that: it takes the highest epoch it knows plus 2^40). The machine is behind, holds
# it, catches up, and at the hold's end it is no longer above what the machine holds.
LOW = Config("K: a held re-root built with its prev's own epoch, at a machine that is behind (Q3)",
             [("hq", 1, "t1", "s1", "t1,t9", "s1,s2", "x1")], vetoes=(), machines=("m1",),
             ords=[("x1", "e0", 1, "s1")])
# F4 (the second reader): a stolen token WITH a signer key builds a held re-root on an OLD
# entry; a machine that is behind catches up to it and meets the next entry.
OLD = Config("L: a thief's held re-root built on an old entry, at a machine that is behind (F4)",
             [("ht", 100, "t3", "s1", "t3,tx", "s1,s2", "x1")], vetoes=("t3@e0@t1",), machines=("m1",),
             ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
OLD2 = Config("M: the same with a second machine, and no veto (do they end alike?)",
              [("ht", 100, "t3", "s1", "t3,tx", "s1,s2", "x1")], vetoes=(),
              ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
LOW2 = Config("N: a held re-root that fails its re-check at the hold's end, with an entry set aside for it",
              [("hq", 1, "t1", "s1", "t1,t9", "s1,s2", "x1")], vetoes=(), machines=("m1",),
              ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
SAMEKEY = Config("P: two held re-roots by one key (each machine holds the one it got first) and an entry on their prev",
                 [("h1", 100, "t1", "s2", "t1,t9", "s2,s3", "e0"), ("h1b", 150, "t1", "s2", "t1,t8", "s2,s3", "e0")],
                 vetoes=(), ords=[("x1", "e0", 1, "s1")])
# G3 (the second reader): the low-built re-root with TWO machines, one behind and one not.
LOWTWO = Config("K2: the low-built held re-root with two machines, one of them behind",
                [("hq", 1, "t1", "s1", "t1,t9", "s1,s2", "x1")], vetoes=(), ords=[("x1", "e0", 1, "s1")])
FAMILY6 = [SIGNER, SIGNER2, THIEF3, THIEF2, LOW, OLD, OLD2, LOW2, SAMEKEY]


# Family 1: a fork (the compromised active signer s1 signed x1 and y1 on entry 0) and ONE
# re-root that ends it: two tokens, co-signed by the standby key, built on one branch.
FX = [("x1", "e0", 1, "s1"), ("y1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")]
FORK = Config("R: a fork at entry 0 and one two-token re-root built on one branch (C5c, C5d)",
              [("rr", 100, "t1,t2", "s2", "t1,t2,t3", "s2,s3", "x2")], vetoes=(), ords=FX)
FORKHELD = Config("S: the owner's held re-root, and the signer forks below its prev instead of signing on it",
                  [("h1", 100, "t1", "s2", "t1,t9", "s2,s3", "x1")], vetoes=(), ords=FX)
FAMILY1 = [FORK, FORKHELD]

# Family 3 (section 11's MUST, C15b2 and C15c): two re-roots from one base of FOUR tokens,
# each dropping a token the other used; then a third by two tokens both kept.
E0_FOUR = ("e0", 0, "-", "s1", "t1,t2,t3,t4", "s1,s2")
RA = ("ra", 5, "t1,t2", "s1", "t1,t2,t4", "s1,s2")          # drops t3
RB = ("rb", 9, "t3,t4", "s1", "t2,t3,t4", "s1,s2")          # drops t1
RC = ("rc", 30, "t2,t4", "s1", "t2,t4,t6", "s1,s2")         # two tokens in both, a signer key in both
RACE = Config("T: two re-roots that each drop a token the other used, in either order (the race)",
              [RA, RB], vetoes=())
RACE.reroots[0] = E0_FOUR
JOINED = Config("U: the same, and a third re-root by two tokens both sides kept (C15c)",
                [RA, RB, RC], vetoes=())
JOINED.reroots[0] = E0_FOUR
RX = ("rx", 30, "t2,t3", "s1", "t2,t3,t6", "s1,s2")         # t3 is not in ra's state
NOTJOINED = Config("V: the same, and a third by tokens only ONE side kept",
                   [RA, RB, RX], vetoes=())
NOTJOINED.reroots[0] = E0_FOUR
FAMILY3 = [RACE, JOINED, NOTJOINED]

# Family 4 (C11, C15e): two sides that share tokens and no signer key: a routine re-root
# by the active key s1, and a switch to the standby s2, both from one base; then a third
# naming a BRAND-NEW signer key, with and without an objection by a signer key a side lists.
SA = ("sa", 5, "t1,t2", "s1", "t1,t2,t3", "s1,s5")          # s2 is retired here
SB = ("sb", 9, "t1,t2", "s2", "t1,t2,t3", "s2,s6")          # s1 is retired here
SN = ("sn", 30, "t1,t2", "n1", "t1,t2,t3", "n1,n2")         # brand-new, two tokens
SIDES = Config("W: two re-roots from one base by different signer keys, either first", [SA, SB], vetoes=())
NEWKEY = Config("X: the same, and a third naming a brand-new signer key, no objection (C15e)", [SA, SB, SN], vetoes=())
OBJECT = Config("Y: the same, with an objection by the signer key s1, which one side still lists",
                [SA, SB, SN], vetoes=("obj:sn@s1",))
ONETOKEN = Config("Z: a brand-new signer key with ONE token, and one with a retired key",
                  [("n1t", 30, "t1", "n1", "t1,t9", "n1,n2"), SA, ("old", 40, "t1,t2", "s2", "t1,t2,t3", "s2,s7")],
                  vetoes=(), machines=("m1",))
NEWKEY.badobj = ("sn",)
FAMILY4 = [SIDES, NEWKEY, OBJECT, ONETOKEN]

# Family 9 (C5f, C15d): a removal one machine held and the admin did not know of; a
# re-root whose state still lists the removed machine; and a later one that lists it again.
E0_M = ("e0", 0, "-", "s1", "t1,t2,t3", "s1,s2", "-", "a,b,c")
CARRIED = Config("9: a removal, then two re-roots whose states list the removed member",
                 [("r1", 100, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "e0", "a,b,c"),
                  ("r2", 200, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "r1", "a,b,c,d")],
                 vetoes=(), ords=[("x1", "e0", 1, "s1", "c")])
CARRIED.reroots[0] = E0_M
FORKREMOVE = Config("8: a fork where the OTHER branch removes a member, then a re-root that lists it",
                    [("r1", 100, "t1,t2", "s2", "t1,t2,t3", "s2,s3", "y1", "a,b,c")],
                    vetoes=(), ords=[("x1", "e0", 1, "s1", "c"), ("y1", "e0", 1, "s1")])
FORKREMOVE.reroots[0] = E0_M
# Draft 39: a key replacement (0x04) takes the OLD identity out as a removal does, and a
# re-root that lists it again does not bring it back; the new identity, where a state lists
# it, is admitted. (No state lists both: they share static keys, and 3.3 forbids that.)
REKEYED = Config("10: a key replacement, then a re-root whose state lists the OLD identity and one that lists the new",
                 [("r1", 100, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "e0", "a,b,c"),
                  ("r2", 200, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "r1", "a,b,c2")],
                 vetoes=(), ords=[("x1", "e0", 1, "s1", "c=c2")])
REKEYED.reroots[0] = E0_M
FAMILY9 = [CARRIED, FORKREMOVE, REKEYED]

# Family 5 (C18b, C19a across restarts): a thief's held re-root, the owner's veto, restarts.
RESTARTS = Config("5: a held re-root, a veto of its key, and restarts at any moment",
                  [("h3", 7, "t3", "s1", "t3,tx", "s1,s2")], vetoes=("t3@e0@t1",), machines=("m1",))
RESTARTS.restarts = True
FAMILY5 = [RESTARTS]

# Hubs as separate parties (C20x, C20a, C20d): three hubs, one of them hostile (it answers
# GET_HELD with nothing). The owner's veto of the thief's key reaches hubs one at a time.
THREEHUBS = Config("H3: a thief's held re-root, three hubs of which one withholds, the owner's veto arriving hub by hub",
                   [("ht", 7, "t3", "s1", "t3,tx", "s1,s2")], vetoes=("t3@e0@t1",), machines=("m1",))
THREEHUBS.hubs, THREEHUBS.hostile = ("h1", "h2", "h3"), ("h3",)
# The round-2 audit, R1 (4.3, draft 39): "the answers that have come are kept in memory
# only: a machine that restarts asks every hub again". Three hubs, so two answers are
# needed after the hold: one answer, a restart, one more answer is NOT two.
HUBRESTART = Config("HR: a held re-root, three hubs, and restarts between their answers",
                    [("hr", 7, "t3", "s1", "t3,tx", "s1,s2")], vetoes=(), machines=("m1",))
HUBRESTART.hubs = ("h1", "h2", "h3")
HUBRESTART.restarts = True
# The recovery key (C18d, C18e): a base of two tokens and a recovery key that allows the
# forms "one token and the recovery key" and "the recovery key alone", and not "one token".
E0_RK = ("e0", 0, "-", "s1", "t1,t2,rk", "s1,s2")
RECOVERY = Config("RK: held forms with a recovery key; one form not allowed; a recovery key listed again",
                  [("alone", 10, "rk", "s1", "t7,t8", "s1,s2"), ("with", 20, "t1,rk", "s1", "t1,t9", "s1,s2"),
                   ("one", 30, "t2", "s1", "t2,t9", "s1,s2"), ("reuse", 40, "rk", "s1", "t7,t8,rk", "s1,s2")],
                  vetoes=("rk@e0@t1",), machines=("m1",))
RECOVERY.reroots[0] = E0_RK
RECOVERY.forms = {"with", "alone"}
# G7 (the second reader): a thief's held re-root, the owner's veto of its key, then a
# two-token re-root that KEEPS that key. Does the held one come back, the veto forgotten?
COMEBACK = Config("CB: a held re-root by a key, a veto of the key, then a two-token re-root that keeps the key",
                  [("ht", 100, "t3", "s1", "t3,tx", "s1,s2"), ("keep", 50, "t1,t2", "s1", "t1,t2,t3", "s1,s2")],
                  vetoes=("t3@e0@t1",), machines=("m1",))
# The other half of draft 26's rule: a two-token re-root that DROPS the vetoing token ends
# the veto, and the held re-root by the vetoed key is then held and applied.
COMEBACK.lists = {"keep": ("t3@t1",)}      # draft 46: the re-root carries the veto
GONE = Config("CD: a held re-root by a key, a veto of the key, then a two-token re-root that drops the vetoing token",
              [("ht", 100, "t3", "s1", "t3,tx", "s1,s2"), ("drop", 50, "t1,t2", "s1", "t2,t3,t4", "s1,s2")],
              vetoes=("t3@e0@t1",), machines=("m1",))
# The conflict alarm on a delivery (4.3, draft 34): `bad` and `low` are signed by keys that are
# not the base's. With entries x1 and x2 held, `bad` (epoch 1) is above the machine's last
# re-root and not above its head: it can't be an old one, and raises the alarm. Once the
# machine is on `own` (epoch 5), `bad` and `low` (epoch 3) are below its own: nothing.
ALARMS = Config("AL: re-roots by keys that are not the base's, above the last re-root and below the head, and below the last re-root",
                [OWNER, ("bad", 1, "t8,t9", "s1", "t8,t9", "s1,s2"), ("low", 3, "t8,t9", "s1", "t8,t9", "s1,s2")],
                vetoes=(), machines=("m1",), ords=[("x1", "e0", 1, "s1"), ("x2", "x1", 2, "s1")])
# A peer's HEAD (8.1, draft 36). `hq` is a held form built with its prev's own epoch: a
# machine that holds it and then accepts x1 drops it at the hold's end. `old` (epoch 3) and
# `own` (epoch 5) are two-token re-roots of the base: a machine on `own` refuses `old` with
# no alarm from the delivery; one that went through `old` has it in its past.
HEADS = Config("HD: a peer's HEAD naming a re-root: held then dropped; below its own; in its own past; held now; never delivered",
               [OWNER, ("hq", 1, "t1", "s1", "t1,t9", "s1,s2", "x1"), ("old", 3, "t1,t2", "s1", "t1,t2,t3", "s1,s2")],
               vetoes=(), machines=("m1",), ords=[("x1", "e0", 1, "s1")])
HEADS.heads = True
# The audit of 2026-11-26, two rules the model had wrong on both sides.
# RL: a veto, a re-root that DROPS the vetoed key, one that LISTS IT AGAIN, and then a
# one-token re-root by that key: the veto ended at the first and stays ended, so the last
# is held (4.3: "the owner drops it and lists it again").
RELIST = Config("RL: a veto of a key, a re-root that drops the key, one that lists it again, and the key's held re-root",
                [("drop", 50, "t1,t2", "s1", "t1,t2,t4", "s1,s2"), ("back", 60, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "drop"),
                 ("held", 200, "t3", "s1", "t3,tx", "s1,s2", "back")],
                vetoes=("t3@e0@t1",), machines=("m1",))
# AG: a re-root above the machine's own that it cannot move to (keys not its base's), before
# and after a re-root is applied: the alarm is raised for it again (4.3, draft 39).
AGAIN = Config("AG: a re-root it cannot move to, delivered before and after a re-root is applied",
               [("bad", 50, "t8,t9", "s1", "t8,t9", "s1,s2"), ("own", 5, "t1,t2", "s1", "t1,t2,t3", "s1,s2")],
               vetoes=(), machines=("m1",))
# Draft 46, the late veto: m1 is given the veto at e0 and m2 never is. `kl` keeps both keys
# and CARRIES the veto; `kn`, built on it, keeps both keys and does NOT. On either re-root
# the two machines must have the same vetoes in force, whoever held the object.
TWOV = Config("TV: a veto one machine holds and the other does not; a re-root that carries it, and one after it that does not",
              [("kl", 50, "t1,t2", "s1", "t1,t2,t3", "s1,s2"), ("kn", 60, "t1,t2", "s1", "t1,t2,t3", "s1,s2", "kl"),
               ("ht", 100, "t3", "s1", "t3,tx", "s1,s2", "kn")],
              vetoes=("t3@e0@t1",), machines=("m1", "m2"))
TWOV.lists = {"kl": ("t3@t1",)}
LAST = [THREEHUBS, HUBRESTART, RECOVERY, COMEBACK, GONE, ALARMS, HEADS, RELIST, AGAIN, TWOV]
RACE.ends = [{"ra", "rb"}]              # each dropped a token the other used (4.3)
NOTJOINED.ends = [{"ra", "rx"}]         # the third is by tokens only one side kept
SIDES.ends = [{"sa", "sb"}]             # the two sides share no signer key
OBJECT.ends = [{"sa", "sn"}]            # s1 objects: the side that still lists s1 drops the new key's
                                        # re-root; the side that retired s1 ignores it and applies


def start(cfg, mutation=None, held_counts=False, tie_rule=True, option_b="keep"):
    w, mon, lines = World(), Monitor(option_b), []
    for r in cfg.reroots:
        lines.append("DEF " + " ".join(str(x) for x in r))
    for rid, vs in sorted(cfg.lists.items()):
        lines.append("CARRIES %s %s" % (rid, ",".join(vs)))
    for o in cfg.ords:
        lines.append("ORD " + " ".join(str(x) for x in o))
    if cfg.hubs:
        lines.append("HUBLIST " + " ".join(cfg.hubs))
        if cfg.hostile:
            lines.append("HOSTILE " + " ".join(cfg.hostile))
    if cfg.forms is not None:
        lines.append("FORMS " + " ".join(sorted(cfg.forms)))
    machines = {}
    for name in cfg.machines:
        lines.append("BASE %s e0" % name)
    for line in lines:
        assert not mon.feed(line), line
    w.r, w.o, w.rm, w.members = dict(mon.w.r), dict(mon.w.o), dict(mon.w.rm), dict(mon.w.members)
    w.rk = dict(mon.w.rk)
    w.lists = dict(mon.w.lists)
    w.hubs, w.hostile, w.allowed = tuple(cfg.hubs), tuple(cfg.hostile), set(mon.w.allowed)
    w.carry = mon.w.carry = cfg.carry
    for name in cfg.machines:
        machines[name] = Machine(name, w, mutation, held_counts, tie_rule, option_b)
        machines[name].base = machines[name].head = "e0"
        machines[name].known = set(w.r["e0"][4])
        machines[name].past = {"e0"}
    return machines, mon, lines, set()


def publish(cfg, pub, item, mutation):
    """A veto reaches the hubs (or, with separate hubs, one hub: from the owner, or passed
    on). An honest hub passes it to every other hub at once; `~hub:veto` is one on its way."""
    pub.discard("~" + item)
    pub.add(item)
    lines = ["PUBLISH %s" % item]
    hub, _, key = item.partition(":")
    if hub in cfg.hubs and hub not in cfg.hostile and mutation != "hub-keeps-a-veto":
        for h in cfg.hubs:
            if h != hub:
                lines.append("> PASS %s %s:%s" % (hub, h, key))
                if h + ":" + key not in pub:
                    pub.add("~%s:%s" % (h, key))
    return lines


def events(cfg, machines, published):
    if cfg.hubs:
        # From the owner to any hub at any time; and one passed on arrives.
        evs = [(None, ("PUBLISH", h + ":" + k)) for h in cfg.hubs for k in cfg.vetoes if h + ":" + k not in published]
        for name in cfg.machines:
            evs += [(name, ("DELIVER", r[0])) for r in cfg.reroots[1:]]
            evs += [(name, ("TICK",))] + [(name, ("ASK", h)) for h in cfg.hubs]
            if cfg.restarts:
                evs.append((name, ("RESTART",)))
        return evs
    evs = [(None, ("PUBLISH", k)) for k in cfg.vetoes if k not in published]
    for name in cfg.machines:
        evs += [(name, ("DELIVER", r[0])) for r in cfg.reroots[1:]]
        evs += [(name, ("DELIVER", o[0])) for o in cfg.ords]
        evs += [(name, ("TICK",)), (name, ("HUBS",))]
        if cfg.restarts:
            evs.append((name, ("RESTART",)))
        evs += [(name, ("BADOBJ", r)) for r in cfg.badobj]
        if cfg.heads:
            evs += [(name, ("HEAD", r[0], f)) for r in cfg.reroots[1:] for f in (True, False)]
        evs += [(name, ("VETO", k)) for k in cfg.vetoes]
    return evs


def explore(cfg, mutation=None, held_counts=False, tie_rule=True, limit=1000000, option_b="keep", goal=None, split=True):
    """Returns (states, transitions, found, ends): `ends` is the set of final
    (head of each machine) over states where every re-root was given to every machine."""
    machines, mon, head, published = start(cfg, mutation, held_counts, tie_rule, option_b)
    digest = lambda ms, o, p: hashlib.blake2b(
        repr((tuple(sorted((n, m.canon()) for n, m in ms.items())), o.canon(), tuple(sorted(p)))).encode(), digest_size=16).digest()
    first = digest(machines, mon, published)
    parent = {first: None}
    queue = deque([(first, pickle.dumps((machines, mon, published)))])
    transitions, ends = 0, set()

    def trace(key, last):
        evs = []
        while parent[key] is not None:
            key, ev = parent[key]
            evs.append(ev)
        ms, _, lines, pub = start(cfg, mutation, held_counts, tie_rule, option_b)
        for name, ev in reversed(evs):
            if name is None:
                lines += publish(cfg, pub, ev[1], mutation)
            else:
                lines += ms[name].step(ev, pub)
        return lines + last

    while queue:
        here, blob = queue.popleft()
        for name, ev in events(cfg, *pickle.loads(blob)[::2]):
            ms, o, pub = pickle.loads(blob)
            if name is None:
                lines = publish(cfg, pub, ev[1], mutation)
            else:
                lines = ms[name].step(ev, pub)
            if not lines:
                continue
            transitions += 1
            for n, line in enumerate(lines):
                bad = o.feed(line)
                if bad:
                    return len(parent), transitions, (bad[0], trace(here, lines[:n + 1])), ends
            bad = o.flush()
            if bad:
                return len(parent), transitions, (bad[0], trace(here, lines)), ends
            ends.add(tuple(sorted((m, x.head) for m, x in ms.items())))
            if split is not None:
                everything = {r[0] for r in cfg.reroots[1:]} | {x[0] for x in cfg.ords} | {"veto:" + k for k in cfg.vetoes}
                quiet = all(x.seen == everything and not x.held and not x.aside for x in ms.values())
                bases = {x.base for x in ms.values()}
                # C26's stated limit: a veto (or an objection) that came after the apply.
                vetoed_keys = {v.split("@")[0] for v in cfg.vetoes}
                late = any(any(k in vetoed_keys for k in ms[m].w.void_keys(b, "held"))
                           for m in ms for b in [ms[m].base] if b != "e0")
                if late or bases in [set(e) for e in cfg.ends]:
                    quiet = False
                if quiet and len(bases) > 1:
                    # Settled only if offering every re-root again changes nothing (a
                    # machine that refused one is offered it again by its peers, 8.2).
                    for x in pickle.loads(pickle.dumps(ms)).values():
                        for r in cfg.reroots[1:]:
                            again = x.step(("DELIVER", r[0]), pub) or []
                            if any(l.startswith(("> HOLD", "> APPLY")) for l in again):
                                quiet = False
                if quiet and len({x.base for x in ms.values()}) > 1:
                    return len(parent), transitions, ("F3: given the same things, the machines end on different re-roots", trace(here, lines)), ends
            if goal is not None and goal(ms):
                return len(parent), transitions, ("GOAL REACHED", trace(here, lines)), ends
            key = digest(ms, o, pub)
            if key not in parent:
                if len(parent) >= limit:
                    return len(parent), transitions, ("STATE LIMIT REACHED: not exhaustive", []), ends
                parent[key] = (here, (name, ev))
                queue.append((key, pickle.dumps((ms, o, pub))))
    return len(parent), transitions, None, ends


def main(argv):
    if "--spec-numbers" in argv:
        global HOLD
        HOLD = 86400                            # one TICK is one second of a machine's clock
        argv = [a for a in argv if a != "--spec-numbers"]
        if not (len(argv) >= 2 and argv[0] == "--monitor"):
            raise SystemExit("--spec-numbers is for --monitor: the explorations are sized for the scaled numbers")
    if len(argv) >= 2 and argv[0] == "--monitor":
        import control_trace
        return control_trace.judge(Monitor, argv[1], "KB")
    if len(argv) >= 2 and argv[0] == "--walks":       # --walks <file> [count] [steps] [seed]
        import control_trace

        class Walker:                           # the machines of one world and what the hubs hold, as one actor
            def __init__(self, cfg, machines, pub):
                self.cfg, self.machines, self.pub = cfg, machines, pub

            def step(self, e):
                name, ev = e
                return (publish(self.cfg, self.pub, ev[1], None) if name is None else self.machines[name].step(ev, self.pub)) or []

        def begin(cfg):
            machines, mon, lines, pub = start(cfg)
            return Walker(cfg, machines, pub), mon, lines
        n = [int(x) for x in argv[2:5]] + [20, 40, 1][len(argv[2:5]):]
        worlds = CONFIGS + FAMILY6 + FAMILY1 + FAMILY3 + FAMILY4 + FAMILY9 + FAMILY5 + LAST + [LOWTWO]
        return control_trace.walks(begin, lambda cfg, a: events(cfg, a.machines, a.pub), worlds, n[0], n[1], n[2], argv[1])
    ok = True
    for reading, held_counts in (("a held re-root does NOT count for step 1", False),
                                 ("a held re-root COUNTS for step 1", True)):
        print("READING: %s" % reading)
        for cfg in CONFIGS:
            states, transitions, found, _ = explore(cfg, None, held_counts)
            print("  config %s\n    states=%d transitions=%d" % (cfg.name, states, transitions))
            if found:
                if not held_counts:
                    ok = False
                print("    VIOLATION: %s" % found[0])
                for line in found[1][-10:]:
                    print("      " + line)
            else:
                print("    every property holds on every transition")
    for label, b in (("FAMILY 6, the rule as written (a split is the FINDING, not a failure of this run)", False),
                     ("FAMILY 6, option (b): an entry on a held re-root's prev is set aside", True),
                     ("FAMILY 6, (b) only for a re-root whose prev was the head when it arrived", "narrow"),
                     ("FAMILY 6, the entry is always accepted and the re-root always kept", "keep")):
        print(label + ":")
        for cfg in FAMILY6:
            states, transitions, found, _ = explore(cfg, option_b=b)
            if found and b is not False:
                ok = False
            print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
    for label, b in (("draft 24's rule", False), ("option (b)", True), ("RULE K", "keep")):
        _, _, found, _ = explore(SIGNER, option_b=b, goal=lambda ms: {"h1", "h2"} <= ms["m1"].dropped)
        print("LIMIT (%s): a compromised signer voids both of the owner's held re-roots with no veto: %s"
              % (label, "REACHABLE, %d events" % len([x for x in found[1] if x.startswith("DELIVER")]) if found else "not reachable"))
    for b in (False, True, "narrow", "keep"):
        pinned = lambda ms: ms["m1"].head == "x1" and "x2" in ms["m1"].aside and "ht" not in ms["m1"].athead
        _, _, found, _ = explore(OLD, option_b=b, goal=pinned)
        print("F4 (%s): a machine that was behind is held at the old entry by the thief's re-root, with no veto: %s"
              % (b, "REACHABLE" if found else "not reachable"))
    _, _, found, _ = explore(THIEF3, option_b=True, goal=lambda ms: "x1" in ms["m1"].refused and ms["m1"].head == "x1")
    print("ORDER (option (b)): an entry refused while the thief's re-root was held is accepted once the veto has come: %s"
          % ("REACHABLE" if found else "not reachable"))
    for label, cfg, goal in (("applied", LOW, lambda ms: ms["m1"].head == "hq"),
                             ("dropped at the hold's end with no veto", LOW, lambda ms: "hq" in ms["m1"].dropped)):
        _, _, found, _ = explore(cfg, goal=goal)
        print("Q3 (RULE K): the low-built held re-root is %s: %s" % (label, "REACHABLE" if found else "not reachable"))
    _, _, found, _ = explore(SIGNER, goal=lambda ms: "h1" in ms["m1"].dropped)
    ok = ok and not found
    print("Q3 (RULE K): the owner's held re-root (built above everything it knew) dropped with no veto: %s"
          % ("REACHABLE" if found else "not reachable"))
    print("FAMILY 1, forks and one re-root (rule K):")
    for cfg in FAMILY1:
        states, transitions, found, _ = explore(cfg)
        if found:
            ok = False
        print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
        target = cfg.reroots[1][0]
        _, _, f2, _ = explore(cfg, goal=lambda ms: all(m.head == target for m in ms.values()))
        _, _, f3, _ = explore(cfg, goal=lambda ms: all(m.frozen for m in ms.values()))
        print("    both machines frozen: %s; both end on %s: %s" % ("REACHABLE" if f3 else "not reachable", target, "REACHABLE" if f2 else "not reachable"))
    print("FAMILY 3, the race where each re-root drops a token the other used:")
    apart = lambda ms: len({m.base for m in ms.values()}) > 1 and all(len(m.seen) == 2 for m in ms.values())
    states, _, found, _ = explore(RACE, split=None)
    _, _, conflict, _ = explore(RACE, split=None, goal=apart)
    print("  config %s\n    states=%d %s\n    LIMIT: both given both, and they end on different re-roots (the re-root conflict): %s"
          % (RACE.name, states, found[0] if found else "every property holds on every transition", "REACHABLE" if conflict else "not reachable"))
    ok = ok and not found and bool(conflict)
    states, _, found, _ = explore(JOINED)
    _, _, f2, _ = explore(JOINED, goal=lambda ms: all(m.head == "rc" for m in ms.values()))
    print("  config %s\n    states=%d %s; both end on rc: %s" % (JOINED.name, states, found[0] if found else "every property holds, and no pair that was given everything ends apart", "REACHABLE" if f2 else "not reachable"))
    ok = ok and not found and bool(f2)
    states, _, found, _ = explore(NOTJOINED, split=None)
    _, _, f3, _ = explore(NOTJOINED, split=None, goal=lambda ms: len({m.base for m in ms.values()}) > 1 and all(len(m.seen) == 3 for m in ms.values()))
    print("  config %s\n    states=%d %s\n    LIMIT: given all three they still end apart: %s"
          % (NOTJOINED.name, states, found[0] if found else "every property holds on every transition", "REACHABLE" if f3 else "not reachable"))
    ok = ok and not found and bool(f3)
    print("FAMILY 4, signer keys, a brand-new one and the objection:")
    for cfg, split in ((SIDES, None), (NEWKEY, True), (OBJECT, None), (ONETOKEN, None)):
        states, _, found, _ = explore(cfg, split=split)
        if found:
            ok = False
        print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
    _, _, f1, _ = explore(SIDES, split=None, goal=lambda ms: len({m.base for m in ms.values()}) > 1 and all(len(m.seen) == 2 for m in ms.values()))
    _, _, f2, _ = explore(NEWKEY, goal=lambda ms: all(m.head == "sn" for m in ms.values()))
    _, _, f3, _ = explore(OBJECT, split=None, goal=lambda ms: any("sn" in m.dropped for m in ms.values()))
    _, _, f4, _ = explore(ONETOKEN, split=None, goal=lambda ms: ms["m1"].head in ("n1t",) or (ms["m1"].head == "old" and ms["m1"].base == "old" and "sa" in ms["m1"].seen and False))
    print("    LIMIT: the two sides end apart: %s; both end on the brand-new key's re-root after its hold: %s;"
          "\n    an objection drops it: %s; a one-token brand-new key is ever applied: %s"
          % tuple("REACHABLE" if x else "not reachable" for x in (f1, f2, f3, f4)))
    ok = ok and bool(f1) and bool(f2) and bool(f3) and not f4
    print("FAMILY 9, carried removals:")
    for cfg in FAMILY9:
        states, _, found, _ = explore(cfg)
        if found:
            ok = False
        print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
    differ = lambda ms: all(m.head == "r2" for m in ms.values()) and len({tuple(sorted(m.carried)) for m in ms.values()}) > 1
    _, _, f1, _ = explore(CARRIED, goal=differ)
    print("    two machines on the same last re-root that admit differently (one held the removal): %s" % ("REACHABLE" if f1 else "not reachable"))
    ok = ok and bool(f1)
    print("FAMILY 5, holds against restarts:")
    for cfg in FAMILY5:
        states, _, found, _ = explore(cfg)
        if found:
            ok = False
        print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
    print("HUBS AS SEPARATE PARTIES, AND THE RECOVERY KEY:")
    for cfg in LAST:
        states, _, found, _ = explore(cfg)
        if found:
            ok = False
        print("  config %s\n    states=%d %s" % (cfg.name, states, found[0] if found else "every property holds on every transition"))
    veto = "t3@e0@t1"
    had = lambda ms, hubs: ms["m1"].hubs_at_first_ask is not None and all((h + ":" + veto) in ms["m1"].hubs_at_first_ask for h in hubs)
    _, _, both, _ = explore(THREEHUBS, goal=lambda ms: ms["m1"].head == "ht" and had(ms, ("h1", "h2")))
    onway = lambda ms: any(x.startswith("~") for x in ms["m1"].hubs_at_first_ask or ())
    some = lambda ms: had(ms, ("h1",)) or had(ms, ("h2",))
    _, _, one, _ = explore(THREEHUBS, goal=lambda ms: ms["m1"].head == "ht" and had(ms, ("h1",)) and not had(ms, ("h2",)) and onway(ms))
    _, _, passed, _ = explore(THREEHUBS, goal=lambda ms: ms["m1"].head == "ht" and some(ms) and not onway(ms))
    _, _, kept, _ = explore(THREEHUBS, "hub-keeps-a-veto", split=None, goal=lambda ms: ms["m1"].head == "ht" and some(ms) and not onway(ms))
    print("    C20d: the thief's re-root applied though BOTH honest hubs held the veto when the machine first asked: %s"
          "\n    LIMIT: applied though ONE honest hub held it, while its pass to the other was still on its way: %s"
          "\n    C20d: applied though an honest hub held it and every pass had arrived when the machine first asked: %s"
          "\n    (the same goal with a hub that keeps a veto to itself, a mutation: %s)"
          % ("REACHABLE" if both else "not reachable", "REACHABLE" if one else "not reachable",
             "REACHABLE" if passed else "not reachable", (kept[0] if kept else "not reachable")))
    ok = ok and not both and bool(one) and not passed and bool(kept)
    back = lambda ms: ms["m1"].head == "ht" and "keep" in ms["m1"].past and "veto:" + veto in ms["m1"].vetoes_before.get("ht", ())
    for carry in (False, True):
        COMEBACK.carry = carry
        _, _, f0, _ = explore(COMEBACK)
        _, _, g, _ = explore(COMEBACK, goal=back)
        print("    G7 (%s): the thief's held re-root applied AFTER the owner's veto reached the machine, once a two-token re-root kept its key: %s%s"
              % ("draft 46: the re-root carries the veto" if carry else "draft 25's rule: a veto ends with its base",
                 "REACHABLE" if g else "not reachable", "" if not f0 else "  [" + f0[0] + "]"))
        ok = ok and not f0 and (bool(g) != carry)
    COMEBACK.carry = True
    # Draft 46, two machines on one re-root: the same vetoes in force, whoever held the object.
    apart = lambda ms: ms["m1"].base == ms["m2"].base and ms["m1"].base in ("kl", "kn") and ms["m1"].vetoed != ms["m2"].vetoed
    _, _, a1, _ = explore(TWOV, goal=apart)
    _, _, a2, _ = explore(TWOV, "veto-object-outlives-its-base", goal=apart)
    print("    TWO MACHINES (TV): on one last re-root with different vetoes in force: %s; with a veto object outliving its base (a mutation): %s"
          % ("REACHABLE" if a1 else "not reachable", (a2[0] if a2 else "not reachable")))
    ok = ok and not a1 and bool(a2)
    _, _, g, _ = explore(GONE, goal=lambda ms: ms["m1"].head == "ht" and "drop" in ms["m1"].past and "veto:" + veto in ms["m1"].vetoes_before.get("ht", ()))
    print("    draft 26, the veto's end: the held re-root applied after the veto, once a two-token re-root DROPPED the vetoing token: %s" % ("REACHABLE" if g else "not reachable"))
    ok = ok and bool(g)
    states, _, found, _ = explore(LOWTWO)
    print("  config %s\n    states=%d %s\n    (G3: this split is EXPECTED: a re-root built no higher than its own prev, which takes a signer key; the refusing machine raises the conflict alarm)"
          % (LOWTWO.name, states, found[0] if found else "every property holds: the split was NOT found"))
    ok = ok and bool(found) and found[0].startswith("F3")
    _, _, g1, _ = explore(THREEHUBS, goal=lambda ms: ms["m1"].head == "ht")
    _, _, g2, _ = explore(THREEHUBS, goal=lambda ms: "ht" in ms["m1"].dropped)
    print("    the thief's re-root applied (the veto reached too few hubs in time): %s; dropped on a hub's answer: %s"
          % ("REACHABLE" if g1 else "not reachable", "REACHABLE" if g2 else "not reachable"))
    for rid in ("alone", "with", "one", "reuse"):
        _, _, g, _ = explore(RECOVERY, goal=lambda ms, rid=rid: ms["m1"].head == rid)
        print("    the recovery-key world, '%s' applied: %s" % (rid, "REACHABLE" if g else "not reachable"))
        ok = ok and (bool(g) == (rid in ("alone", "with")))
    ok = ok and bool(g1) and bool(g2)
    print("WITHOUT THE TIE RULE (epoch alone), reading 1:")
    for cfg in CONFIGS[1:4]:
        states, transitions, found, _ = explore(cfg, None, False, tie_rule=False)
        print("  config %s\n    %s" % (cfg.name, found[0] if found else "every property holds"))
    for name in MUTATIONS:
        hit = None
        for b in ("keep", False, True):         # rule K (the spec's) first; then the two not adopted
            for cfg in ([SIGNER] if b is False else CONFIGS + FAMILY6 + FAMILY1 + FAMILY4 + FAMILY9 + FAMILY5 + LAST):
                # Breadth first, so the shortest trace comes early: a bound on each search.
                _, _, found, _ = explore(cfg, name, option_b=b, limit=20000)
                if found and not found[0].startswith("STATE LIMIT"):
                    hit = (cfg.name.split(":")[0] + (" (only under option (b), not adopted)" if b is True else " (only under the rule of draft 24)" if b is False else ""), found[0])
                    break
            if hit:
                break
        if hit is None:
            ok = False
            print("mutation %-28s NOT CAUGHT" % name)
        else:
            print("mutation %-28s caught in config %s: %s" % (name, hit[0], hit[1]))
    print("RESULT: %s" % ("reading 1 holds in every configuration and every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
