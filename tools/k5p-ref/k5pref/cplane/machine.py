"""One machine's control-plane rules, from spec/k5p-control-v1.md alone: what it
does with ordinary entries (§2.4), two-token re-roots (§4.3), suspension
notices (§7), reinstates and removals, key replacements (§3.4, draft 32: the
notice against the old peer_id ends) and passes (§10). Every verdict is logged as a line (tier 2's format).

Not here: forks, held re-roots and vetoes, heartbeats and the lease, the
signer (tier 2's other parts, not yet written as cases)."""

from . import entry as E
from . import objects as O
from .state import Malformed, Rejected

KEEP_PER_SESSION, KEEP_TOTAL, KEEP_SECONDS = 4, 16, 600
PER_KEY = 64
OTHER_NOTICES = 15      # control draft 146 (§7): the other notices remembered for each target
PASS_IDS = 1024
RESEND_GAPS = (1, 2, 4)                  # §8 (L514): a request with no answer is resent after 1, 2 and 4 s, then abandoned
NAMED_RESENDS, NAMED_GIVE_UP = (1, 3), 7       # control draft 98: a named re-root's asks
PASS_WAIT_SECONDS = 600                  # control draft 95, §10 step 2: a waiting pass is refused then
WEEK = 604800


class Machine:
    BODIES_KEPT = 2                                # §4.1: at most 2 bodies for any one position

    def __init__(self, name, network_id, chain, state, base_state, top, names, log):
        """chain: [(entry_id, epoch, prev)] from entry 0 to the head."""
        self.name = name
        self.network_id = network_id
        self.head_id, self.head_epoch = chain[-1][0], chain[-1][1]
        self.chain = {i: ep for i, ep, _p in chain}   # entries on its chain (id -> epoch)
        self.parent = {i: p for i, _ep, p in chain}
        self.state = state                         # the state at the head
        self.state_at = {chain[-1][0]: state}      # the state after each entry on its chain it can judge at
        self.label_of = {}                         # entry_id -> the name the log gives it
        self.held_beside = {}                      # §4.1, §4.2: entry_id -> (se, state, epoch): kept, not accepted
        self.frozen = False
        self.base = base_state                     # the state of its last re-root (entry 0's if none)
        self.reroot_epoch, self.reroot_base_epoch = 0, None
        self.reroot_name = None
        self.time_epoch = 0
        self.top = top
        self.now = 0
        self.lifted_ever = set(state.lifted)       # §3.6: a lift is never undone at a machine
        self.carried = set(state.removed)          # §4.3: carried-removal list
        self.in_force = {}                         # notice_id -> notice dict (with 'target')
        self.kept = {}                             # notice_id -> (notice, session, t)
        # control draft 146 (§7, "Two notices against one machine"): for each target with a notice in force here, the ids
        # of the other notices against it refused only as a repeat; at most 15, the first that came; in memory, passed on
        # to nobody, forgotten when its own notice ends. They act on nothing (the admin tool lists them in a reinstate)
        self.other_notices = {}                    # target peer_id -> [notice_id]
        self.passes = {}                           # pass_id -> (holder, end)
        self.pass_seen = set()
        # control draft 95 (§10 step 2): at most one pass waiting for its entries per session with a holder:
        # session peer -> dict(b, label, at, head, pass_id, peer); and the GET_ENTRIES asked of a holder: (t, peer, above)
        self.waiting_passes = {}
        self.pass_asks = []
        self.notice_asks = []                      # control draft 97: (t, session, epoch) each kept notice's one ask
        # control draft 98 (§8's table, L521): a re-root a HEAD named, asked for by name at 0, 1 and 3 s; at 7 s counted
        # as not given, and nothing sent then. Lists, not log lines (the tier-2 KD cases' lines are the case files')
        self.named_asks = {}                       # entry_id -> (peer, first ask's time)
        self.named_sent = []                       # (t, peer, entry_id) each GET_ENTRIES by name sent
        self.not_given = []                        # (t, peer, entry_id) each counted as not given
        self.pass_fetch = {}                       # holder session peer -> [next resend time or None, gaps left]
        self.entries_since = []
        self.names = names                         # pid -> name, for the log
        self.log = log
        self.why = []                              # (log line, object, reason) for each refusal
        # job 78 (§2.4 "What is not accepted", §4.3's holds, §10 step 2, §2.4's order); off unless a record turns it on
        self.waiting = {}                          # prev -> [(se, label)]: entries whose parent it does not hold yet
        self.holds_held = False                    # §4.3: hold re-roots of a held form, applied at their hold's end
        self.held = {}                             # entry_id -> (se, rr, form, start, hold)
        self.disk_head = (self.head_id, self.head_epoch)   # what is saved: the head on disk
        self.verify_budget = None                  # §8.2: session -> [tokens, t]; None: not modelled (off)
        self.budget_drops = 0
        # job 80 (control draft 94, §4.3 L294): the re-root conflict alarm on a delivery; off unless a record turns it on
        self.conflict_alarms = False
        self.alarmed = []                          # re-roots it raised the conflict alarm for since its last re-root
        self.alarms_counted = 0                    # past 64: counted and shown in its status, not raised

    # ------------------------------------------------------------------ helpers

    def emit(self, verb, what, why=None):
        self.log.append("> %s %s %s" % (verb, self.name, what))
        if why is not None:
            self.why.append((len(self.log) - 1, what, why))

    def admitted(self, pid):
        """admit: a member or hub of the working state, not removed (ever) and not suspended."""
        if self.state.machine(pid) is None or pid in self.carried:
            return False
        return not any(n["target"] == pid for n in self.in_force.values())

    def out(self, universe):
        bad = sorted(self.names[p] for p in universe if not self.admitted(p))
        self.emit("OUT", ",".join(bad) if bad else "-")

    def _needed(self, pid):
        """§7: two tokens against a hub or a member whose role is signer; else one."""
        m = self.state.member(pid)
        return 2 if (self.state.hub(pid) is not None or (m is not None and m.role == 5)) else 1

    def _epoch_known(self, ep):
        if ep == self.reroot_epoch:
            return True
        return self.reroot_base_epoch is not None and ep == self.reroot_base_epoch

    def _count(self, key):
        return sum(1 for n in self.in_force.values() if any(k == key for k, _ in n["approvals"]))

    def _end_passes_of(self, pid):
        for pid_, (holder, _end) in sorted(self.passes.items()):
            if holder == pid:
                del self.passes[pid_]
                self.emit("PASSEND", self.names.get(("pass", pid_), pid_.hex()))

    # ------------------------------------------------------------------ notices (§7)

    def notice_checks(self, n):
        """§7's list after the epoch: returns None if it may act, else why not."""
        st = self.state
        keys = [k for k, _ in n["approvals"]]
        if not all(k in st.admin and k[0] in (1, 2) for k in keys):
            return "an approving key is not a token of the admin list"
        if len(keys) < self._needed(n["peer_id"]):
            return "too few approvals for the target"
        if n["notice_id"] in self.lifted_ever or n["notice_id"] in st.lifted:
            return "lifted"
        if st.machine(n["peer_id"]) is None:
            return "not a member or hub"
        if n["peer_id"] in self.carried:
            # §4.3, §7 (draft 50): on the carried-removal list it is removed for every rule; refused, it takes no place
            return "not a member or hub of its working state: on its carried-removal list"
        if any(x["target"] == n["peer_id"] for x in self.in_force.values()):
            return "another notice is in force for it"
        if any(self._count(k) >= PER_KEY for k in keys):
            return "a key has 64 in force"
        return None

    def suspensions_status(self):
        """§7: a machine's status shows every suspension in force: the machine, the notice id, which token key signed it,
        and how long ago it arrived."""
        return [(self.names.get(n["target"], n["target"].hex()[:8]), nid.hex(),
                 ",".join(self.names.get(("key", k), k.hex()[:8]) for k, _s in n["approvals"]), self.now - n.get("at", self.now))
                for nid, n in sorted(self.in_force.items())]

    def act(self, n, label):
        self.other_notices.pop(n["peer_id"], None)     # draft 146: a notice newly in force starts with none remembered
        n = dict(n, target=n["peer_id"], at=self.now)
        self.in_force[n["notice_id"]] = n
        self.emit("ACT", label)
        self.emit("PASSON", label)
        self._end_passes_of(n["peer_id"])

    def cheap_refusal(self, b):
        """§8.2 'cheapest test first': a notice it already holds, or whose notice_id is lifted, is refused before any
        signature is verified."""
        nid = b[34:42] if len(b) >= 42 else None
        if nid in self.in_force or nid in self.kept:
            return "§8.2: a notice it already holds (before any signature)"
        if nid in self.lifted_ever or nid in self.state.lifted:
            return "§8.2: a lifted notice_id (before any signature)"
        return None

    def take_verification(self, session):
        """§8.2: each session may cause at most 20 signature verifications a second (a bucket 40 deep)."""
        tok, t = self.verify_budget.get(session, [40.0, self.now])
        tok = min(40.0, tok + 20.0 * (self.now - t))
        if tok < 1:
            self.verify_budget[session] = [tok, self.now]
            return False
        self.verify_budget[session] = [tok - 1, self.now]
        return True

    def give_notice(self, b, session, label):
        if self.verify_budget is not None:
            why = self.cheap_refusal(b)
            if why is not None:
                self.emit("REFUSE", label, why)
                return
            if not self.take_verification(session):
                self.budget_drops += 1
                self.emit("REFUSE", label, "§8.2: over the session's 20 signature verifications a second: dropped, counted")
                return
        try:
            n = O.notice_decode(b)
        except Malformed as e:
            self.emit("REFUSE", label, "§7: doesn't decode (%s)" % e)
            return
        nid = n["notice_id"]
        if nid in self.in_force or nid in self.kept:            # §8.2: already held
            self.emit("REFUSE", label, "§8.2: a notice it already holds")
            return
        if n["network_id"] != self.network_id or not n["verified"]:
            self.emit("REFUSE", label, "§7: another network, or a signature fails")
            return
        if not self._epoch_known(n["epoch"]):
            if n["epoch"] > self.reroot_epoch:
                from_s = sum(1 for _n, s, _t in self.kept.values() if s == session)
                if from_s < KEEP_PER_SESSION and len(self.kept) < KEEP_TOTAL:
                    self.kept[nid] = (n, session, self.now)
                    self.emit("KEEP", label)
                    self.ask_notice_reroot(n, session)
                    return
                self.emit("REFUSE", label, "§7: unknown epoch, no slot (4 per session, 16 in all)")
                return
            self.emit("REFUSE", label, "§7: an epoch that is neither its last re-root's nor that re-root's base_epoch")
            return
        why = self.notice_checks(n)
        if why is not None:
            self._alarm_limits(n)
            self.emit("REFUSE", label, "§7: " + why)
            if why == "another notice is in force for it":
                self.remember_repeat(n)
            return
        self.act(n, label)

    def remember_repeat(self, n):
        """Control draft 146 (§7): a notice refused only as a repeat (each has passed every other check: the one after the
        repeat's is each key's limit of 64) is remembered for its target, at most 15, the first that came."""
        if any(self._count(k) >= PER_KEY for k, _s in n["approvals"]):
            return
        ids = self.other_notices.setdefault(n["peer_id"], [])
        if n["notice_id"] not in ids and len(ids) < OTHER_NOTICES:
            ids.append(n["notice_id"])

    def known_notices(self, target):
        """What the admin tool lists in a reinstate (control draft 146, §7): the notice in force here against `target`,
        then every other id this machine remembers for it. Nothing once that notice has ended."""
        here = [nid for nid, n in sorted(self.in_force.items()) if n["target"] == target]
        return here + list(self.other_notices.get(target, [])) if here else []

    def ask_notice_reroot(self, n, session):
        """§7, control draft 97 (§8's table): the re-root of a kept notice's epoch is asked for once, on the session the
        notice came on (GET_ENTRIES); it is never sent again by a timer: the notice is dropped 600 s after it was kept.
        Kept as a list, not a log line: the tier-2 KD cases' lines are the case files'."""
        self.notice_asks.append((self.now, session, n["epoch"]))

    def _alarm_limits(self, n):
        """§7: a notice dropped because one of its approving keys has 64 in force raises an
        alarm, for each such key."""
        for k, _s in n["approvals"]:
            if self._count(k) >= PER_KEY:
                self.emit("ALARM", self.names.get(("key", k), k.hex()))

    # ------------------------------------------------------------------ entries

    def start_judge_entry0(self, e0_bytes):
        """Job 90 (control §1, §2.1-§2.3, §3): at every start the node judges its stored entry 0 whole, against its own
        network_id (entry.accept_birth). A spoiled one is refused with its reason and the node does not run."""
        try:
            se = E.SignedEntry.decode(e0_bytes)
        except Malformed as e:
            e.step = "E2"                                  # it decodes exactly (E2)
            self.emit("REFUSE", "START", "entry 0 (E2): %s" % e)
            return "refused at E2: %s" % e
        try:
            E.accept_birth(se, None)                       # control draft 101: E2 to E6 at a start, no id to hold it to
        except (Rejected, Malformed) as e:
            self.emit("REFUSE", "START", "entry 0 (%s): %s" % (e.step, e))
            return "refused at %s: %s" % (e.step, e)
        self.emit("START", "entry 0 judged whole")
        return "accepted"

    def ask_named(self, peer, eid):
        """§4.3, §8's table (draft 98): a re-root a HEAD named and this machine does not hold is asked for by name."""
        if eid in self.chain or eid in self.named_asks:
            return
        self.named_asks[eid] = (peer, self.now)
        self.named_sent.append((self.now, peer, eid))

    def named_timers(self):
        """Again at 1 and 3 s after the first ask; at 7 s counted as not given, and not asked for then."""
        for eid in sorted(self.named_asks):
            peer, at = self.named_asks[eid]
            if self.now - at in NAMED_RESENDS:
                self.named_sent.append((self.now, peer, eid))
            elif self.now - at >= NAMED_GIVE_UP:
                del self.named_asks[eid]
                self.not_given.append((self.now, peer, eid))

    def give_entry(self, b, label):
        try:
            self.named_asks.pop(E.entry_id(E.SignedEntry.decode(b).body.encode()), None)   # given: no more asks
        except Malformed:
            pass
        self._give_entry(b, label)
        if self.waiting_passes:
            self._judge_waiting()           # control draft 95, §10 step 2: judged once its head is on the chain

    def _give_entry(self, b, label):
        try:
            se = E.SignedEntry.decode(b)
        except Malformed as e:
            self.emit("REFUSE", label, "doesn't decode (%s)" % e)
            return
        if se.body.change_type == E.REROOT:
            return self._reroot(se, label)
        if self.frozen:                            # §4.2: it accepts no ordinary entry; it keeps valid ones
            why = self._keep(se, label)
            if why is not None:
                self.emit("REFUSE", label, "§4.2: frozen; %s" % why)
            return
        try:
            new = E.accept_ordinary(self.state, self.head_id, self.head_epoch, self.network_id, se)
        except (Rejected, Malformed) as e:
            # §2.4 (draft 47): kept if it passes steps 2 to 4 at its parent (on the head: failing only the
            # epoch rule; elsewhere on the chain: another body for that position, §4.1)
            why = self._keep(se, label)
            if why is None:
                return
            if why.startswith("its parent is not") and self.wait_for_parent(se, label):
                return
            self.emit("REFUSE", label, "§2.4: %s" % e)
            return
        old = self.state
        parent = self.head_id
        ct, ch = se.body.change_type, se.body.change
        self._commit(se, new, old)
        self.entries_since.append(label)
        self.label_of[E.entry_id(se.body.encode())] = label
        self.emit("ACCEPT", label)
        # §4.1: the chain now has a child at the old head; a body kept there makes a proof (B = it)
        if not self.frozen and any(s_.body.prev == parent for s_, _st, _ep in self.held_beside.values()) \
                and self.chain[parent] >= self.reroot_epoch:
            self.frozen = True
            self.emit("FREEZE", self.label_of.get(parent, parent.hex()))
        for pid in new.removed:
            if pid not in old.removed:
                self.carried.add(pid)
        if ct in (0x02, 0x04):
            # §7: a removal ends the notice against that machine; a key replacement ends the
            # notice against the old peer_id the same way (draft 32: nothing carries over)
            old_pid = ch[:16]
            for nid in sorted(self.in_force):
                if self.in_force[nid]["target"] == old_pid:
                    del self.in_force[nid]
                    self.emit("END", self.names.get(("notice", nid), nid.hex()))
            self._end_passes_of(old_pid)
        elif ct == 0x08:
            ids = [ch[1 + 8 * i:9 + 8 * i] for i in range(ch[0])]
            for i in ids:
                self.lifted_ever.add(i)
            for nid in sorted(self.in_force):
                if nid in ids:
                    del self.in_force[nid]
                    self.emit("END", self.names.get(("notice", nid), nid.hex()))
        self.release(E.entry_id(se.body.encode()))

    # ---- job 78: §2.4's order, an entry before its parent
    def _commit(self, se, new, old):
        """§2.4: in this order, before anything else: the entry and the new head saved to disk; the new state; then the
        sessions (and path ids) of every machine now removed erased."""
        self._advance(se, new)
        self.save_head()
        self.erase_removed([pid for pid in new.removed if pid not in old.removed])

    def save_head(self):
        self.disk_head = (self.head_id, self.head_epoch)

    def erase_removed(self, pids):
        """Their sessions, pair keys and (on a hub) path ids are erased (not a log line: tier 2's logs have none)."""
        self.erased = getattr(self, "erased", []) + list(pids)

    def crash_restart(self):
        """A crash: what is on disk comes back (the head saved last); what was in memory only is lost (§2.4, §7)."""
        hid, hep = self.disk_head
        self.head_id, self.head_epoch, self.state = hid, hep, self.state_at[hid]
        self.carried |= set(self.state.removed)
        self.restart()

    def wait_for_parent(self, se, label):
        """§2.4 (draft 47) "already held when its parent arrives": an entry whose parent it does not hold is held until the
        parent comes, and judged then. Only with a record that turns it on (self.holds_orphans)."""
        if not getattr(self, "holds_orphans", False):
            return False
        self.waiting.setdefault(se.body.prev, []).append((se, label))
        self.emit("WAIT", label, "its parent is not held yet")
        return True

    def release(self, bid):
        """The parent has come: judge what waited for it together (§2.4, §4.1): one body that is the next entry is
        accepted and every other that passes steps 2 to 4 is kept beside the chain; two that are each the next entry
        are a proof at once: both kept, neither accepted, and the machine freezes with its head at the parent."""
        waiting = self.waiting.pop(bid, [])
        if not waiting:
            return
        parent, ep = self.state_at.get(bid), self.chain.get(bid)
        good, halves = [], []
        for se, label in waiting:
            try:
                E.accept_ordinary(parent, bid, ep, self.network_id, se, check_epoch=False)
            except (Rejected, Malformed) as e:
                self.emit("REFUSE", label, "§2.4: not valid at its parent: %s" % e)
                continue
            (good if se.body.epoch == ep + 1 else halves).append((se, label))
        if len(good) == 1 and bid == self.head_id:
            self.give_entry(good[0][0].encode(), good[0][1])
            for se, label in halves:
                self._keep(se, label)
            return
        for se, label in good + halves:
            self._keep(se, label)
        if len(good) >= 2 and not self.frozen and ep >= self.reroot_epoch:
            self.frozen = True
            self.emit("FREEZE", self.label_of.get(bid, bid.hex()))

    def _bodies_at(self, prev):
        """§4.1: the bodies it holds for the position after prev: those kept beside the chain, and its chain's own entry
        when prev is on its chain below its head."""
        n = sum(1 for s_, _st, _ep in self.held_beside.values() if s_.body.prev == prev)
        return n + (1 if prev in self.chain and prev != self.head_id else 0)

    def _keep(self, se, label):
        """§4.1, §4.2: a valid ordinary entry that is not the next after the head (another body for a
        position on its chain, or any valid entry while frozen) is kept beside the chain, not accepted.
        Whoever it removes, or whose key it replaces, is out from then for good (the carried-removal
        list, §4.3), a pass that machine holds ends (§10 step 4), and a notice in force against it ends at
        that moment (§7, draft 50; draft 40's 'ends only on an accepted entry' is replaced). Two valid bodies on one parent B on its
        chain at or above its last re-root are a proof that counts: it freezes. Returns None if kept,
        else why not."""
        b = se.body
        bid = E.entry_id(b.encode())
        if bid in self.chain or bid in self.held_beside:
            return "an entry it already holds"
        if b.prev in self.state_at and b.prev in self.chain:
            parent, ep = self.state_at[b.prev], self.chain[b.prev]
        elif b.prev in self.held_beside:
            ps, parent, _ep = self.held_beside[b.prev]
            ep = ps.body.epoch
        else:
            return "its parent is not an entry it can judge at"
        try:
            new = E.accept_ordinary(parent, b.prev, ep, self.network_id, se, check_epoch=False)
        except (Rejected, Malformed) as e:
            return "not valid at its parent: %s" % e
        # §4.1 "Limits on what is kept" (control draft 127, CN180): at most 2 bodies for any one position; its chain's
        # own entry after a position on the chain below its head is one of them
        bodies = self._bodies_at(b.prev)
        if bodies >= self.BODIES_KEPT:
            return "not kept: %d bodies already for that position (§4.1)" % bodies
        valid = b.epoch == ep + 1              # draft 46: otherwise a proof half and nothing else
        self.held_beside[bid] = (se, new, b.epoch if valid else None)
        self.emit("KEPT", label)
        if not self.frozen and b.prev in self.chain and b.prev != self.head_id and ep >= self.reroot_epoch:
            self.frozen = True
            self.emit("FREEZE", self.label_of.get(b.prev, b.prev.hex()))
        if valid and b.change_type in (0x02, 0x04):
            pid = b.change[:16]
            self.carried.add(pid)
            # §7 (draft 50): a notice in force against it ends at the moment it joins the carried-removal list
            for nid in sorted(self.in_force):
                if self.in_force[nid]["target"] == pid:
                    del self.in_force[nid]
                    self.emit("END", self.names.get(("notice", nid), nid.hex()))
            self._end_passes_of(pid)
        return None

    def _advance(self, se, new):
        bid = E.entry_id(se.body.encode())
        self.state_at[bid] = new
        self.head_id, self.head_epoch = bid, se.body.epoch
        self.chain[bid] = se.body.epoch
        self.parent[bid] = se.body.prev
        self.state = new

    def _reroot(self, se, label):
        # §4.3 step 1 counts every entry the machine holds, those kept beside its chain too
        held_max = max([(ep, i) for i, ep in self.chain.items()]
                       + [(ep, i) for i, (_s, _st, ep) in self.held_beside.items() if ep is not None])   # a half doesn't count
        try:
            if self.holds_held:
                rr, form = E.accept_reroot(self.base, held_max, self.network_id, se)
                if form != E.TWO_TOKENS:
                    hold = {E.ONE_TOKEN: self.base.hold_one, E.WITH_RECOVERY: self.base.hold_with_recovery,
                            E.RECOVERY_ALONE: self.base.hold_recovery_alone}[form]
                    self.held[E.entry_id(se.body.encode())] = (se, rr, form, self.now, hold)
                    self.label_of[E.entry_id(se.body.encode())] = label
                    self.emit("HOLD", label, "§4.3: %s, held %d seconds" % (form, hold))
                    return
            else:
                rr = E.accept_reroot_two_tokens(self.base, held_max, self.network_id, se)
        except (Rejected, Malformed) as e:
            self.emit("REFUSE", label, "§4.3: %s" % e)
            self._conflict_alarm(se, label)
            return
        self._apply_reroot(se, rr, label)

    def _conflict_alarm(self, se, label):
        """§4.3 L294 (control draft 94): a re-root above the machine's own last re-root that it refuses under the four
        steps (its keys, its form, its state at step 4, or step 1) raises the re-root conflict alarm, once for each; at
        most 64 since its last re-root, past that counted. Another network's raises none."""
        if not self.conflict_alarms or se.body.network_id != self.network_id:
            return
        rid = E.entry_id(se.body.encode())
        if rid in self.alarmed or se.body.epoch <= self.reroot_epoch:
            return
        if len(self.alarmed) >= 64:
            self.alarms_counted += 1
            return
        self.alarmed.append(rid)
        self.emit("ALARM", "conflict " + label)

    def _notice_survives(self, n, epoch, rr):
        """§4.3, §7: a notice in force stays across a re-root only if stamped with the re-root's own epoch (draft 32) or
        the base_epoch it names, signed by keys it keeps, against a machine of its state, not carried, not lifted
        (draft 40)."""
        return (n["epoch"] in (epoch, rr.base_epoch) and all(k in rr.state.admin for k, _ in n["approvals"])
                and rr.state.machine(n["target"]) is not None and n["target"] not in self.carried
                and n["notice_id"] not in self.lifted_ever)

    def _end_all_passes(self):
        """§10: every pass in force ends (at a restart, and at an accepted re-root)."""
        for pid_ in sorted(self.passes):
            del self.passes[pid_]
            self.emit("PASSEND", self.names.get(("pass", pid_), pid_.hex()))

    def _apply_reroot(self, se, rr, label):
        # §4.3: it closes every entry held that is not on the path from entry 0 through prev
        path, x = set(), se.body.prev
        while x in self.chain and x not in path:
            path.add(x)
            x = self.parent.get(x)
        self.chain = {i: ep for i, ep in self.chain.items() if i in path}
        self.held_beside = {}                      # closed for good; the freeze ends (§4.3)
        self.frozen = False
        self.label_of[E.entry_id(se.body.encode())] = label
        self._advance(se, rr.state)
        self.base = rr.state
        self.reroot_epoch, self.reroot_base_epoch = se.body.epoch, rr.base_epoch
        self.reroot_name = label
        self.alarmed = []                          # §4.3: the list is emptied when a re-root is applied
        self.time_epoch = se.body.epoch
        self.top = rr.time
        self.entries_since = []
        self.lifted_ever |= set(rr.state.lifted)
        self.emit("APPLY", label)
        # §4.3 / §7: notices stamped neither with the re-root's own epoch (draft 32) nor with the
        # base_epoch it names, or with a key it drops, end
        for nid in sorted(self.in_force):
            n = self.in_force[nid]
            if not self._notice_survives(n, se.body.epoch, rr):
                del self.in_force[nid]
                self.emit("END", self.names.get(("notice", nid), nid.hex()))
        # §10: every pass in force ends; the list of seen pass ids is emptied
        self._end_all_passes()
        self.pass_seen = set()
        # §7: the kept notices, one at a time in ascending notice_id, against the new state
        for nid in sorted(self.kept):
            n, _s, _t = self.kept[nid]
            lab = self.names.get(("notice", nid), nid.hex())
            if not self._epoch_known(n["epoch"]):
                if n["epoch"] > self.reroot_epoch:
                    continue                                     # still a re-root it lacks
                del self.kept[nid]
                self.emit("DROPKEPT", lab, "§7: its epoch is below the re-root's and not its base_epoch")
                continue
            del self.kept[nid]
            why = self.notice_checks(n)
            if why is None:
                self.act(n, lab)
            else:
                self._alarm_limits(n)
                self.emit("DROPKEPT", lab, "§7: " + why)

    # ------------------------------------------------------------------ passes (§10)

    def give_pass(self, b, session_peer, label, fetch=None):
        try:
            p = O.pass_decode(b)
            nid, pass_id, epoch, head, holder, dur = (p[x] for x in ("network_id", "pass_id", "epoch", "head", "holder", "dur"))
            targets, hb = p["targets"], p["heartbeat"]
        except Malformed as e:
            self.emit("REFUSE", label, "§10: doesn't decode (%s)" % e)
            return
        # §10 (draft 42): step 8 first, before any signature is verified
        if pass_id in self.pass_seen or len(self.pass_seen) >= PASS_IDS:
            self.emit("REFUSE", label, "§10 step 8: pass_id seen, or the list is full: dropped before any signature")
            return
        if head not in self.chain and fetch is not None and session_peer == holder:
            self.catch_up_for_pass(head, fetch, label)
        elif head not in self.chain and session_peer == holder:
            return self._wait_pass(b, pass_id, head, session_peer, label)
        st = self.state
        me = self.my_pid
        ok = (nid == self.network_id
              and session_peer == holder                                   # 1
              and head in self.chain                                       # 2
              and O.pass_check_approvals(st, b)                            # 3
              and st.member(holder) is not None and self.admitted(holder)  # 4
              and me in targets                                            # 5
              and epoch == self.reroot_epoch                               # 6
              and pass_id not in self.pass_seen and len(self.pass_seen) < PASS_IDS)   # 8
        if ok:                                                             # 7
            h = O.heartbeat_check(hb, self.network_id, st.signer_gen, st.active)
            ok = (h is not None and h["head"] in self.chain and h["epoch"] >= self.time_epoch
                  and h["issued"] + WEEK >= self.top)
        if not ok:
            steps = [("1: not from its holder", session_peer == holder), ("2: head not on the chain", head in self.chain),
                     ("3: approvals", O.pass_check_approvals(st, b)),
                     ("4: holder not a member, or removed or suspended", st.member(holder) is not None and self.admitted(holder)),
                     ("5: not a target", me in targets), ("6: epoch is not the last re-root's", epoch == self.reroot_epoch),
                     ("8: pass_id seen", pass_id not in self.pass_seen)]
            self.emit("REFUSE", label, "§10 step " + "; ".join(w for w, good in steps if not good) if any(not g for _w, g in steps) else "§10 step 7: heartbeat")
            return
        self.pass_seen.add(pass_id)
        self.passes[pass_id] = (holder, self.now + dur)
        self.emit("PASSED", label)

    # control draft 95, §10 step 2: a pass whose head M lacks waits while M fetches from its holder
    def _wait_pass(self, b, pass_id, head, session_peer, label):
        """It waits, at most one for each session with a holder: a second on that session takes the first's place
        (nothing saved for either). M asks the holder for the entries above its own head (GET_ENTRIES, §8.2): an
        ordinary catch-up under §8.2's allowances, resent under §8's 1, 2 and 4 s while it has no answer. A pass that
        comes to wait while a request is out joins it, the same pass again included (control draft 142): its holder is
        not asked again for it; one that comes after the request was abandoned is the next trigger, and asks anew."""
        old = self.waiting_passes.get(session_peer)
        if old is not None:
            self.emit("REPLACE", old["label"], "§10 step 2: a second pass on that session takes its place; nothing saved")
        if session_peer not in self.pass_fetch or self.pass_fetch[session_peer][0] is None:
            self._ask_holder(session_peer, "§10 step 2: an ordinary catch-up (§8.2) from the pass's holder")
            self.pass_fetch[session_peer] = [self.now + RESEND_GAPS[0], list(RESEND_GAPS[1:])]
        self.waiting_passes[session_peer] = dict(b=b, label=label, at=self.now, head=head, pass_id=pass_id, peer=session_peer)
        self.emit("WAIT", label, "§10 step 2: its head is not on the chain; it waits, not judged")

    def _ask_holder(self, peer, why):
        self.pass_asks.append((self.now, peer, self.head_id))
        self.emit("ASK", "GET_ENTRIES above %s" % self.label_of.get(self.head_id, self.head_id.hex()[:8]), why)

    def resend_fetches(self):
        """§8 (L514): GET_ENTRIES with no answer is resent 1, 2 and 4 s apart, then abandoned until the next trigger (a
        pass that waits on that session after it). An answer is an entry that extends the head (§8's table; control
        draft 142, §8.2): a refused entry, a copy it holds and one kept beside the chain answer nothing."""
        for peer in sorted(self.pass_fetch):
            nxt, gaps = self.pass_fetch[peer]
            if nxt is not None and self.now >= nxt:
                self._ask_holder(peer, "§8: no answer; resent")
                self.pass_fetch[peer] = [self.now + gaps[0], gaps[1:]] if gaps else [None, []]

    def _refuse_waiting(self, key, why):
        """The waiting pass is refused; its id is not saved (§10: only an accepted pass's id is). The catch-up it began
        does not end with it (control draft 142, §10 step 2): it is §8.2's, resent and given up by §8."""
        w = self.waiting_passes.pop(key)
        if self.catchup_ends_with_pass() and not any(x["peer"] == w["peer"] for x in self.waiting_passes.values()):
            self.pass_fetch.pop(w["peer"], None)
        self.emit("REFUSE", w["label"], "§10 step 2: " + why)

    def catchup_ends_with_pass(self):
        """Control draft 142, §10 step 2: the catch-up a waiting pass begins does not end with the pass."""
        return False

    def answers_catchup(self, head_before):
        """§8's table, control draft 142 (§8.2's 'no valid answer after the retries' row): what answers a catch-up is an
        entry that extends the head; a refused entry, a copy it holds and one kept beside the chain answer nothing."""
        return self.head_id != head_before

    def entry_from_holder(self, session_peer, b, label):
        """An entry a holder gives on its session (the answer to GET_ENTRIES). One it gives that is refused refuses the
        pass waiting on that session."""
        n = len(self.log)
        before = self.head_id
        self._give_entry(b, label)
        if self.answers_catchup(before):
            self.pass_fetch.pop(session_peer, None)   # answered: no resend
        refused = any(l.startswith("> REFUSE %s %s" % (self.name, label)) for l in self.log[n:])
        if refused:
            for key in sorted(k for k, w in self.waiting_passes.items() if w["peer"] == session_peer):
                self._refuse_waiting(key, "an entry its holder gave was refused")
        if self.waiting_passes:
            self._judge_waiting()

    def session_ended(self, peer):
        for key in sorted(k for k, w in self.waiting_passes.items() if w["peer"] == peer):
            self._refuse_waiting(key, "the session ended while it waited")

    def _judge_waiting(self):
        for key in sorted(self.waiting_passes):
            w = self.waiting_passes[key]
            if w["head"] in self.chain:
                del self.waiting_passes[key]
                self.emit("JUDGE", w["label"], "§10 step 2: its head is on the chain: step 8 again, then steps 3 to 7")
                self.give_pass(w["b"], w["peer"], w["label"])

    def catch_up_for_pass(self, head, fetch, label):
        """§10 step 2: if M doesn't hold `head`, it fetches the entries from the holder first (§8.2), any re-root on the
        way included, and judges the pass against the state after them (steps 3, 4 and 6)."""
        self.emit("FETCH", label, "§10 step 2: the entries up to its head, from its holder, first")
        for i, eb in enumerate(fetch(head)):
            self.give_entry(eb, "%s, catch-up %d" % (label, i + 1))

    # ------------------------------------------------------------------ time

    def restart(self):
        """§7 (draft 40): kept notices are in memory only, and a restart loses them; §10: every pass
        in force ends at a restart. Notices in force, the lists of seen ids and the chain are on disk."""
        self.kept = {}
        self._end_all_passes()

    def hold_ends(self):
        """§4.3 "When a hold ends": the four steps again, then applied. (The GET_HELD answers from more than half of the
        hubs are part KH's; here they are taken as whole, with no veto.)"""
        for bid in sorted(self.held):
            se, _rr, _form, start, hold = self.held[bid]
            if self.now - start < hold:
                continue
            del self.held[bid]
            held_max = max([(ep, i) for i, ep in self.chain.items()]
                           + [(ep, i) for i, (_s, _st, ep) in self.held_beside.items() if ep is not None])
            label = self.label_of.get(bid, bid.hex())
            try:
                rr, _f = E.accept_reroot(self.base, held_max, self.network_id, se)
            except (Rejected, Malformed) as e:
                self.emit("REFUSE", label, "§4.3, at its hold's end: %s" % e)
                continue
            self.held = {}                          # applying it drops every other held re-root
            self._apply_reroot(se, rr, label)
            return

    def tick(self):
        self.now += 1
        self.named_timers()
        self.resend_fetches()
        for key in sorted(self.waiting_passes):
            if self.now - self.waiting_passes[key]["at"] >= PASS_WAIT_SECONDS:
                self._refuse_waiting(key, "600 seconds after it arrived")
        if self.held:
            self.hold_ends()
        for nid in sorted(self.kept):
            if self.now - self.kept[nid][2] >= KEEP_SECONDS:
                del self.kept[nid]
                self.emit("DROPKEPT", self.names.get(("notice", nid), nid.hex()), "§7: kept 600 seconds")
        for pid_ in sorted(self.passes):
            if self.now >= self.passes[pid_][1]:
                del self.passes[pid_]
                self.emit("PASSEND", self.names.get(("pass", pid_), pid_.hex()))
