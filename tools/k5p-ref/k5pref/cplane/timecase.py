"""Tier 2 of the control-plane vectors, part KC (time): one machine's clock rules
from spec/k5p-control-v1.md §6 alone (§6.2 accepting a heartbeat, §6.3 est, top
and the lease, the operator's settle, §6.5 a re-root sets time), run on the
t2-kc-* cases. The case files' README ("The log format of a time case") fixes
what the lines leave open.

est and top are whole seconds (draft 33); §6.3 rule 2's allowance is the whole
seconds in 200 millionths of the time since the mark (elapsed // 5000), capped at
121, and the mark moves only when est actually comes down (draft 33).

Draft 53 adds §6.3 rule 7, the re-arm after a start: a member that has neither accepted a heartbeat nor
applied a re-root since it started, and holds a top that a heartbeat set, is re-armed when more than
half of the hubs in its list, each on its own session, have handed it the same heartbeat (bytes 0..86)
whose issued equals top and which passes §6.2 steps 1 to 3. top stays; est gains 60 and is saved.

Control draft 121 adds §6.2's kept heartbeat: one that passes steps 1, 2 and 4, whose head the machine does not hold
and whose epoch is above its head's, is kept in one slot (a higher issued takes it), judged again by the four steps
after each entry or re-root applied, and emptied when a newer one is accepted, at a restart, or after more than 150 s.
The steps run cheapest first (§8.2's cost rule): one whose issued is below top, or equal to it where rule 7 does not
apply, is dropped before its signature is verified. No KC case meets the slot; KC-21 meets the order in its reasons only
(h1000, signed by the old key and below the re-root's top, is now dropped at step 4 before its signature is looked at).
CN179 (cplane/cn179.py) drives it."""

from ..wire import rep
import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .keys import Hybrid
from .state import check_readme_state
from .tier1 import Gen, H, sign_entry

CAP = 121

FINDINGS = {}        # none since vectors-control 6162428 (the cases' lease is 86,400 again)
SETTLE_WINDOW = 60
REARM_GAIN = 60                         # §6.3 rule 7 (draft 53): est gains 60 at a re-arm
HUB_COUNT_CAP = 4                       # §6.3 rule 7 (draft 54): a hub counted for at most 4 heartbeats of one issued
SAVE_EVERY = 60
KEEP_FOR = 150                          # §6.2 (draft 121): a kept heartbeat is emptied after more than 150 s
LIMIT_61 = 1 << 61
EE = rep(0xee, 32)


class TimeMachine:
    def __init__(self, network_id, chain, state, base, joined, top, est, log):
        self.network_id = network_id
        self.chain = set(chain)
        self.head = chain[-1]
        self.state, self.base = state, base
        self.joined = joined                  # no top and no est yet
        self.top, self.est = top, est
        self.saved_est = est
        self.time_epoch = 0
        self.now = 0                          # the machine's continuous clock, from the case's beginning
        self.start_at = 0
        self.last_hb_at = None                # when the last heartbeat was accepted (None: none since start)
        self.last_reroot_at = None
        self.last_lowered_at = None           # the mark of §6.3 rule 2 (draft 33); not saved to disk
        self.last_reroot_at_start = None      # a re-root applied since this start (rule 7)
        self.log = log
        self.why = []                         # (object, reason) for each refusal; not part of the log
        # §6.3 rule 7 (draft 53)
        self.is_hub = False                   # a hub is never re-armed
        self.hubs = []                        # its hub list, as it stands now
        self.top_from_hb = True               # saved with top: set by an accepted heartbeat, cleared by a re-root
        self.held_hb = None                   # §6.1 (draft 55): the newest heartbeat accepted, its 3,459 bytes, saved with top
        self.rearmed = False                  # re-armed since this start
        self.handed = {}                      # heartbeat bytes 0..86 -> set of hubs that handed it, since this start (memory)
        self.hub_order = {}                   # hub -> the heartbeats it is counted for, in the order IT was first counted for them
        self.epochs = list(range(len(chain)))     # the epoch of each entry of `chain`, the head last
        self.clock_t = None                       # a finer clock a driver may set (CN179: tenths of a second); else now
        # §6.2 (control draft 121): a heartbeat that comes before its entry is kept: (bytes, peer, kept at, issued, label)
        self.kept = None
        self.kept2 = None                          # control draft 126 (§6.2): the second slot, unverified: (b, via, t, label)
        self.verified, self.unverified = [], []   # §8.2: heartbeats whose signature was verified, and those dropped before
        # §8.2 roster sync, as far as a heartbeat or an entry moves it (not part of a KC log)
        self.sync, self.shown_max, self.asked = "Synced", None, set()
        self.asks = []                            # (t, from epoch, [peers]): GET_ENTRIES sent
        self.fetches = []                         # (t, entry_id, peer): GET_ENTRIES by name for a re-root a HEAD named
        self.walks = []                           # (t, head, peer): §4.1 steps 2 and 4, a walk started
        self.heads_sent = []                      # t: one HEAD to every session, on becoming Synced
        # control draft 124 (CN181): what it passes on, and to whom (the sessions it holds, by peer; empty: not modelled)
        self.sessions = []
        self.passed_on = []                       # (t, entry, [peers]): passed on to every session but the one it came on

    def emit(self, *w):
        self.log.append("> " + " ".join(str(x) for x in w))

    def lease_holds(self, lease):
        """§6.3 rule 4 (draft 53: or re-armed since it started, rule 7)."""
        return ((self.last_hb_at is not None or self.rearmed) and not self.joined and self.est - self.top <= lease)

    def may_rearm(self):
        """§6.3 rule 7: a member, started and since then no heartbeat accepted, no re-root applied, not yet
        re-armed; and top a heartbeat's."""
        return (not self.is_hub and not self.joined and self.last_hb_at is None and self.last_reroot_at_start is None
                and not self.rearmed and self.top_from_hb)

    def _drop_count(self):
        self.handed = {}
        self.hub_order = {}

    def _rule7_applies(self, via, label):
        """§6.3 rule 7's conditions on who hands H and on the member (draft 53, 54); its count needs steps 1 to 3 too.
        (§8.2, draft 121: an H equal to top where rule 7 does not apply is dropped before any signature is verified.)"""
        if via is None:
            return False                               # the draft-52 grammar's GIVE names no hub: nothing to count
        if via not in self.hubs:
            self.why.append((label, "§6.3 rule 7: not handed by a hub in its list, on its session with it: counts for nothing"))
            return False
        if not self.may_rearm():
            self.why.append((label, "§6.3 rule 7: no re-arm now (%s)" % (
                "a hub" if self.is_hub else "re-armed already since the start" if self.rearmed else
                "top was set by a re-root" if not self.top_from_hb else "a heartbeat accepted or a re-root applied since the start")))
            return False
        return True

    def _count(self, b, via, label):
        """§6.3 rule 7: H with issued == top, past steps 1 to 3, handed by `via` (rule 7 applies). True if re-armed."""
        key = bytes(b[:86])
        mine = self.hub_order.setdefault(via, [])
        if key not in mine:                            # handing again one it is counted for changes nothing (draft 54)
            # draft 54: at most 4 per hub (all have issued == top); a fifth forgets THAT hub's oldest, the one it was
            # first counted for among those it still is, and removes only that hub from that heartbeat's count
            if len(mine) >= HUB_COUNT_CAP:
                old = mine.pop(0)
                self.handed[old].discard(via)
                if not self.handed[old]:
                    del self.handed[old]
            mine.append(key)
            self.handed.setdefault(key, set()).add(via)
        return self.decide(label)

    def decide(self, label):
        """The count judged against the hub list as it stands now; more than half of it, the same heartbeat.
        Called at a hand-over only (draft 54): a shorter list re-arms nothing by itself."""
        n = len(self.hubs)
        for k, by in self.handed.items():
            if n and 2 * len(by & set(self.hubs)) > n:
                self.rearmed = True
                self.est += REARM_GAIN
                self.saved_est = self.est                  # saved before the lease is used
                self._drop_count()
                return True
        return False

    def answers(self, lease):
        self.emit("TIME M", self.top if not self.joined else 0, self.est if not self.joined else 0)
        self.emit("LEASE M", "yes" if self.lease_holds(lease) else "no")

    # §6.2 and §6.3 rule 2
    def give_heartbeat(self, b, label, via=None):
        self._expire()
        self._judge(b, label, via, again=False)

    def _judge(self, b, label, via, again, slot2=False):
        """§6.2's four steps, the cheapest test first (§8.2's cost rule, control draft 121: a heartbeat whose issued is
        below top, or equal to it where rule 7 does not apply, is dropped before any signature is verified). `again`:
        the kept heartbeat judged again after an entry or a re-root (§6.2, draft 121), as if it had come now from the
        peer it came from. Returns "stays" when, judged again, it is refused at step 3 for a head still not held."""
        st = self.state
        h = O.heartbeat_step1(b, self.network_id)                                # step 1
        if h is None:
            return self._refuse(label, "§6.2 steps 1-2: another network, issued 2^61 or more, or not signed by the active key of this gen", again)
        if not again:
            self._shown(h, via)                                                  # §8.2 (draft 121): it shows its epoch
        i = h["issued"]
        if self._cheap_drop(i, via, label):
            self.unverified.append(label)                                        # §8.2: no signature looked at
            return self._refuse(label, "§6.2 step 4: issued not above top", again)
        if h["signer_gen"] == st.signer_gen:
            self.verified.append(label)
        if O.heartbeat_check(b, self.network_id, st.signer_gen, st.active) is None:   # step 2
            if not again and self._may_keep2(h, via):
                return self._keep2(b, label, via)
            return self._refuse(label, "§6.2 steps 1-2: another network, issued 2^61 or more, or not signed by the active key of this gen", again)
        held = h["head"] in self.chain
        if not held or h["epoch"] < self.time_epoch:                             # step 3
            if not held and again and not slot2:
                self.emit("KEEP M", label)                                       # still kept: its head is still not held
                self.why.append((label, "§6.2 (draft 121): judged again, refused at step 3 because its head is still not held: it stays"))
                return "stays"
            if self._may_keep(h, held, i):
                return self._keep(b, label, via, i)
            return self._refuse(label, "§6.2 step 3: head not on its chain, and it can't fetch it" if not held
                                else "§6.2 step 3: epoch below time_epoch", again)
        if not (self.joined or i > self.top):                                    # step 4: equal to top, rule 7 applies
            if self._count(b, via, label):
                self.emit("REARM M", label)
                return None
            return self._refuse(label, "§6.2 step 4: issued not above top", again)
        self._accept(b, i, label)
        return None

    def _may_keep2(self, h, via):
        """§6.2 (control draft 126): the second slot takes a heartbeat that passes step 1, whose signer_gen is exactly one
        above the active key's generation, whose issued is above top and whose epoch is above the head's, handed to the
        machine by a hub of its hub list on its session with that hub."""
        return (h["signer_gen"] == self.state.signer_gen + 1 and (self.joined or h["issued"] > self.top)
                and h["epoch"] > self.head_epoch and via is not None and via in self.hubs)

    def _keep2(self, b, label, via):
        """§6.2 (draft 126): nothing in it is verified, so the newest to arrive holds it."""
        if self.kept2 is not None:
            self._empty2("%s arrived after it (the newest holds the slot)" % label)
        self.kept2 = (bytes(b), via, self._t(), label)
        self.emit("KEEP2 M", label)
        self.why.append((label, "§6.2 (draft 126): fails step 2, signer_gen one above the active key's, issued above top, "
                                "epoch above the head's, from a hub of the list: kept in the second slot, unverified"))
        return None

    def _empty2(self, why):
        if self.kept2 is not None:
            label = self.kept2[3]
            self.kept2 = None
            self.emit("EMPTIED2 M", label)
            self.why.append((label, "§6.2 (draft 126): the second slot emptied: " + why))

    def _judge2(self):
        """§6.2 (draft 126): judged once, when the machine applies a re-root, by all four steps as if it had arrived then
        from that hub; whatever the result, the slot is then empty (it never moves to the first slot)."""
        if self.kept2 is None:
            return
        k, self.kept2 = self.kept2, None
        self._judge(k[0], k[3], k[1], again=True, slot2=True)

    def _cheap_drop(self, i, via, label):
        """§8.2 (draft 121): issued below top, or equal to it where rule 7 does not apply: dropped unverified."""
        return not self.joined and (i < self.top or (i == self.top and not self._rule7_applies(via, label)))

    def _may_keep(self, h, held, i):
        """§6.2 (draft 121): kept if it passes steps 1, 2 and 4, its head is not held and its epoch is above the head's."""
        return not held and h["epoch"] > self.head_epoch and (self.joined or i > self.top)

    def _refuse(self, label, why, again):
        self.emit("DROP M" if again else "REFUSE M", label)       # DROP: the kept one, emptied from its slot
        self.why.append((label, why + (" (judged again: dropped from the slot)" if again else "")))
        return None

    def _keep(self, b, label, via, i):
        """§6.2 (draft 121): passes steps 1, 2 and 4, its head not held, its epoch above the head's. One slot, in memory,
        with the peer it came from; another takes it only with a higher issued."""
        if self.kept is not None and i <= self.kept[3]:
            self.emit("REFUSE M", label)
            self.why.append((label, "§6.2 (draft 121): before its entry, but the slot holds %s, whose issued %d is not below "
                                    "this one's: dropped" % (self.kept[4], self.kept[3])))
            return None
        if self.kept is not None:
            self._empty("the slot taken by %s, whose issued is higher" % label)
        self.kept = (bytes(b), via, self._t(), i, label)
        self.emit("KEEP M", label)
        self.why.append((label, "§6.2 (draft 121): passes steps 1, 2 and 4; its head is not held and its epoch is above the "
                                "head's: kept, not accepted"))
        return None

    def _empty(self, why):
        if self.kept is not None:
            label = self.kept[4]
            self.kept = None
            self.emit("EMPTIED M", label)
            self.why.append((label, "§6.2 (draft 121): the slot emptied: " + why))

    def _expire(self):
        """§6.2 (draft 121): emptied when more than 150 seconds have passed since it was kept, by its own clock."""
        if self.kept is not None and self._t() - self.kept[2] > KEEP_FOR:
            self._empty("more than %d s since it was kept" % KEEP_FOR)
        if self.kept2 is not None and self._t() - self.kept2[2] > KEEP_FOR:
            self._empty2("more than %d s since it was kept" % KEEP_FOR)

    def _rejudge(self):
        """§6.2 (draft 121): after each entry or re-root applied, the kept heartbeat judged by all four steps."""
        if self.kept is None:
            return
        k = self.kept
        self.kept = None
        if self._judge(k[0], k[4], k[1], again=True) == "stays":
            self.kept = k

    def _t(self):
        return self.clock_t if self.clock_t is not None else self.now

    @property
    def head_epoch(self):
        return self.epochs[-1]

    def show_head(self, epoch, head, via, reroot=None):
        """§8.2: a HEAD (epoch, head) from via shows its epoch as a heartbeat does. §8 (control draft 124, after the
        table): on a HEAD whose reroot differs from the machine's own, it fetches that re-root by name (GET_ENTRIES with
        want, to that peer) if it does not hold its bytes. Its own last re-root (entry 0 if none) is on its chain, so a
        re-root it does not hold is never its own. reroot None: the driver gives no reroot (records before CN181's)."""
        if reroot is not None and self.fetches_reroot(reroot):
            self.fetches.append((self._t(), reroot, via))
        self._shown({"epoch": epoch, "head": head}, via)

    def fetches_reroot(self, reroot):
        return reroot not in self.chain

    def _shown(self, h, via):
        """§8.2: a heartbeat showing a higher epoch moves roster sync (GET_ENTRIES from the head's epoch + 1: Synced, to
        that sender and to every hub; Behind, to a sender not asked since it became Behind); one naming a head not held
        at an epoch not above the head's starts §4.1's walk with whoever delivered it (steps 2 and 4)."""
        t, e = self._t(), h["epoch"]
        if h["head"] not in self.chain and e <= self.head_epoch:
            self.walks.append((t, h["head"], via))
            return
        if e <= self.head_epoch:
            return
        if self.sync == "Synced":
            to = [via] + [x for x in self.hubs if x != via]
            self.asks.append((t, self.head_epoch + 1, to))
            self.sync, self.shown_max, self.asked = "Behind", e, set(to)
        else:
            self.shown_max = max(self.shown_max, e)
            if via not in self.asked:
                self.asks.append((t, self.head_epoch + 1, [via]))
                self.asked.add(via)

    def _caught_up(self):
        """§8.2: Behind becomes Synced when its head reaches the highest epoch it was shown; it then sends one HEAD."""
        if self.sync == "Behind" and self.head_epoch >= self.shown_max:
            self.sync, self.shown_max, self.asked = "Synced", None, set()
            self.heads_sent.append(self._t())

    def _accept(self, b, i, label):
        self.held_hb = bytes(b)                        # §6.1 (draft 55): saved to disk with top and the flag
        if self.joined:
            self.top = self.est = i                    # §6.3 rule 3: a joiner takes both from the first
            self.saved_est = self.est                  # §6.3 (draft 56): saved at once when a heartbeat raises est
            self.joined = False
        else:
            if i > self.est:
                self.est = i
                self.saved_est = self.est              # §6.3 (draft 56): saved at once when a heartbeat raises est
            elif i < self.est:
                # §6.3 rule 2 (draft 33): the whole seconds in 200 millionths of the time since the
                # mark, at most 121; the mark is the last heartbeat that lowered est by at least one
                # second, the last re-root, or the start, and only a lowering moves it
                mark = max(x for x in (self.last_lowered_at, self.last_reroot_at, self.start_at) if x is not None)
                down = min((self.now - mark) // 5000, CAP, self.est - i)
                if down >= 1:
                    self.est -= down
                    self.last_lowered_at = self.now
            self.top = i                               # issued > top (step 4)
        self.top_from_hb = True
        self.last_hb_at = self.now
        self._drop_count()                             # rule 7: once for a start
        self.emit("ACCEPT M", label)
        if self.kept is not None and self.kept[3] < i:
            self._empty("%s accepted, whose issued is above it" % label)

    # §4.3 and §6.5
    def give_reroot(self, b, label, via=None):
        self._expire()
        se = E.SignedEntry.decode(b)
        try:
            rr = E.accept_reroot_two_tokens(self.base, (max(e for e in self.epochs), self.head), self.network_id, se)
        except Exception as e:
            self.emit("REFUSE M", label)
            self.why.append((label, "§4.3: %s" % e))
            return
        self._apply_reroot(se, rr, label, via)

    def hold_ended(self, b, label, via=None):
        """Control draft 126 (CN184): a re-root naming a brand-new signer key (§5.4) whose hold has ended at this machine
        as §4.3 says (every hub's whole answer, no objection): the four steps are checked again, with the signer keys of
        its base and working state as those it has seen, and it is applied as every re-root is."""
        self._expire()
        se = E.SignedEntry.decode(b)
        seen = {self.base.active, self.base.standby, self.state.active, self.state.standby}
        try:
            rr, form = E.accept_reroot(self.base, (max(e for e in self.epochs), self.head), self.network_id, se,
                                       ever_signers=seen)
            if form != E.BRAND_NEW:
                raise E.Rejected("not a re-root naming a brand-new signer key")
        except Exception as e:
            self.emit("REFUSE M", label)
            self.why.append((label, "§4.3: %s" % e))
            return
        self._apply_reroot(se, rr, label, via)

    def _apply_reroot(self, se, rr, label, via):
        bid = E.entry_id(se.body.encode())
        self.chain = {i for i in self.chain} | {bid}   # its prev (the head) is on its path
        self.head = bid
        self.state = self.base = rr.state
        self.epochs.append(se.body.epoch)
        self.top = rr.time
        self.est = rr.time if rr.flags & 1 else max(self.est, rr.time)
        self.saved_est = self.est
        self.time_epoch = se.body.epoch
        self.last_reroot_at = self.now
        self.last_reroot_at_start = self.now
        self.top_from_hb = False                       # rule 7: a re-root's time is no heartbeat
        self.held_hb = None                            # §6.1 (draft 55): a top a re-root set holds no heartbeat
        self._drop_count()
        self.last_hb_at = None                         # as if no heartbeat since it started
        self.joined = False
        self.emit("APPLY M", label)
        self.passed_on.append((self._t(), label, [s for s in self.sessions if s != via]))   # §8.2: pass it on
        if self.sync == "Behind" and self.head_epoch < self.shown_max:
            # control draft 124 (§8.2, the re-root row): its head still below the highest epoch it was shown, it stays
            # Behind and goes on asking (of those it has asked since it became Behind), with no HEAD
            self.asks.append((self._t(), self.head_epoch + 1, sorted(self.asked)))
        else:
            self.sync, self.shown_max, self.asked = "Synced", None, set()     # §8.2: a re-root passing §4.3: Synced
        self._rejudge()
        self._judge2()                                 # §6.2 (draft 126): the second slot, once, at a re-root

    # §2.4 (an ordinary entry on the head) and §6.2 (draft 121)
    def give_entry(self, b, label, via=None):
        self._expire()
        se = E.SignedEntry.decode(b)
        try:
            new = E.accept_ordinary(self.state, self.head, self.head_epoch, self.network_id, se)
        except Exception as e:
            self.emit("REFUSE M", label)
            self.why.append((label, "§2.4: %s" % e))
            return
        self.head = E.entry_id(se.body.encode())
        self.chain = self.chain | {self.head}
        self.state = new
        self.epochs.append(se.body.epoch)
        self.emit("APPLY M", label)
        if self.sync == "Synced":                     # §8.2: Synced passes an entry on; Behind passes none on
            self.passed_on.append((self._t(), label, [s for s in self.sessions if s != via]))
        self._caught_up()
        self._rejudge()

    def tick(self):
        self.now += 1
        if not self.joined:
            self.est += 1                              # §6.3 rule 1
        if self.now % SAVE_EVERY == 0:
            self.saved_est = self.est

    def hand(self):
        """§6.1: what it hands to each new session: the newest heartbeat it holds (draft 55: saved, so a restart
        keeps it), or nothing."""
        return self.held_hb

    def lose_record(self):
        """§6.1 (draft 56): just after a start, the record of the heartbeat, top and the flag is found lost. It holds
        no heartbeat, the flag is clear, est is its saved value (no top to take the higher of) and top starts
        again from that saved est, which (§6.3) is never below the top it lost."""
        self.held_hb = None
        self.top_from_hb = False
        self.est = self.saved_est
        self.top = self.est

    def restart(self):
        """§6.3 rule 3: top is the saved value (saved on every change); est the saved value
        or top, whichever is higher. Time switched off isn't counted (none here)."""
        if not self.joined:
            self.est = max(self.saved_est, self.top)
        self.start_at = self.now
        self.last_hb_at = None
        self.last_lowered_at = None
        self.last_reroot_at_start = None               # rule 7 looks at re-roots since this start
        self.rearmed = False
        self._drop_count()                             # the count is in memory
        self._empty("a restart (a kept heartbeat is never saved)")
        self._empty2("a restart (in memory only)")
        # §8.2 (the authors' ruling on CN179 (d)): catch-up state is in memory only; after a restart the machine is Synced on
        # its saved head until it is shown a higher epoch
        self.sync, self.shown_max, self.asked = "Synced", None, set()

    def settle(self):
        """§6.3 (draft 31, 32): within 60 seconds after an accepted heartbeat, since the start
        and since the last re-root; otherwise refused."""
        if self.last_hb_at is None or self.joined or self.now - self.last_hb_at > SETTLE_WINDOW:
            self.emit("REFUSE M settle")
            self.why.append(("settle", "§6.3: no heartbeat accepted since the start or the last re-root" if self.last_hb_at is None
                             else "§6.3: %d s after the last accepted heartbeat (60 at most)" % (self.now - self.last_hb_at)))
            return
        self.est = self.top
        self.saved_est = self.est
        self.last_lowered_at = self.now        # README (time cases): a settle is a mark too
        self.emit("SETTLED M")


def build_world(g):
    w = g.w
    e0, st0 = g.e0, g.state0
    e1, st1 = g.chain["e1"]
    keys = {"s1": (w.hybrids["signer_active"], 1), "s2": (w.hybrids["signer_standby"], 2),
            "s0": (w.hybrids["signer_standby"], 0)}
    return dict(e0_id=E.entry_id(e0.body.encode()), e1_id=E.entry_id(e1.body.encode()),
                st0=st0, st1=st1, keys=keys, nid=g.network_id)


def run_case(g, W, case, log):
    lease, objs, machine = definitions(g, W, case["definitions"], log, case["id"])
    return run_events(W, case, log, lease, objs, machine)


def definitions(g, W, lines, log, cid="a case"):
    w = g.w
    lease = 86400
    objs = OrderedDict()
    machine = None
    hubs = []
    for line in lines:
        p = line.split()
        if p[0] == "LEASEFOR":
            lease = int(p[1])
        elif p[0] == "HUBS":
            hubs = ["ha", "hb", "hc"][:int(p[1])]          # README: named ha, hb, hc in the events
            assert len(hubs) == int(p[1])
        elif p[0] == "HB":
            name, key, issued, epoch, on = p[1], p[2], int(p[3]), int(p[4]), p[5]
            hyb, gen = W["keys"][key]
            head = {"on": W["e1_id"], "below": W["e0_id"], "off": EE}[on]     # below: the entry under the head (draft 53)
            u = O.heartbeat_unsigned(W["nid"], gen, issued, epoch, head)
            b = u + hyb.sign(b"k5r heartbeat", u)          # by hand: issued may be 2^61 or more (KC-12)
            objs[name] = ("hb", b, OrderedDict([("signer_gen", gen), ("issued", issued), ("epoch", epoch),
                                                ("head", H(head)), ("heartbeat", H(b))]))
        elif p[0] == "RR":
            name, epoch, time, lower, key = p[1], int(p[2]), int(p[3]), int(p[4]), p[5]
            assert key == "s2"
            st = W["st1"].copy()
            st.active, st.signer_gen = w.hybrids["signer_standby"].public, 2
            st.standby = Hybrid(rep(0x2A, 32)).public
            check_readme_state(st, "%s: the re-root %s" % (cid, name))
            rr = E.Reroot(lower, time, 0, st)
            body = E.Body(W["nid"], epoch, W["e1_id"], E.REROOT, rr.encode(), st.hash())
            se, rec = sign_entry(w, W["st1"], body, ["tokA", "tokB"], cosigner="signer_standby")
            objs[name] = ("rr", se.encode(), OrderedDict([("entry_id", rec["entry_id"]), ("epoch", epoch), ("time", time),
                                                          ("lower", lower), ("signed_entry", rec["signed_entry"])]))
        elif p[0] == "MACHINE":
            assert p[1] == "M" and p[2] == "s1"
            joined = p[3] == "joined"
            machine = TimeMachine(W["nid"], [W["e0_id"], W["e1_id"]], W["st1"], W["st0"], joined,
                                  int(p[4]), int(p[5]), log)
            machine.epochs = [0, 1]
        else:
            raise AssertionError(line)
    machine.hubs = hubs
    machine.top_from_hb = True             # README (draft 53): a saved top is an accepted heartbeat's
    return lease, objs, machine


def run_events(W, case, log, lease, objs, m):
    short = []           # the log as a case file writes it: each TICKS event summarised in one comment
    for ev in case["events"]:
        p = ev.split()
        if p[0] == "TICKS":
            for _ in range(int(p[1])):
                log.append("TICK M")
                m.tick()
                m.answers(lease)
            short.append("# %s TICK lines (one a second), each followed by its > lines; after the last:" % p[1])
            short.extend(log[-2:])
            continue
        n0 = len(log)
        if p[0] == "GIVE":
            log.append("GIVE M %s" % p[1])
            kind, b, _r = objs[p[1]]
            (m.give_heartbeat if kind == "hb" else m.give_reroot)(b, p[1])
        elif p[0] == "HUBGIVE":
            log.append("HUBGIVE M %s %s" % (p[1], p[2]))
            kind, b, _r = objs[p[1]]
            assert kind == "hb"
            m.give_heartbeat(b, p[1], via=p[2])
        elif p[0] == "RESTART" and p[1:] == ["lost"]:
            # the reference's own event (CN138, control draft 56): a start whose record of the heartbeat, top
            # and the flag is lost (§6.1); not in the case files' grammar
            log.append("RESTART M lost")
            m.restart()
            m.lose_record()
        elif p[0] == "RESTART":
            log.append("RESTART M")
            m.restart()
        elif p[0] == "SETTLE":
            log.append("SETTLE M")
            m.settle()
        else:
            raise AssertionError(ev)
        m.answers(lease)
        short.extend(log[n0:])
    end = OrderedDict([("top", m.top), ("est", m.est), ("time_epoch", m.time_epoch),
                       ("active signer key", "s2" if m.state.signer_gen == 2 else "s1"),
                       ("lease holds", m.lease_holds(lease))])
    return objs, end, short, m.why


def main(cases_dir, out_dir, full_log_path=None):
    g = Gen(cases_dir)
    g.run()
    W = build_world(g)
    t2 = os.path.join(cases_dir, "tier2")
    os.makedirs(out_dir, exist_ok=True)
    summary = OrderedDict()
    full = open(full_log_path, "w") if full_log_path else None
    for fn in sorted(x for x in os.listdir(t2) if x.startswith("t2-kc-") and x.endswith(".json")):
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        log = []
        objs, end, short, why = run_case(g, W, case, log)
        ok_t = short == case["trace"]
        ok_e = json.loads(json.dumps(end)) == case["at the end"]
        time_lines_agree = [x for x in short if not x.startswith("> LEASE")] == [x for x in case["trace"] if not x.startswith("> LEASE")]
        summary[case["id"]] = ("agrees" if ok_t and ok_e else
                               "DISAGREES (finding: %s)" % FINDINGS[case["id"]] if case["id"] in FINDINGS and time_lines_agree
                               else "DISAGREES")
        if not (ok_t and ok_e):
            summary[case["id"] + " diff"] = {"mine": short, "case": case["trace"], "end mine": end,
                                            "end case": case["at the end"]}
        rec = OrderedDict([("case", case["id"]), ("rows", case.get("rows")), ("what", case["what"]),
                           ("network_id", H(W["nid"])), ("head at the start (e1)", H(W["e1_id"])),
                           ("objects", OrderedDict((n, OrderedDict([("kind", k)] + list(r.items())))
                                                   for n, (k, _b, r) in objs.items())),
                           ("log, TICK runs summarised as in the case", short), ("full log lines", len(log)),
                           ("at the end", end),
                           ("why (not part of the log)", [OrderedDict([("object", o), ("reason", r)]) for o, r in why]),
                           ("trace agrees", ok_t), ("at the end agrees", ok_e),
                           ("finding", FINDINGS.get(case["id"]) if not (ok_t and ok_e) else None)])
        with open(os.path.join(out_dir, fn), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        if full:
            full.write("# %s (%s)\n" % (case["id"], case.get("rows")))
            full.write("\n".join(case["definitions"] + log) + "\nRESET\n")
    if full:
        full.close()
    return summary
