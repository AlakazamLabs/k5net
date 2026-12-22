"""Three node records (reference job after control draft 67; control draft 68's CN151), from spec/k5p-control-v1.md
alone, in the form of the node records already in vectors/control/node: numbered frames in flight, delivered by events,
each machine's lines, and each machine's end. Every machine is one of the reference's own:

1. node-submission: a member's SUBMIT, end to end. The hub passes it to the signer's machine and remembers who asked
   (§8.1, draft 62: carriage.py); the signer co-signs it (signer.py, KC's signer) and publishes it to every hub; the
   hubs and members take it by §2.4 and pass it on (the KD machine, machine.py); the SUBMIT_RESULT goes back through the
   hub to that member alone. A stray result from another member is dropped by the hub.
2. node-signer-restart: the signer's catch-up after a start (§5.1, §5.2): HEAD and GET_HELD to each hub, what they name
   fetched and applied, then TIME asked and evaluated, and only then its first heartbeat.
3. node-signer-fork (CN151, control draft 68): the signer given a FORK_PROOF by a hub.

Each step of each record names the line of spec/k5p-control-v1.md (draft 68) it follows, as "L<n>"."""

import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from . import results as R
from .carriage import Carriage
from .machine import Machine
from . import noderecs2 as N2
from .noderecs2 import COMMON, Site, _gen
from .signer import FAILS, HEAD_WAIT, HEARTBEAT_EVERY, IGNORE_FOR, Signer, World as SignerWorld
from .state import Rejected, Malformed, apply_change, encode_leases, le
from .tier1 import H, sign_entry
from .tier2 import TOP
from .timecase import TimeMachine

SPEC = "spec/k5p-control-v1.md, draft 68"
SPEC_69 = "spec/k5p-control-v1.md, draft 71 (L337, L354; CN152)"
HB_ISSUED_AT = 2 + 32 + 4             # §6.1: type, version, network_id[32], signer_gen[4], then issued[8]
HEAD_EVERY = 60                   # L217: a session with a hub exchanges HEAD every 60 seconds
TIME_WAIT = 10                    # §5.2 L354: the evaluation 10 s after a round's first ask at the latest
REASK = 60                        # §5.2 L354: too few answered: it asks again every 60 seconds


# ---------------------------------------------------------------- the machines

class HeadClock:
    """§4.1 step 1, L217 (control draft 72): on a session with a hub each side sends its HEAD at the session's start and
    again 60 seconds after it LAST SENT one on that session (any HEAD it sends there counts, §8.2's too), not at a mark of
    its clock and not from the one it received. Seconds are the record's own (the signer's time can jump)."""

    def __init__(self):
        self.last = {}                            # (sender, receiver) -> when the sender last sent HEAD on that session

    def sent(self, frm, to, now):
        self.last[(frm, to)] = now

    def received(self, frm, to, now):
        """A HEAD from frm reached to: it moves nothing (L217 counts from one's own send)."""

    def due(self, now):
        """The (sender, receiver) pairs whose next HEAD is due now, in ascending order of sender, then receiver."""
        return sorted(k for k, t in self.last.items() if now - t >= HEAD_EVERY)


class NodeSigner(Signer):
    """KC's signer (signer.py) under a node: a HEAD names a head, which is fetched with GET_ENTRIES and applied when it is
    delivered (§5.1 L337-L338, §8.2 L568-L570); after the catch-up it asks TIME of every hub in its list and evaluates
    the reports (§5.2 L354-L356); it signs its first heartbeat only when both are done (§5.1 L335, L337; §5.2 L354)."""

    def emit(self, *w):
        self.log.append("> %s S %s" % (w[0], " ".join(w[1:])) if len(w) > 1 else "> %s S" % w[0])

    def start(self, lost):
        super().start(lost)
        self.time_done = False                    # an evaluation has been made since the start
        self.round_at = None                      # the first ask of the TIME round running now
        self.round_answers = []
        self.next_ask = None
        self.signed = []                          # (issued, heartbeat bytes) of each heartbeat it signs
        self.sync = "Synced"
        self.shown = None                         # the highest (epoch, head) it was shown while Behind
        self.asked = set()
        self.headed = set()                       # hubs whose HEAD has come since the start
        self.whole = set()                        # hubs whose GET_HELD answer has come whole (its HELD_END, §4.3)
        self.held_asked = set()                   # hubs asked GET_HELD on a session since the start

    def held_ask(self, hub):
        """§5.1 L337 (control draft 75): on a new session with a hub after the start, is it asked GET_HELD? On the first
        session with that hub, whenever it comes (before the catch-up or after it), and again on a later session only while
        that hub's answer has not come whole (the session ended first); once it is whole, never again for this. (§4.3's ask
        at a hold's end is another ask.)"""
        if hub in self.whole:
            return False
        self.held_asked.add(hub)
        return True

    def _check_caught_up(self):
        """§5.1 L337 (control draft 71): caught up when at least one hub has answered its HEAD and its GET_HELD whole,
        and it has applied everything the hubs delivered (nothing named is still owed)."""
        if not self.caught_up and (self.headed & self.whole) and not self.pending:
            self.caught_up = True
            self.emit("CAUGHTUP")

    def on_held_end(self, hub):
        """A hub's GET_HELD answer is whole (§4.3: its HELD_END has come with this machine's nonce)."""
        self.whole.add(hub)
        self._check_caught_up()

    def _submit_reroot(self, name, se):
        """§5.2 L353, §5.1 L335: the heartbeat signed at once for a re-root, with its bytes and issued."""
        n0 = len(self.log)
        super()._submit_reroot(name, se)
        if "> HEARTBEAT S" in self.log[n0:]:
            i = n0 + self.log[n0:].index("> HEARTBEAT S")
            hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, self.hb_issued, self.head[0], self.head[1])
            self.signed.append((self.hb_issued, hb))
            self.log[i] = "> HEARTBEAT S %d" % self.hb_issued

    def answer_submit(self, name, se, via, hubs, reply=True):
        """A submission and what the signer sends for it, in order (control draft 76):
        - co-signed (L333), or the same body again (L332: the stored entry, as when it was first co-signed): ENTRY to
          every hub;
        - then the SUBMIT_RESULT (L538: an entry_id and a code) to the peer it came from, when it came over the network;
        - then, for a re-root it accepted, the heartbeat signed at once (L353) to every hub.
        Returns (code, [(frame, to, payload)]), with to None for the peer the submission came from."""
        n_codes, n_signed, n_log = len(self.codes), len(self.signed), len(self.log)
        self.submit(name, se, via)
        new = self.log[n_log:]
        code = self.codes[-1][1] if len(self.codes) > n_codes else 0
        out = []
        if "> COSIGN S %s" % name in new or "> AGAIN S %s" % name in new:
            out += [("ENTRY", h, se.encode()) for h in sorted(hubs)]
        if reply:
            out.append(("SUBMIT_RESULT", None, E.entry_id(se.body.encode()) + bytes([code])))
        for issued, hb in self.signed[n_signed:]:
            out += [("HEARTBEAT", h, (issued, hb)) for h in sorted(hubs)]
        return code, out

    def on_fork_proof(self, a, b, label, peers):
        """§4.1 step 6 (L222), L332: a FORK_PROOF it takes, and to whom it passes it: once, to every hub and peer it has a
        session with, the one it came from too. Returns those peers (none when it held a proof already, or this one
        does not count)."""
        before = self.proof
        self.give_fork_proof(a, b, label)
        return sorted(peers) if before is None and self.proof is not None else []

    def held_ids(self):
        return {eid for _ep, eid in self.held_chain}

    def on_head(self, hub, epoch, head_id):
        """A HEAD from a hub. Returns the hubs to send GET_ENTRIES to (§8.2 L568, L569)."""
        if hub not in self.hubs:
            # job 80 (§5.1 L338, CN48): it has sessions with hubs only, and only a head a hub names is waited for; a head
            # a member names holds nothing up
            return []
        if self.ignored_until.get(hub, -1) > self.time:
            return []
        self.answered = True
        self.headed.add(hub)
        self.last_head_at = self.time
        if head_id in self.held_ids() or (epoch, head_id) <= self.head:
            self._check_caught_up()
            return []
        self.pending.setdefault(head_id, (hub, self.time + HEAD_WAIT))       # L338: fetched; 10 s with no progress
        if self.shown is None or (epoch, head_id) > self.shown:
            self.shown = (epoch, head_id)
        if self.sync == "Synced":
            self.sync = "Behind"
            self.asked = {hub} | set(self.hubs)
            return self._catch_asks([hub] + sorted(h for h in self.hubs if h != hub))   # L568: that sender, then every hub
        if hub not in self.asked:
            self.asked.add(hub)
            return self._catch_asks([hub])                                  # L569
        return []

    def _catch_asks(self, hubs):
        """Control draft 97 (§8's table): a catch-up's GET_ENTRIES is resent 1, 2 and 4 s apart (at 1, 3 and 7 s) while
        no entry has extended its head, then abandoned until the next HEAD that shows a higher epoch."""
        asks = getattr(self, "catch_asks", {})
        for h in hubs:
            asks[h] = [self.time + 1, [2, 4]]
        self.catch_asks = asks
        return hubs

    def resend_catch_asks(self, sessions):
        out = []
        asks = getattr(self, "catch_asks", {})
        for h in sorted(asks):
            nxt, gaps = asks[h]
            if nxt is not None and self.time >= nxt:
                asks[h] = [self.time + gaps[0], gaps[1:]] if gaps else [None, []]
                if h in sessions:
                    out.append(("GET_ENTRIES", h))
        return out

    def on_part(self, hub, head_id):
        """§5.1 L339 (job 80): a part of a large entry it waits for is progress: the 10 s start again."""
        if head_id in self.pending:
            self.pending[head_id] = (self.pending[head_id][0], self.time + HEAD_WAIT)

    def on_entry(self, hub, name, se, new):
        """An ENTRY. Returns "held" (dropped before any signature, L590), "applied", "kept" or "not next"."""
        eid = E.entry_id(se.body.encode())
        if eid in self.held_ids():
            return "held"
        if se.body.prev != self.head[1] or se.body.epoch != self.head[0] + 1:
            kept = getattr(self, "kept_branch", {})
            parent = self.state_at.get(se.body.prev) or kept.get(se.body.prev)
            if self.pending and parent is not None and se.body.prev != self.head[1]:
                # §5.1 L339 (job 80, CN49): an entry it can't apply (the other branch of a fork) is kept as §4 says and
                # doesn't hold the signer up: a named head it reaches is delivered
                try:
                    st_ = E.accept_ordinary(parent, se.body.prev, se.body.epoch - 1, self.network_id, se, check_epoch=False)
                except (Rejected, Malformed):
                    return "not next"
                kept[eid] = st_
                self.kept_branch = kept
                self.pending.pop(eid, None)
                self.emit("KEEP", name)
                self._check_caught_up()
                return "kept"
            return "not next"
        E.accept_ordinary(self.state, self.head[1], self.head[0], self.network_id, se)
        self.catch_asks = {}                     # §8's table: an entry that extends its head answers the catch-up
        self.held_chain.append((se.body.epoch, eid))
        self.state = new
        self.state_at[eid] = new
        self.emit("APPLY", name)
        for h in [h for h in self.pending if h in self.held_ids()]:
            del self.pending[h]                                             # L338: delivered and valid
        if self.sync == "Behind" and self.shown is not None and self.head >= self.shown:
            self.sync = "Synced"                                            # L570
        self._check_caught_up()
        return "applied"

    def ask_time(self, hub):
        """§5.2 L354 (control draft 69): a TIME ask to a hub as its session comes up (and again in each later round). The
        round's evaluation is due 10 seconds after its first ask. Returns True (the ask is sent)."""
        if self.round_at is None:
            self.round_at = self.time
            self.round_answers = []
        return True

    def on_report(self, hub, hb, est):
        """A TIME report (L547). Returns the heartbeat signed at once, if the evaluation it completes moves the time."""
        self.report(hub, hb, est)                                           # L355
        if self.round_at is not None and hub not in self.round_answers:
            self.round_answers.append(hub)
            if set(self.round_answers) >= set(self.hubs):
                return self._evaluate()                                     # L354: every hub in the list has answered
        return None

    def _evaluate(self):
        """L356 (draft 69, L354): evaluate; with too few candidates, ask again 60 seconds later; a forward move with the
        catch-up done signs a heartbeat at once, which counts as the last (L335)."""
        before = self.time
        self.evaluate(len(self.hubs))
        self.round_at = None
        self.time_done = True
        if len(self.candidates) * 2 <= len(self.hubs):
            self.next_ask = self.time + REASK                               # L354: too few: ask again (CQ-69-1's reading)
            self.emit("TIME", "at %d too few (%d of %d): no move; asks again at %d" % (self.time, len(self.candidates),
                                                                                      len(self.hubs), self.next_ask))
        elif self.time == before:
            self.emit("TIME", "at %d no move" % self.time)
        if self.time > before and self.caught_up:
            return self._sign()
        return None

    def may_sign_heartbeat(self):
        """§5.1 L337: nothing signed until caught up. §5.2 L354 (draft 69): heartbeats do not wait for an evaluation."""
        return self.caught_up

    def _sign(self):
        if self.not_signer:
            return None                                  # §5.2 L355 (draft 79): no longer the signer
        if not self.key_ok:
            self._missed_heartbeat()                     # L334 (draft 78): not signed, with the alarm
            self.emit("HEARTBEAT", "missed at %d: the key cannot be used" % self.time)
            return None
        self.since_hb = self.time
        self.signatures_made += 1
        hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, self.time, self.head[0], self.head[1])
        if O.heartbeat_check(hb, self.network_id, self.state.signer_gen, self.state.active) is None:
            self._stop("a heartbeat its key made does not verify under the active signer key")   # L355: the backstop
            return None
        assert not self.signed or self.time > self.signed[-1][0]          # L892: no issued at or below an earlier one
        self.signed.append((self.time, hb))
        self.emit("HEARTBEAT", str(self.time))
        return hb

    def tick(self, sessions=()):
        """A second of signer time (§5.2): the base tick's waits; the TIME round's 10 seconds and the re-ask (L354); the
        heartbeat (L335). Returns what it sends: [("HEARTBEAT", bytes)] and [("TIME", hub)] for each re-ask."""
        out = []
        self.time += 1
        for h in [h for h, t in self.ignored_until.items() if t <= self.time]:
            del self.ignored_until[h]
        for nm, (hub, deadline) in sorted(self.pending.items()):
            if self.time >= deadline:
                del self.pending[nm]
                self.fails[hub] = self.fails.get(hub, 0) + 1
                self.failed_heads = getattr(self, "failed_heads", []) + [(self.time, hub, nm)]   # L339: in its status
                if self.fails[hub] >= FAILS:
                    self.fails[hub] = 0
                    self.ignored_until[hub] = self.time + IGNORE_FOR
                    self.emit("IGNORE", hub)
                    for other in [k for k, (h, _d) in self.pending.items() if h == hub]:
                        del self.pending[other]                             # L339: an ignored hub holds nothing up
        self._check_caught_up()
        if self.round_at is not None and self.time >= self.round_at + TIME_WAIT:
            hb = self._evaluate()                                           # L354: 10 s after the round's first ask
            if hb is not None:
                out.append(("HEARTBEAT", hb))
        out += self.resend_catch_asks(sessions)
        if self.next_ask is not None and self.time >= self.next_ask:
            self.next_ask = None
            for h in sorted(h for h in self.hubs if h in sessions):
                self.ask_time(h)
                out.append(("TIME", h))
        if self.may_sign_heartbeat() and (self.since_hb is None or self.time - self.since_hb >= HEARTBEAT_EVERY):
            hb = self._sign()
            if hb is not None:
                out.append(("HEARTBEAT", hb))
        return out


def world(g):
    """KC's signer world (signer.World): CV2's e0 and e1, then the second hub h2 (add-hub2, p0). Two hubs, hub and h2; the
    members alpha (admin), bravo and charlie; the signer's machine is the member `signer`."""
    W = SignerWorld(g, 2, members=False)
    se_p0, st_p0 = W.entries[W.p0]
    chain = []
    prev = bytes(32)
    for n in W.entries:
        se, _st = W.entries[n]
        eid = E.entry_id(se.body.encode())
        chain.append((eid, se.body.epoch, prev))
        prev = eid
    pids = {"hub": st_p0.hubs[0].peer_id, "h2": st_p0.hubs[1].peer_id}
    for m in st_p0.members:
        pids[m.name.rstrip(b"\0").decode()] = m.peer_id
    return W, chain, st_p0, pids


def ord_body(W, prev_se, prev_st, n, epoch_add=1):
    """KC's "ord" body (signer.py's case runner): a lease change (0x07) whose role-3 lease is 600 + n, approved by tokA
    and tokB. Returns (signed entry without co-signature, the state after it)."""
    leases = list(prev_st.leases)
    leases[3] = 600 + n
    ch = encode_leases(leases)
    new = apply_change(prev_st, 0x07, ch)
    body = E.Body(W.network_id, prev_se.body.epoch + epoch_add, E.entry_id(prev_se.body.encode()), 0x07, ch, new.hash())
    se, _rec = sign_entry(W.w, prev_st, body, ["tokA", "tokB"])
    bare = E.SignedEntry.decode(E.SignedEntry(se.body, se.approvals, se.device_sig, 0, None).encode())
    return bare, new


def new_signer(W, chain, st, time, log, hubs=("hub", "h2")):
    s = NodeSigner(W.network_id, [(ep, eid) for eid, ep, _p in chain], st, W.g.state0, chain[0][0], time,
                   W.w.hybrids["signer_active"], log)
    s.hubs = list(hubs)
    s.base_epoch = 0
    return s


def running(s):
    """A signer that has been running: caught up, its TIME catch-up done, a HEAD from a hub this second and its last
    heartbeat signed this second (stated in the record; nothing of it is in the log)."""
    s.start(False)
    s.answered, s.caught_up, s.time_done = True, True, True
    s.last_head_at = s.since_hb = s.time
    s.held_asked = set(s.hubs)                    # L337: each hub of its list was asked, and answered whole, before
    s.whole = set(s.hubs)


# ---------------------------------------------------------------- 1. a submission, end to end

def node_submission(g):
    W, chain, st, pids = world(g)
    names = {pid: n for n, pid in pids.items()}
    site = Site()
    kd = {n: Machine(n, W.network_id, chain, st, W.g.state0, TOP, names, site.log)
          for n in ("hub", "h2", "alpha", "bravo", "charlie")}
    carriage = {h: Carriage(h, True, signer_machine="S") for h in ("hub", "h2")}
    S = new_signer(W, chain, st, 1000, site.log)
    running(S)
    asker = R.Asker()
    p0_se, p0_st = W.entries[W.p0]
    b1, _new = ord_body(W, p0_se, p0_st, 1)
    rid = E.entry_id(b1.body.encode())
    label = {rid: "b1"}
    for a, b in (("alpha", "hub"), ("charlie", "hub"), ("hub", "S"), ("h2", "S"), ("bravo", "h2")):
        site.session(a, b)
    for h, c in carriage.items():
        c.sessions = set(site.peers(h))
    frames = OrderedDict()
    got = []

    def handler(frm, to, frame, what, payload):
        if to == "S":
            if frame == "SUBMIT":
                se = E.SignedEntry.decode(payload)
                code, out = S.answer_submit(what, se, "net", site.peers("S"))   # L330, L331, L333; draft 76
                for fr, p, body in out:
                    if fr == "ENTRY":
                        frames["ENTRY b1 (co-signed by s1)"] = H(body)
                        site.send("S", p, "ENTRY", what, body)             # L333: to every hub
                    elif fr == "SUBMIT_RESULT":
                        frames["SUBMIT_RESULT b1 (code %d)" % code] = H(body)
                        site.send("S", frm, "SUBMIT_RESULT", what, body)   # L550: to the peer it came from
                    else:
                        raise AssertionError("no re-root here")
            elif frame == "ENTRY":
                site.log.append("> DROP S ENTRY %s (held already: dropped before any signature, L590)" % what)
            return
        if frame == "SUBMIT" and to in carriage:                           # L537, L550
            for p in carriage[to].request(rid, frm, 0):
                site.send(to, p, frame, what, payload)
            return
        if frame == "SUBMIT_RESULT":
            if to in carriage:
                out = carriage[to].result(rid, frm, 0)                     # L550
                if not out:
                    site.log.append("> DROP %s SUBMIT_RESULT %s from %s (counted)" % (to, what, frm))
                for p in out:
                    site.send(to, p, frame, what, payload)
            else:
                shown = asker.receive("SUBMIT_RESULT", payload)            # L520, L538
                got.append((to, shown))
                site.log.append("> GOT %s SUBMIT_RESULT %s: %s" % (to, what, shown))
            return
        if frame == "ENTRY":
            m = kd[to]
            if rid in m.chain:
                site.log.append("> DROP %s ENTRY %s (held already: dropped before any signature, L590)" % (to, what))
                return
            n0 = len(site.log)
            m.give_entry(payload, what)                                    # L567: §2.4
            if "> ACCEPT %s %s" % (to, what) in site.log[n0:]:
                for p in N2.pass_on_targets(site.peers(to), frm):          # L567; L585 (draft 77): not to its sender
                    site.send(to, p, "ENTRY", what, payload)
            return
        raise AssertionError((frm, to, frame))

    frames["SUBMIT b1 (the body with tokA's and tokB's approvals, no co-signature)"] = H(b1.encode())
    site.log.append("ISSUE alpha b1 (the admin's tool on alpha's machine; alpha's one hub is hub)")
    asker.ask("SUBMIT_RESULT", rid, "b1")
    site.send("alpha", "hub", "SUBMIT", "b1", b1.encode())
    stray = rid + bytes([1])
    frames["the stray SUBMIT_RESULT from charlie (code 1)"] = H(stray)
    site.log.append("STRAY charlie b1 (charlie learned the pending id; a false refusal, code 1)")
    site.send("charlie", "hub", "SUBMIT_RESULT", "b1", stray)
    site.run(handler)
    accepted = sorted(n for n in kd if any(l == "> ACCEPT %s b1" % n for l in site.log))
    assert got == [("alpha", "accepted")], got                             # to alpha alone, code 0, once
    assert accepted == ["alpha", "bravo", "charlie", "h2", "hub"], accepted
    assert carriage["hub"].counted == {"a result from a peer it sends no requests to": 1}, carriage["hub"].counted
    assert not carriage["hub"].pairs and S.head[1] == rid and all(m.head_id == rid for m in kd.values())
    N2.assert_no_echo(site.log)                                            # L585 (draft 77)
    steps = [
        ("ISSUE / > SEND alpha hub SUBMIT", "L537: SUBMIT, a body with approvals, to the signer; a hub forwards it. L330: "
                                            "the signer takes a submission over its session with a hub"),
        ("> SEND hub S SUBMIT", "L550: a hub passes a SUBMIT to the signer's machine and remembers (entry_id, the peer it "
                                "came from) for 60 seconds"),
        ("STRAY / > DROP hub SUBMIT_RESULT ... from charlie", "L550: a hub takes a result only from the signer's machine; "
                                                              "from any other peer it is dropped and counted, sent to nobody, "
                                                              "and the pairs stay"),
        ("> COSIGN S b1", "L331: co-signed only if it passes §2.4 on the signer's own head; L341: a HEAD from a hub in the "
                          "last 150 seconds; the position saved before it signs"),
        ("> SEND S <hub> ENTRY", "L333: it publishes each signed entry to every hub (ENTRY, L526), the entry first and then "
                                 "the SUBMIT_RESULT (control draft 77)"),
        ("> SEND S hub SUBMIT_RESULT", "L550: the signer sends its result to the peer the request came from; L538: code 0, "
                                       "accepted"),
        ("> ACCEPT <machine> b1 and its ENTRY on", "L567: an ENTRY extending the head, valid: §2.4; pass it on; L585 (control "
                                                   "draft 77): to every session but the one it came on (L333: the hubs pass it "
                                                   "to members, who pass it on to each other)"),
        ("> SEND hub alpha SUBMIT_RESULT / > GOT alpha", "L550: a result it takes goes to every peer remembered for that id, "
                                                         "and to them alone; the pairs are then forgotten"),
    ]
    return OrderedDict([
        ("record", "node-submission"), ("spec", SPEC),
        ("what", "KC's signer world: CV2's e0 and e1, then h2 (add-hub2, p0): two hubs, hub and h2; alpha (admin), bravo and "
                 "charlie; the signer's machine S. Sessions: alpha-hub, charlie-hub, hub-S, h2-S, bravo-h2. S has been running "
                 "at signer time 1000: caught up, its TIME catch-up done, a HEAD from a hub this second. The admin's tool on "
                 "alpha's machine submits b1 (KC's ord body on p0: a lease change approved by tokA and tokB) to hub; charlie, "
                 "which learned the pending id, sends hub a false refusal for it. Everything in flight is then delivered, "
                 "oldest first"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("ISSUE <machine> <body>", "the admin's tool on that machine sends a SUBMIT to its hub"),
            ("STRAY <machine> <id>", "that machine sends a hub a SUBMIT_RESULT it was never sent"),
            ("> COSIGN / > REFUSE S <body>", "KC's signer lines (tier 2's format)"),
            ("> ACCEPT / > REFUSE <machine> <entry>", "the KD machine's lines (tier 2's format)"),
            ("> DROP <machine> <frame> <id> ...", "a frame a machine drops, and why"),
            ("> GOT <machine> SUBMIT_RESULT <id>: <shown>", "the result reaches the machine that asked, as it shows it")])),
        ("notes", ["every session in the record predates it (the SESSION lines name them): no HEAD exchange or heartbeat "
                   "hand-over of a session's start is in it, and no time passes, so no HEAD of L217's 60 seconds either"]),
        ("steps, with the spec line each follows", OrderedDict(steps)),
        ("readings", ["none: since control draft 77 the order of the signer's sends (L333) and the pass-on without an "
                      "echo (L585) are the spec's"]),
        ("frames", frames), ("log", site.log),
        ("at the end", OrderedDict(
            [("S", OrderedDict([("head", "b1"), ("co-signed", 1), ("saved position p0", "b1")]))] +
            [(n, OrderedDict([("head", "b1" if m.head_id == rid else m.head_id.hex())])) for n, m in kd.items()] +
            [("hub's carriage", OrderedDict([("pairs", len(carriage["hub"].pairs)), ("counted", carriage["hub"].counted)])),
             ("alpha", OrderedDict([("shown", [s for _t, s in got]), ("waiting", len(asker.waiting))]))]))])


# ---------------------------------------------------------------- 2. the signer's catch-up after a start

class NodeHub:
    """A hub as the signer's catch-up sees it: its chain (to answer HEAD, GET_ENTRIES and GET_HELD, §8.1), and its time,
    KC's time machine (timecase.TimeMachine, a hub): it takes the heartbeats it is sent by §6.2 (issued above its top),
    its est runs with its clock (§6.3 rule 1), and it answers TIME with the heartbeat with the highest issued it holds and
    its own est (§5.2 L354). It holds no held re-root, veto or objection. Its time machine's own lines are kept apart
    from the record's log."""

    def __init__(self, name, chain_entries, hb, est, network_id, state, base):
        self.name, self.entries = name, chain_entries
        issued = int.from_bytes(hb[HB_ISSUED_AT:HB_ISSUED_AT + 8], "little")
        self.tm = TimeMachine(network_id, [E.entry_id(se.body.encode()) for _n, se in chain_entries], state, base,
                              False, issued, est, [])
        self.tm.is_hub = True
        self.tm.held_hb = bytes(hb)
        self.live = False                         # its clock is counted from when its session with S comes up

    def tick(self):
        if self.live:
            self.tm.tick()

    def take(self, hb, label):
        """A HEARTBEAT on its session with S. Returns True if accepted (§6.2)."""
        n = len(self.tm.log)
        self.tm.give_heartbeat(hb, label)
        return self.tm.log[n:] == ["> ACCEPT M %s" % label]

    def report(self):
        """§5.2 L354: the heartbeat with the highest issued it holds, and its own est."""
        hb = self.tm.held_hb
        return hb, self.tm.est, int.from_bytes(hb[HB_ISSUED_AT:HB_ISSUED_AT + 8], "little")

    @property
    def head(self):
        n, se = self.entries[-1]
        return n, se.body.epoch, E.entry_id(se.body.encode())


RUN_EACH_SECOND = True     # the records deliver within each second (a mutation sets False: one RUN per TICKS)


def sec_check(log, sent_in):
    """Between two SEND lines of different seconds of the record, a RUN: what is sent in a second is delivered in it."""
    last, run_since = None, False
    for line in log:
        if line == "RUN":
            run_since = True
        elif line.startswith("> SEND "):
            sec = sent_in[line.split()[2]]
            if last is not None and sec != last:
                assert run_since, "no RUN between the sends of second %s and of second %s" % (last, sec)
            if sec != last:
                run_since = False
            last = sec


def node_signer_restart(g):
    W, chain, st, pids = world(g)
    p0_se, p0_st = W.entries[W.p0]
    real, real_st = ord_body(W, p0_se, p0_st, 1)
    real_co = E.SignedEntry.decode(real.encode())
    msg = E.cosign_message(real_co.body.encode(), real_co.approvals_bytes(), len(real_co.approvals), real_co.device_sig)
    real_co.cosign_key, real_co.cosign = 1, W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
    real_id = E.entry_id(real.body.encode())
    hb1250 = O.heartbeat(W.w.hybrids["signer_active"], W.network_id, st.signer_gen, 1250, real.body.epoch, real_id)
    hub_entries = [(n, W.entries[n][0]) for n in W.entries] + [("real", real_co)]
    hubs = {"hub": NodeHub("hub", hub_entries, hb1250, 1310, W.network_id, real_st, W.g.state0),
            "h2": NodeHub("h2", hub_entries, hb1250, 1300, W.network_id, real_st, W.g.state0)}
    reports = []
    site = Site()
    S = new_signer(W, chain, st, 1000, site.log)
    nonce = {}
    frames = OrderedDict([("real (co-signed by s1 before the start)", H(real_co.encode())),
                          ("h1250 (issued 1250, naming real)", H(hb1250))])
    lag = {"h2": True}                                                     # h2's TIME report is slow (delivered at 1008)
    order = []

    def send_head(frm, to):
        hc.sent(frm, to, clock[0])                                         # L217: counted from one's own send
        if frm == "S":
            n, ep, hid = "p0" if S.head[1] == chain[-1][0] else "real", S.head[0], S.head[1]
        else:
            n, ep, hid = hubs[frm].head
        site.send(frm, to, "HEAD", "epoch=%d head=%s" % (ep, n), (ep, hid))

    def handler(frm, to, frame, what, payload):
        if to == "S":
            if frame == "HEAD":
                hc.received(frm, to, clock[0])
                ep, hid = payload
                for h in S.on_head(frm, ep, hid):                          # L568, L569
                    site.send("S", h, "GET_ENTRIES", "from_epoch=%d count=64" % (S.head[0] + 1), S.head[0] + 1)
            elif frame == "HELD_END":
                assert payload[:8] == nonce[frm]
                site.log.append("> WHOLE S %s (its GET_HELD answer: no veto, objection or held re-root; L542, L532)" % frm)
                order.append(("whole", frm))
                before = S.caught_up
                S.on_held_end(frm)                                         # L337 (draft 71)
                if S.caught_up and not before:
                    order.append(("caught up", S.time))
            elif frame == "ENTRY":
                n = what
                se = E.SignedEntry.decode(payload)
                before = S.caught_up
                r = S.on_entry(frm, n, se, real_st)
                if r == "held":
                    site.log.append("> DROP S ENTRY %s (held already: dropped before any signature, L590)" % n)
                if S.caught_up and not before:
                    order.append(("caught up", S.time))
                    for h in site.peers("S"):                              # L570: Synced: one HEAD to every session
                        send_head("S", h)
            elif frame == "TIME":
                hb, est = payload[1:1 + len(hb1250)], int.from_bytes(payload[1 + len(hb1250):], "little")
                signed = S.on_report(frm, hb, est)                         # L354-L356
                order.append(("report", frm, S.time))
                if signed is not None:
                    send_hb(signed)                                        # L354: at once, with the new time
            elif frame == "HEARTBEAT":
                site.log.append("> DROP S HEARTBEAT %s (a signer takes no heartbeat: its time moves only by §5.2's evaluation "
                                "and a re-root, L353-L356)" % what)
            return
        hub = hubs[to]
        if frame == "HEAD":
            hc.received(frm, to, clock[0])
            return                                                         # L568: a lower epoch moves nothing at the hub
        if frame == "GET_HELD":
            send_head(to, "S")                                             # L542: ... then HEAD, then HELD_END
            body = payload + E.entry_id(W.g.e0.body.encode()) + bytes([0, 0, 0])
            frames.setdefault("HELD_END from %s" % to, H(body))
            site.send(to, "S", "HELD_END", "nonce=%d (empty)" % int.from_bytes(payload, "little"), body)
        elif frame == "GET_ENTRIES":
            for n, se in hub.entries:
                if se.body.epoch >= payload:
                    site.send(to, "S", "ENTRY", n, se.encode())            # L525: the next entries from from_epoch
        elif frame == "TIME":
            hb_, est_, iss = hub.report()                                  # L354: the newest it holds
            reports.append((to, S.time, iss, est_))
            body = bytes([1]) + hb_ + le(est_, 8)
            frames.setdefault("TIME report from %s (h%d, est %d)" % (to, iss, est_), H(body))
            fid = site.send(to, "S", "TIME", "report (h%d, est=%d)" % (iss, est_), body)
            if lag.get(to):
                held_back.append(fid)
        elif frame == "HEARTBEAT":
            top = hub.tm.top
            if hub.take(payload, what):                                    # §6.2: issued above its top
                site.log.append("> TAKE %s HEARTBEAT %s (its top now %d)" % (to, what, hub.tm.top))
            else:
                site.log.append("> REFUSE %s HEARTBEAT %s (§6.2 step 4: not above its top, %d)" % (to, what, top))
        else:
            raise AssertionError(frame)

    held_back = []
    clock, hc = [0], HeadClock()              # seconds since the record began; L217's per-session HEAD clock

    sent_in = {}                             # fid -> the record's second it was sent in

    def mark():
        for f in site.flight:
            sent_in.setdefault(f, clock[0])

    def run():
        mark()
        if not any(f not in held_back for f in site.flight):
            return
        site.log.append("RUN")
        while any(f not in held_back for f in site.flight):
            site.deliver(next(f for f in site.flight if f not in held_back), handler)
            mark()

    def send_hb(hb):
        frames.setdefault("heartbeat issued %d" % S.time, H(hb))
        for h in site.peers("S"):
            site.send("S", h, "HEARTBEAT", "issued=%d" % S.time, hb)

    def ticks(n):
        site.log.append("TICKS %d" % n)
        for _ in range(n):
            clock[0] += 1
            for h in hubs.values():
                h.tick()                                                   # §6.3 rule 1, from its session's start
            for kind, x in S.tick(site.peers("S")):
                if kind == "HEARTBEAT":
                    send_hb(x)
                elif kind == "GET_ENTRIES":
                    site.send("S", x, "GET_ENTRIES", "from_epoch=%d count=64 (again, §8)" % (S.head[0] + 1), S.head[0] + 1)
                else:
                    site.send("S", x, "TIME", "ask", bytes([0]))
            for frm, to in hc.due(clock[0]):                               # L217: 60 s after its own last HEAD there
                send_head(frm, to)
            mark()
            if RUN_EACH_SECOND:
                run()                                                      # delivered in the second it is sent
        run()

    site.log.append("START S lost (signer time 1000, its saved value; an old disk: its log ends at p0, its records lost)")
    S.start(True)
    ticks(5)                                                               # L340: no hub, no signature
    for h in ("hub", "h2"):
        site.session("S", h)
        hubs[h].live = True
        send_head("S", h)                                                  # L217: HEAD when a session is Established
        send_head(h, "S")
        hb_, _est, iss = hubs[h].report()
        site.send(h, "S", "HEARTBEAT", "issued=%d" % iss, hb_)
        nonce[h] = le(1, 8)
        if S.held_ask(h):                                                  # L337 (draft 75): its first session after the start
            site.send("S", h, "GET_HELD", "nonce=1", nonce[h])             # L542
        S.ask_time(h)
        site.send("S", h, "TIME", "ask", bytes([0]))                       # L354: beside HEAD and GET_HELD
    run()
    ticks(3)
    fid = held_back.pop(0)
    site.log.append("LATE %s (h2's TIME report, sent at 1005, arrives now)" % fid)
    site.deliver(fid, handler)
    run()
    ticks(61)
    sec_check(site.log, sent_in)
    hb_times = [t for t, _b in S.signed]
    assert ("caught up", 1005) in order and [o for o in order if o[0] == "whole"] == [("whole", "hub"), ("whole", "h2")]
    assert order.index(("whole", "h2")) < order.index(("caught up", 1005))
    # L335: the first 1 s after the catch-up, from the saved time; L354: at once when h2's report moves the time
    assert S.time_done and hb_times == [1006, 1300, 1360], hb_times
    assert S.head[1] == real_id
    # L354: each report names the newest heartbeat the hub holds when it sends it: both at 1005, before any heartbeat
    assert reports == [("hub", 1005, 1250, 1310), ("h2", 1005, 1250, 1300)], reports
    # §8 (control draft 96): the signer's TIME has its own rounds (§5.2): h2's slow report draws no resend inside the round
    assert [l for l in site.log if " S h2 TIME ask" in l] == [l for l in site.log if " S h2 TIME ask" in l][:1], site.log
    assert [h.report()[2] for h in hubs.values()] == [1360, 1360]       # each took 1300 and 1360 (§6.2); 1006 refused
    steps = [
        ("START S lost", "L337: after any start it signs nothing, no entry and no heartbeat, until it has caught its log up "
                         "from the hubs; L354: on a restart it sets its time to the saved value"),
        ("TICKS 5 (no line)", "L340: if no hub answers at a start, the signer waits; it signs no heartbeat"),
        ("SESSION, > SEND HEAD both ways", "L217: every session exchanges HEAD frames when it becomes Established (L524)"),
        ("> SEND S <hub> GET_HELD", "L337: it asks every hub GET_HELD and holds what it is given before its first signature; "
                                    "L542: answered with every held object, then HEAD, then HELD_END with that nonce"),
        ("> SEND S <hub> GET_ENTRIES", "L568: a HEAD showing a higher epoch: GET_ENTRIES from the head's epoch + 1, to that "
                                       "sender and to every hub; L569: no second ask of a sender asked since it became Behind"),
        ("> APPLY S real", "L337, L338: it applies every entry that is delivered and valid; L570: Synced when its head reaches "
                           "the highest epoch it was shown, and it sends one HEAD to every session"),
        ("> CAUGHTUP S", "L337 (draft 71): caught up when at least one hub has answered its HEAD and its GET_HELD whole, and "
                         "it has applied everything the hubs delivered"),
        ("> SEND S <hub> TIME ask", "L354 (draft 69): at its start a TIME ask (L547) to every hub in the hub list, to each "
                                    "when its session with that hub is up, beside HEAD and GET_HELD"),
        ("> HEARTBEAT S 1006", "L335: the first is due at the first second after its catch-up is done; L354: heartbeats do not "
                               "wait for an evaluation, and this one is signed from the time the signer then has (the saved "
                               "time, counted on)"),
        ("> TIMESET S 1300", "L354: the evaluation comes when every hub in the list has answered (h2's report, 3 s after the "
                             "first ask, before the 10 s); L355: a report gives issued + min(est - issued, 604,800) under its "
                             "own key; L356: with more than half giving one, it moves to the lowest, if higher"),
        ("> HEARTBEAT S 1300", "L354: when an evaluation moves its time forward and it is caught up, it signs a heartbeat at "
                               "once; L335: it counts as the last"),
        ("> HEARTBEAT S 1360", "L335: each later one 60 seconds after the last one signed"),
        ("> SEND <hub> S HEARTBEAT at a session's start", "L421: peers pass the newest heartbeat they hold to each new "
                                                          "session; the signer drops it (a reading: its time moves only by "
                                                          "§5.2's evaluation and a re-root, L353-L356)"),
        ("> SEND HEAD both ways, 60 s after a session's last exchange", "L217: a session with a hub exchanges HEAD every 60 "
                                                                       "seconds, counted per session in the seconds of the "
                                                                       "record, which the signer's time jumps over"),
        ("> TAKE / > REFUSE <hub> HEARTBEAT", "§6.2: a hub takes a heartbeat whose issued is above its top"),
    ]
    return OrderedDict([
        ("record", "node-signer-restart"), ("spec", SPEC_69),
        ("what", "KC's signer world with two hubs (p0 = add-hub2). The signer S starts from an old disk (CN44's case): its log "
                 "ends at p0 and its records are lost; its saved signer time is 1000. Both hubs hold real, the entry after "
                 "p0 that S co-signed before the start, and the heartbeat h1250 (issued 1250, naming real). Five seconds pass "
                 "with no hub; then S's sessions with hub and h2 come up, when hub's est is 1310 and h2's 1300 (each hub is KC's "
                 "time machine: its est runs with its clock, and it takes the heartbeats it is sent, §6.2). h2's TIME report is "
                 "slow: it is delivered three seconds after it is sent (control draft 69: CQ-68-1 settled)"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("START S lost", "the signer starts without its records, its time set to the saved value"),
            ("TICKS <n>", "n seconds of signer time pass; what is sent in a second is delivered in that second"),
            ("RUN", "every frame in flight is delivered, oldest first, except one held back as slow"),
            ("LATE <fid>", "the slow frame arrives: its DELIVER line follows"),
            ("> APPLY / > CAUGHTUP / > TIMESET / > HEARTBEAT S ...", "KC's signer lines (tier 2's format); HEARTBEAT names "
                                                                     "its issued"),
            ("> WHOLE S <hub>", "that hub's GET_HELD answer is whole (its HELD_END has come)"),
            ("> TAKE / > REFUSE <hub> HEARTBEAT ...", "a hub takes a heartbeat it is sent if its issued is above its top (§6.2), "
                                                "and holds it as its newest"),
            ("> DROP S HEARTBEAT ...", "a heartbeat a hub hands the signer at a new session (L421): the signer takes none"),
            ("> DROP S ENTRY <name> ...", "an entry it already holds")])),
        ("steps, with the spec line each follows", OrderedDict(steps)),
        ("readings", ["a hub given a HEAD at a lower epoch than its own does nothing (§8.2 has no row for it)"]),
        ("frames", frames), ("log", site.log),
        ("at the end", OrderedDict([("S", OrderedDict([("head", "real"), ("signer time", S.time), ("caught up", S.caught_up),
                                                       ("heartbeats signed (issued)", hb_times),
                                                       ("TIME candidates", OrderedDict(sorted(S.candidates.items())))]))]))])


# ---------------------------------------------------------------- 3. CN151: the signer given a fork proof

def node_signer_fork(g):
    W, chain, st, pids = world(g)
    site = Site()
    S = new_signer(W, chain, st, 1000, site.log)
    running(S)
    p0_se, p0_st = W.entries[W.p0]
    x1, x1_st = ord_body(W, p0_se, p0_st, 1)
    x1b, _x1b_st = ord_body(W, p0_se, p0_st, 2)
    # x1b: another body for p0's position, approved by tokA and tokB, co-signed by s1 (a second process of the signer, as
    # §5.1's "What is left" describes: one restored from an image that reached only hubs that were behind)
    msg = E.cosign_message(x1b.body.encode(), x1b.approvals_bytes(), len(x1b.approvals), x1b.device_sig)
    x1b_co = E.SignedEntry.decode(x1b.encode())
    x1b_co.cosign_key, x1b_co.cosign = 1, W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
    names = {E.entry_id(x1.body.encode()): "x1", E.entry_id(x1b.body.encode()): "x1b"}
    frames = OrderedDict()
    site.session("hub", "S")
    results = []

    def handler(frm, to, frame, what, payload):
        if to == "S" and frame == "SUBMIT":
            se = E.SignedEntry.decode(payload)
            code, out = S.answer_submit(what, se, "net", site.peers("S"))  # L333, L332, L353 (draft 76)
            results.append((what, code))
            for fr, p, body in out:
                if fr == "ENTRY":
                    frames.setdefault("%s (co-signed)" % what, H(body))
                    site.send("S", p, "ENTRY", what, body)
                elif fr == "SUBMIT_RESULT":
                    frames.setdefault("SUBMIT_RESULT %s (code %d)" % (what, code), H(body))
                    site.send("S", frm, "SUBMIT_RESULT", "%s code=%d" % (what, code), body)
                else:
                    issued, hb = body
                    frames.setdefault("heartbeat issued %d" % issued, H(hb))
                    site.send("S", p, "HEARTBEAT", "issued=%d" % issued, hb)
        elif to == "S" and frame == "FORK_PROOF":
            a, b = payload
            for p in S.on_fork_proof(a, b, what, site.peers("S")):         # L332, L212, L214; L222: passed on
                site.send("S", p, "FORK_PROOF", what, payload)
        elif to == "S" and frame == "HEAD":
            hc.received(frm, to, clock[0])
            S.last_head_at = S.time
        elif to == "hub" and frame == "FORK_PROOF":
            site.log.append("> GOT hub FORK_PROOF %s (it holds this proof: it sent it, so passes nothing on)" % what)
        elif to == "hub":
            site.log.append("> GOT hub %s %s" % (frame, what))
        else:
            raise AssertionError((frm, to, frame))

    def submit(n, se):
        frames.setdefault("SUBMIT %s" % n, H(se.encode()))
        site.send("hub", "S", "SUBMIT", n, se.encode())
        site.run(handler)

    # the session predates the record: its last HEAD exchange, both ways, was at its start (signer time 1000)
    clock, hc = [0], HeadClock()
    hc.sent("S", "hub", 0)
    hc.sent("hub", "S", 0)

    def ticks(n):
        site.log.append("TICKS %d" % n)
        for _ in range(n):
            clock[0] += 1
            sent = False
            for kind, x in S.tick(site.peers("S")):
                assert kind == "HEARTBEAT"
                frames.setdefault("heartbeat issued %d" % S.time, H(x))
                site.send("S", "hub", "HEARTBEAT", "issued=%d" % S.time, x)
                sent = True
            for frm, to in hc.due(clock[0]):                               # L217: 60 s after its own last HEAD there
                hc.sent(frm, to, clock[0])
                site.send(frm, to, "HEAD", "epoch=%d" % S.head[0], None)
                sent = True
            if sent:
                site.run(handler)

    submit("x1", x1)                                                       # co-signed: S's head is x1
    halves = sorted([E.SignedEntry.decode(S_co.encode()) for S_co in (x1_signed(S, x1),)] + [x1b_co],
                    key=lambda x: E.entry_id(x.body.encode()))
    proof = b"".join(le(len(h.encode()), 4) + h.encode() for h in halves)  # L534: ascending entry_id
    frames["FORK_PROOF (x1 and x1b, in ascending order of entry_id)"] = H(proof)
    site.send("hub", "S", "FORK_PROOF", "x1,x1b", tuple(halves))
    site.run(handler)
    y1, _y1_st = ord_body(W, x1, x1_st, 3)
    submit("y1", y1)                                                       # 10: the log is forked; nothing saved
    assert E.entry_id(x1.body.encode()) not in S.positions
    submit("x1", x1)                                                       # again: 0 and the stored co-signature
    ticks(120)                                                             # heartbeats go on; HEAD every 60 s
    st_r = x1_st.copy()
    rr = E.Reroot(0, 1200, 0, st_r, [])
    rbody = E.Body(W.network_id, (1 << 40) + 1, E.entry_id(x1.body.encode()), E.REROOT, rr.encode(), rr.state.hash())
    rr_se, _rec = sign_entry(W.w, x1_st, rbody, ["tokA", "tokB"])
    rr_bare = E.SignedEntry.decode(E.SignedEntry(rr_se.body, rr_se.approvals, rr_se.device_sig, 0, None).encode())
    submit("rr", rr_bare)                                                  # co-signed by §4.3; the freeze ends
    y2, _ = ord_body(W, rr_bare, rr.state, 4)
    submit("y2", y2)                                                       # judged as any other: co-signed
    hb_times = [t for t, _b in S.signed]
    assert results == [("x1", 0), ("y1", 10), ("x1", 0), ("rr", 0), ("y2", 0)], results
    assert any(l == "> FREEZE S x1,x1b" for l in site.log) and any(l == "> THAW S rr" for l in site.log)
    assert any(l == "> AGAIN S x1" for l in site.log)
    assert hb_times == [1060, 1120, 1201], hb_times                        # 1201: at once for rr (time 1200 + 1)
    sends = [l.split(" ", 4)[4] for l in site.log if l.startswith("> SEND ") and l.split()[3] == "S"]
    assert "hub FORK_PROOF x1,x1b" in sends                                 # L222: passed on, the sender included
    again = [i for i, x in enumerate(sends) if x == "hub SUBMIT_RESULT x1 code=0"]
    assert len(again) == 2 and sends[again[1] - 1] == "hub ENTRY x1", sends     # L332: AGAIN, the entry first
    i = sends.index("hub ENTRY rr")                                         # L353: entry, result, then the heartbeat
    assert sends[i:i + 3] == ["hub ENTRY rr", "hub SUBMIT_RESULT rr code=0", "hub HEARTBEAT issued=1201"], sends[i:i + 3]
    assert S.proof is None and S.alarms == [("the log is forked", "x1,x1b")], S.alarms
    steps = [
        ("> COSIGN S x1", "L331: x1 passes §2.4 on its head p0; its position is saved before it signs"),
        ("> SEND hub S FORK_PROOF / > FREEZE S", "L332: the signer takes a FORK_PROOF from a hub as every machine does; "
                                                 "L212: two signed entries with one prev, different entry_ids, each passing "
                                                 "§2.4 steps 2-4 at B; L214: B (p0) is on its chain at or above its last "
                                                 "re-root (entry 0): it counts; L534: halves in ascending order of entry_id"),
        ("> SEND S hub FORK_PROOF", "L222 (§4.1 step 6): a machine that holds a proof sends it once to every hub and peer "
                                    "it has a session with, the one it came from too; hub holds it already (it sent it) and "
                                    "passes nothing on"),
        ("> REFUSE S y1 (code 10)", "L332: while it holds a proof that counts it co-signs no ordinary entry: code 10 (L538), "
                                    "checked after 0-again, 4 and 8 and before 1; nothing is saved for the position (L891)"),
        ("> AGAIN S x1 (code 0)", "L331: the same body again is answered 0 with the stored co-signature, checked before every "
                                  "other check (L891: still so while it holds the proof); L332 (draft 76): the stored entry "
                                  "goes to every hub, as when it was first co-signed, then the SUBMIT_RESULT"),
        ("> HEARTBEAT S 1060, 1120", "L332: it goes on signing heartbeats, one every 60 seconds (L335)"),
        ("> SEND HEAD both ways at 1060 and 1120", "L217: each side sends its HEAD again 60 seconds after it last sent one "
                                                   "on the session (both last sent at 1000); L341: a network submission needs "
                                                   "a HEAD from a hub in the last 150 seconds (y2, at 1200 after rr moved "
                                                   "the time, has the one of 1120)"),
        ("> COSIGN S rr, > THAW S rr", "L332: it co-signs the re-root that ends the freeze by the rules of §4.3 (L236); L229: "
                                       "the freeze lasts until it accepts a re-root (a two-token one is applied at once)"),
        ("> HEARTBEAT S 1201", "L353: on accepting a re-root naming its key it sets its time (to 1200, the re-root's) "
                               "and signs a heartbeat at once, issued its time or the re-root's time + 1, the higher; "
                               "draft 76: sent to every hub after the re-root's entry and its SUBMIT_RESULT"),
        ("> COSIGN S y2", "L891: the next ordinary submission on the re-root is judged as any other"),
    ]
    return OrderedDict([
        ("record", "node-signer-fork"), ("rows", "CN151 (control draft 68)"), ("spec", SPEC),
        ("what", "KC's signer world with two hubs (p0 = add-hub2). S has been running at signer time 1000: caught up, its TIME "
                 "catch-up done, a HEAD from a hub this second and its last heartbeat signed this second; its one session here "
                 "is with hub. hub passes it x1 (KC's ord body on p0), which S co-signs. hub then sends a FORK_PROOF of x1 and "
                 "x1b: another body for p0's position, approved by tokA and tokB and co-signed by s1 (a second process of the "
                 "signer, §5.1's 'What is left'). Then: y1 on x1; x1 again; 120 seconds; the two-token re-root rr on x1 "
                 "(time 1200); y2 on rr"),
        ("notes", ["S's session with hub predates the record: its last HEAD exchange, both ways, was at 1000, and nothing "
                   "starts a session in it, so no heartbeat is handed over (L421)"]),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("TICKS <n>", "n seconds of signer time pass"),
            ("> COSIGN / > AGAIN / > REFUSE / > HEARTBEAT S ...", "KC's signer lines (tier 2's format); HEARTBEAT names its "
                                                                  "issued"),
            ("> FREEZE S <proof>", "it now holds a fork proof that counts (an alarm at its console)"),
            ("> THAW S <re-root>", "it accepted a re-root: it holds no proof"),
            ("> GOT hub <frame> <what>", "what reaches the hub")])),
        ("steps, with the spec line each follows", OrderedDict(steps)),
        ("frames", frames), ("log", site.log),
        ("at the end", OrderedDict([("S", OrderedDict([
            ("head", "y2"), ("holds a proof", S.proof is not None), ("alarms", [a for a, _l in S.alarms]),
            ("SUBMIT_RESULT codes, in order", ["%s %d" % r for r in results]),
            ("heartbeats signed (issued)", hb_times)]))]))])


# ---------------------------------------------------------------- 4. CN152: the signer's time at a restart

def hub_end(hubs):
    """Each hub's time at the end: top, est, and the issued of the newest heartbeat it holds (what it would report)."""
    return OrderedDict((n, OrderedDict([("top", h.tm.top), ("est", h.tm.est), ("newest heartbeat held", h.report()[2])]))
                       for n, h in hubs.items() if h.live)


def _time_part(g, h2_up):
    """One half of CN152. S restarts, records kept, at its saved time 1000, after 1,000 seconds off; its log ends at p0, as
    do the hubs'. Both hubs hold h1000 (issued 1000, naming p0, the last S signed before it stopped); hub's est is 2000,
    h2's 1990. (i) h2_up: both sessions come up at 1000. (ii) not h2_up: h2 is down for the whole record."""
    W, chain, st, pids = world(g)
    p0_id = chain[-1][0]
    h1000 = O.heartbeat(W.w.hybrids["signer_active"], W.network_id, st.signer_gen, 1000, chain[-1][1], p0_id)
    hub_entries = [(n, W.entries[n][0]) for n in W.entries]
    hubs = {"hub": NodeHub("hub", hub_entries, h1000, 2000, W.network_id, st, W.g.state0),
            "h2": NodeHub("h2", hub_entries, h1000, 1990, W.network_id, st, W.g.state0)}
    reports = []
    site = Site()
    S = new_signer(W, chain, st, 1000, site.log)
    frames = OrderedDict([("h1000 (issued 1000, naming p0)", H(h1000))])
    up = ["hub", "h2"] if h2_up else ["hub"]

    def send_hb(hb):
        frames.setdefault("heartbeat issued %d" % S.time, H(hb))
        for h in site.peers("S"):
            site.send("S", h, "HEARTBEAT", "issued=%d" % S.time, hb)

    clock, hc = [0], HeadClock()              # seconds since the record began; L217's per-session HEAD clock

    def send_head(frm, to):
        hc.sent(frm, to, clock[0])                                         # L217: counted from one's own send
        site.send(frm, to, "HEAD", "epoch=%d head=p0" % chain[-1][1], (chain[-1][1], p0_id))

    def handler(frm, to, frame, what, payload):
        if frame == "HEAD":
            hc.received(frm, to, clock[0])
        if to == "S":
            if frame == "HEAD":
                assert S.on_head(frm, *payload) == []                      # the same head: nothing to fetch
            elif frame == "HELD_END":
                site.log.append("> WHOLE S %s (its GET_HELD answer: nothing held; L542, L532)" % frm)
                S.on_held_end(frm)                                         # L337 (draft 71): caught up here
            elif frame == "TIME":
                hb, est = payload[1:1 + len(h1000)], int.from_bytes(payload[1 + len(h1000):], "little")
                signed = S.on_report(frm, hb, est)                         # L354-L356
                if signed is not None:
                    send_hb(signed)
            elif frame == "HEARTBEAT":
                site.log.append("> DROP S HEARTBEAT %s (a signer takes no heartbeat: its time moves only by §5.2's evaluation "
                                "and a re-root, L353-L356)" % what)
            return
        hub = hubs[to]
        if frame == "HEAD":
            return
        if frame == "GET_HELD":
            send_head(to, "S")                                             # L542: the answer carries a HEAD
            body = payload + E.entry_id(W.g.e0.body.encode()) + bytes([0, 0, 0])
            frames.setdefault("HELD_END from %s" % to, H(body))
            site.send(to, "S", "HELD_END", "nonce=1 (empty)", body)
        elif frame == "TIME":
            hb_, est_, iss = hub.report()                                  # L354: the newest it holds
            reports.append((to, S.time, iss, est_))
            body = bytes([1]) + hb_ + le(est_, 8)
            frames.setdefault("TIME report from %s (h%d, est %d)" % (to, iss, est_), H(body))
            site.send(to, "S", "TIME", "report (h%d, est=%d)" % (iss, est_), body)
        elif frame == "HEARTBEAT":
            top = hub.tm.top
            if hub.take(payload, what):                                    # §6.2: issued above its top
                site.log.append("> TAKE %s HEARTBEAT %s (its top now %d)" % (to, what, hub.tm.top))
            else:
                site.log.append("> REFUSE %s HEARTBEAT %s (§6.2 step 4: not above its top, %d)" % (to, what, top))
        else:
            raise AssertionError(frame)

    def ticks(n):
        site.log.append("TICKS %d" % n)
        for _ in range(n):
            clock[0] += 1
            for h in hubs.values():
                h.tick()                                                   # §6.3 rule 1: one second per second
            sent = False
            for kind, x in S.tick(site.peers("S")):
                sent = True
                if kind == "HEARTBEAT":
                    send_hb(x)
                elif kind == "GET_ENTRIES":
                    site.send("S", x, "GET_ENTRIES", "from_epoch=%d count=64 (again, §8)" % (S.head[0] + 1), S.head[0] + 1)
                else:
                    site.send("S", x, "TIME", "ask (again, at %d)" % S.time, bytes([0]))
            for frm, to in hc.due(clock[0]):                               # L217: 60 s after its own last HEAD there
                send_head(frm, to)
                sent = True
            if sent:
                site.run(handler)                                          # answers come within the second

    site.log.append("START S clean (signer time 1000, its saved value, after 1,000 seconds off; its log ends at p0)")
    S.start(False)
    for h in up:
        site.session("S", h)
        hubs[h].live = True
        send_head("S", h)                                                  # L217: at the session's start
        send_head(h, "S")
        hb_, _est, iss = hubs[h].report()
        site.send(h, "S", "HEARTBEAT", "issued=%d" % iss, hb_)
        if S.held_ask(h):                                                  # L337 (draft 75): its first session after the start
            site.send("S", h, "GET_HELD", "nonce=1", le(1, 8))             # L542
        S.ask_time(h)
        site.send("S", h, "TIME", "ask", bytes([0]))                       # L354: as its session comes up
    site.run(handler)
    ticks(145 if not h2_up else 61)
    return S, site, frames, reports, hubs


def node_signer_time(g):
    Si, site_i, frames_i, rep_i, hubs_i = _time_part(g, True)
    Sii, site_ii, frames_ii, rep_ii, hubs_ii = _time_part(g, False)
    # L354: a report names the newest heartbeat the hub holds, with its own est (§6.3 rule 1: one second per second)
    assert rep_i == [("hub", 1000, 1000, 2000), ("h2", 1000, 1000, 1990)], rep_i
    assert rep_ii == [("hub", 1000, 1000, 2000), ("hub", 1070, 1061, 2070), ("hub", 1140, 1121, 2140)], rep_ii
    hb_i, hb_ii = [t for t, _b in Si.signed], [t for t, _b in Sii.signed]
    for site_ in (site_i, site_ii):
        log = site_.log
        first = lambda p: next(i for i, l in enumerate(log) if l.startswith(p))
        assert first("> WHOLE S hub") < first("> CAUGHTUP S") < first("> HEARTBEAT S"), log   # L337 (draft 71)
    assert hb_i == [1990, 2050], hb_i                    # (i): at once at the move (1990), then 60 s after it
    assert hb_ii == [1001, 1061, 1121], hb_ii            # (ii): from the saved time, 1 s after the catch-up
    asks_ii = [l for l in site_ii.log if l.startswith("> SEND") and " S hub TIME ask" in l]
    assert len(asks_ii) == 3, asks_ii                    # at 1000, 1070 and 1140
    assert [l for l in site_ii.log if l.startswith("> TIME S")] == [
        "> TIME S at 1010 too few (1 of 2): no move; asks again at 1070",
        "> TIME S at 1080 too few (1 of 2): no move; asks again at 1140"]
    assert Sii.time == 1145 and Si.time == 2051
    steps = [
        ("START S clean", "L354: on a restart the signer sets its time to the saved value"),
        ("SESSION, HEAD, GET_HELD, TIME ask", "L354: at its start a TIME ask to every hub in the hub list, to each when its "
                                              "session with that hub is up, beside HEAD (L217) and GET_HELD (L337)"),
        ("> CAUGHTUP S", "L337 (draft 71): a hub (hub) has answered its HEAD and its GET_HELD whole (its HELD_END), and "
                         "nothing was delivered above its head"),
        ("(i) > TIMESET S 1990 at the second report", "L354: it evaluates when every hub in the list has answered, without "
                                                      "waiting the 10 s; L355: each candidate is its est (est - issued is "
                                                      "under the cap); L356: both gave one: the lowest, 1990"),
        ("(i) > HEARTBEAT S 1990", "L354: an evaluation moved its time forward and it is caught up: a heartbeat at once, "
                                   "with the new time; L335: it counts as the last (no heartbeat at 1001)"),
        ("(i) > HEARTBEAT S 2050", "L335: 60 seconds after the last one signed"),
        ("(ii) > HEARTBEAT S 1001, 1061, 1121", "L335: the first 1 s after its catch-up; L354: heartbeats do not wait for an "
                                                "evaluation, and are signed from the time it has, the saved one"),
        ("(ii) > TIME S too few at 1010 and 1080", "L354: the evaluation 10 seconds after the round's first ask; L356: one "
                                                   "candidate of two hubs moves nothing"),
        ("(ii) > SEND S hub TIME ask (again) at 1070 and 1140", "L354: too few answered: it asks again 60 seconds after "
                                                               "that evaluation; each ask a round of its own (draft 70)"),
        ("> SEND <hub> S TIME report (h<issued>, est=<est>)", "L354: the heartbeat with the highest issued the hub holds "
                                                               "(it takes each heartbeat it is sent whose issued is above its "
                                                               "top, §6.2), and its own est (§6.3 rule 1: one second per "
                                                               "second): (ii) h1061 with est 2070 at 1070, h1121 with est "
                                                               "2140 at 1140"),
        ("both", "L892: no heartbeat's issued is at or below one it sent before"),
        ("> SEND <hub> S HEARTBEAT at a session's start", "L421: peers pass the newest heartbeat they hold to each new "
                                                          "session; the signer drops it (a reading: its time moves only by "
                                                          "§5.2's evaluation and a re-root, L353-L356)"),
        ("> SEND HEAD both ways, 60 s after a session's last exchange", "L217: a session with a hub exchanges HEAD every 60 "
                                                                       "seconds, counted per session in the seconds of the "
                                                                       "record, which the signer's time jumps over"),
        ("> TAKE / > REFUSE <hub> HEARTBEAT", "§6.2: a hub takes a heartbeat whose issued is above its top"),
    ]
    grammar = OrderedDict(list(COMMON.items()) + [
        ("START S clean", "the signer starts with its records, its time set to the saved value"),
        ("TICKS <n>", "n seconds of signer time pass; what it sends in a second is delivered in that second"),
        ("> CAUGHTUP / > TIMESET / > HEARTBEAT / > TIME S ...", "the signer's lines; HEARTBEAT names its issued; TIME says "
                                                                "what an evaluation that moved nothing found"),
        ("> WHOLE S <hub>", "that hub's GET_HELD answer is whole"),
        ("> TAKE / > REFUSE <hub> HEARTBEAT ...", "a hub takes a heartbeat it is sent if its issued is above its top (§6.2), "
                                                "and holds it as its newest"),
            ("> DROP S HEARTBEAT ...", "a heartbeat a hub hands the signer at a new session (L421): the signer takes none")])
    return OrderedDict([
        ("record", "node-signer-time"), ("rows", "CN152 (control draft 69)"), ("spec", SPEC_69),
        ("what", "KC's signer world with two hubs (p0 = add-hub2). The signer S restarts with its records, at its saved signer "
                 "time 1000, after 1,000 seconds off; its log and both hubs' end at p0. Both hubs hold h1000 (issued 1000, the "
                 "last heartbeat S signed, naming p0); at 1000 hub's est is 2000 and h2's 1990. Each hub is KC's time machine: its "
                 "est runs with its clock, and it takes the heartbeats it is sent (§6.2). (i) Both sessions come up at 1000. "
                 "(ii) h2 is down for the whole record; hub's session comes up at 1000"),
        ("grammar", grammar), ("steps, with the spec line each follows", OrderedDict(steps)),
        ("readings", ["(i): the catch-up comes before the second report, so the heartbeat at the move is the one signed at "
                      "once (L354); had the move come before the catch-up, the first heartbeat would be 1 s after the "
                      "catch-up (L335), from the moved time",
                      "(ii): CQ-69-1 (raised): 'it asks again every 60 seconds' is read as 60 seconds after the evaluation "
                      "that found too few answers; each re-ask starts a round whose evaluation is when every hub in the list "
                      "has answered or 10 seconds after it"]),
        ("(i) both hubs answer", OrderedDict([("frames", frames_i), ("log", site_i.log),
                                             ("at the end", OrderedDict([("signer time", Si.time),
                                                                         ("heartbeats signed (issued)", hb_i),
                                                                         ("hubs", hub_end(hubs_i))]))])),
        ("(ii) one hub never answers", OrderedDict([("frames", frames_ii), ("log", site_ii.log),
                                                   ("at the end", OrderedDict([("signer time", Sii.time),
                                                                               ("heartbeats signed (issued)", hb_ii),
                                                                               ("hubs", hub_end(hubs_ii))]))]))])


def x1_signed(S, x1):
    """x1 as S co-signed it (the stored co-signature)."""
    se = E.SignedEntry.decode(x1.encode())
    se.cosign_key, se.cosign = 1, S.cosigned[E.entry_id(x1.body.encode())]
    return se


def all_records():
    g, _out = _gen()
    return OrderedDict([("node-submission", node_submission(g)), ("node-signer-restart", node_signer_restart(g)),
                        ("node-signer-fork", node_signer_fork(g)), ("node-signer-time", node_signer_time(g))])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for name, rec in all_records().items():
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
