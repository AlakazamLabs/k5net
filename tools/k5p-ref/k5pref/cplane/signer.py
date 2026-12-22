"""Tier 2 of the control-plane vectors, part KC (the signer): the signer's rules from
spec/k5p-control-v1.md §5 alone (§5.1 what it co-signs and its catch-up after a start,
§5.2 signer time, with §2.3's removal counts and §4.3's held re-roots and vetoes), run
on the t2-ks-* cases. The case files' README ("The log format of a signer case")
fixes what the lines leave open (its rows for the added hubs and a REPORTDEF heartbeat
included, vectors-control 6162428).

SUBMIT_RESULT codes (§8.1) are not logged; each refusal's code is recorded beside the
log and compared with the case's note."""

from ..wire import rep
import json
import os
import re
from collections import OrderedDict

from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from ..primitives.kdf import HASH
from . import entry as E
from . import objects as O
from .keys import Hybrid, hybrid_verify, token_digest, token_verify
from .state import Hub, Malformed, Member, Rejected, apply_change, decode_member_or_hub, check_readme_state, encode_leases, encode_name, le
from .tier1 import Gen, H, sign_entry

import ipaddress

DAY = 86400
REMOVALS_PER_DAY = 3
HEAD_WAIT, FAILS, IGNORE_FOR = 10, 3, 600
FRESH_HEAD = 150                          # §5.1 L341 (control draft 72): a HEAD from a hub in the last 150 s
HEARTBEAT_EVERY = 60
BINDING_EVERY = 3600                      # §5.1: at most one binding (0x03) per machine per 3,600 s
LONGEST_ABSENCE = 2592000                 # §3.4 (draft 49): a signer setting, 30 days unless the operator sets another
INVITE_SIGN, INVITE_SIGNED = 0x29, 0x2A   # §8.1 (draft 45)
CAP = 604800

FINDINGS = {}        # none since vectors-control 6162428 (KS-08/09 follow §6.5 and the live held list)


# --- the world (README: CV2's e0, e1, m01..m08, then any further hubs) -------------

class World:
    def __init__(self, g, n_hubs, members=True, lifts=()):
        w = g.w
        self.g, self.w = g, w
        self.network_id = g.network_id
        se1, st = g.chain["e1"]
        self.entries = OrderedDict([("e0", (g.e0, g.state0)), ("e1", (se1, st))])
        prev = "e1"
        self.members = {}
        for i in range(1, 9 if members else 1):
            dev = Hybrid(rep(0xA0 + i, 32))
            ek, _ = KEM_keygen(rep(0xC0 + i, 64))
            m = Member(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("m%02d" % i), role=2, flags=0,
                       v4=ipaddress.IPv4Address("198.18.0.%d" % (100 + i)).packed,
                       v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (0x100 + i)).packed,
                       ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=x25519_public(rep(0xB0 + i, 32)), ekS=ek,
                       counter=0, suites=1)
            self.members["m%02d" % i] = m.peer_id
            prev = self._add("add-m%02d" % i, prev, 0x01, m.encode())
        self.hub_dev = {}                 # README: h<j> -> its device key pair (for bindhub)
        for j in range(2, n_hubs + 1):
            dev = Hybrid(rep(0xD0 + j, 32))
            self.hub_dev["h%d" % j] = dev
            ek, _ = KEM_keygen(rep(0xF0 + j, 64))
            h = Hub(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), ed=dev.ed_pk, mldsa=dev.mldsa_pk,
                    S=x25519_public(rep(0xE0 + j, 32)), ekS=ek, counter=0, suites=1,
                    addr4=ipaddress.IPv4Address("198.19.0.%d" % j).packed, port4=5000,
                    addr6=ipaddress.IPv6Address("2001:2:0:ffff::%d" % j).packed, port6=5000)
            prev = self._add("add-hub%d" % j, prev, 0x05, h.encode())
        if lifts:
            # README (draft 48): LIFTED: one reinstate (0x08, tokA and tokB) listing them is the last entry before p0
            prev = self._add("lift", prev, 0x08, bytes([len(lifts)]) + b"".join(lifts))
        self.p0 = prev

    def _add(self, name, prev, ct, change):
        se_p, st_p = self.entries[prev]
        new = apply_change(st_p, ct, change)
        body = E.Body(self.network_id, se_p.body.epoch + 1, E.entry_id(se_p.body.encode()), ct, change, new.hash())
        se, _ = sign_entry(self.w, st_p, body, ["tokA", "tokB"])
        E.accept_ordinary(st_p, E.entry_id(se_p.body.encode()), se_p.body.epoch, self.network_id,
                          E.SignedEntry.decode(se.encode()))
        self.entries[name] = (se, new)
        return name


def veto(w, network_id, base_id, vetoed_rec, by_tok):
    """§4.3: type 0x17, version 2, network_id, base, vetoed[34], by[34], sig over
    HASH("k5r object" ‖ bytes 0..134). 198 bytes."""
    head = bytes([0x17, 2]) + network_id + base_id + vetoed_rec + by_tok.record
    assert len(head) == 134
    return head + by_tok.sign_digest(token_digest(b"k5r object", head))


# --- the signer -------------------------------------------------------------------

class Signer:
    def __init__(self, network_id, chain, state, base, base_id, time, me, log):
        """chain: [(entry_id, epoch)] from entry 0 to its head, which it holds on disk."""
        self.network_id = network_id
        self.held_chain = list(chain)
        self.state, self.base, self.base_id = state, base, base_id
        self.time = time
        self.me = me                              # its signer key (Hybrid)
        self.log = log
        self.codes = []                           # (body, code) of each refusal
        # records kept on disk (START lost loses them)
        self.positions = {}                       # prev -> entry_id it saved for that position
        self.cosigned = {}                        # entry_id -> its stored co-signature
        self.reroots_signed = {}                  # prev -> [(entry_id, form, approving keys)]
        self.removals = {}                        # token key record -> [signer times]
        self.bindings = {}                        # peer_id -> signer time of the last binding it co-signed
        self.hub_bindings = {}                    # §3.4 (draft 49): hub peer_id -> signer time of its last binding
        self.longest_absence = LONGEST_ABSENCE
        self.alarms = []                          # its status's alarms (the log has no line for them)
        self.overrides = []                       # §3.4: console confirmations that overrode the hub guard (logged)
        self.counts_lost_until = None
        self.bindings_lost_at = None              # §5.1 (draft 56): signer time of a start without its records
        self.held = OrderedDict()                 # held re-roots: name -> (entry_id, approving keys)
        self.vetoed = set()                       # key records it holds a veto of
        self.veto_pairs = {}                      # vetoed key record -> the vetoing token's record
        self.candidates = {}
        self.caught_up = False
        # control draft 68, §5.1: a fork proof that counts, taken from a hub as every machine takes one (§4.1, §4.2)
        self.proof = None                         # (entry_id, entry_id) of its two halves, while it holds one
        self.base_epoch = 0                       # the epoch of its last re-root (0: entry 0's)
        self.reroot_time = None                   # the time of the last re-root on its log (None: none past entry 0)
        self.key_ok = True                        # control draft 78, L334: False while it cannot use its key
        self.not_signer = False                   # control draft 79, L355: no longer the signer (for good, until stopped)
        self.signatures_made = 0                  # every signature its key has made (draft 79's tests)
        self.state_at = {chain[-1][1]: state}     # entry_id -> the state after it, for the entries it applies

    @property
    def head(self):
        return self.held_chain[-1]

    def emit(self, *w):
        self.log.append("> " + " ".join(w))

    # ---- a start (§5.1, §5.2)
    def start(self, lost, est=None):
        """A start, with its records (lost False) or without them. Control draft 128 (§5.2 L378): its time is the highest
        of three: its saved value (self.time; None: it has none, a machine that was not the signer before), its
        machine's est (est: what the machine saved, or its top if that is higher; None: lost, or not given by a record
        that runs the signer alone) and the time of the last re-root on its log (self.reroot_time)."""
        given = [x for x in (self.time, est, self.reroot_time) if x is not None]
        self.time = max(given) if given else 0
        if lost:
            self.positions, self.reroots_signed, self.removals = {}, {}, {}
            self.cosigned = {}
            self.held = OrderedDict()
            self.vetoed = set()
            self.veto_pairs = {}
            self.counts_lost_until = self.time + DAY     # every key at its limit for 86,400 s (§2.3)
            # §3.4 (draft 49): it counts every hub's last binding as made at its start
            self.hub_bindings = {h.peer_id: self.time for h in self.state.hubs}
            self.bindings = {}
            # §5.1 (draft 56): every machine's last binding counts as made at this start (kept in its records)
            self.bindings_lost_at = self.time
        self.caught_up = False
        self.answered = False
        self.pending = {}                         # named head -> (hub, deadline)
        self.fails = {}
        self.ignored_until = {}
        self.last_head_at = None
        self.since_hb = None
        self.candidates = {}

    # ---- a hub answers HEAD and GET_HELD (§5.1)
    def head_from(self, hub, kind, deliver, held, fail_name):
        if self.ignored_until.get(hub, -1) > self.time:
            return                                # an ignored hub's head is not waited for
        self.answered = True
        if self.head_counts(kind):
            self.last_head_at = self.time
        for name, (eid, keys) in held:
            if name not in self.held:
                self.held[name] = (eid, keys)
                self.reroots_signed.setdefault(self._prev_of_held[name], []).append((eid, "held", keys))
                self.emit("HOLD", name)
        for name, se, new in deliver:
            if (se.body.epoch, E.entry_id(se.body.encode())) > self.head:
                E.accept_ordinary(self.state, self.head[1], self.head[0], self.network_id, se)
                self.held_chain.append((se.body.epoch, E.entry_id(se.body.encode())))
                self.state = new
                self.state_at[self.head[1]] = new
                self.emit("APPLY", name)
        if kind == "fail":
            self.pending[fail_name] = (hub, self.time + HEAD_WAIT)
        self._check_caught_up()

    def head_counts(self, kind):
        """§5.1 (control draft 130): a HEAD counts for the 150 seconds once the head it named is the signer's own or below
        it, from its arrival. A "behind" hub names a head the signer holds, and a "true" hub delivers what it names with
        its HEAD, applied here at once; a "fail" hub names a head it never delivers, so its HEAD never counts."""
        return kind != "fail"

    def _check_caught_up(self):
        if not self.caught_up and self.answered and not self.pending:
            self.caught_up = True
            self.emit("CAUGHTUP")

    # ---- a second (§5.1's waits, §5.2's clock, §6.1's heartbeats)
    def tick(self):
        self.time += 1
        for h in [h for h, t in self.ignored_until.items() if t <= self.time]:
            del self.ignored_until[h]
        for name, (hub, deadline) in sorted(self.pending.items()):
            if self.time >= deadline:
                del self.pending[name]
                self.fails[hub] = self.fails.get(hub, 0) + 1
                if self.fails[hub] >= FAILS:
                    self.fails[hub] = 0
                    self.ignored_until[hub] = self.time + IGNORE_FOR
                    for n2 in [n for n, (hb, _d) in self.pending.items() if hb == hub]:
                        del self.pending[n2]
                    self.emit("IGNORE", hub)
        self._check_caught_up()
        if self.caught_up and not self.not_signer and (self.since_hb is None or self.time - self.since_hb >= HEARTBEAT_EVERY):
            if not self.key_ok:
                self._missed_heartbeat()
                return
            self.since_hb = self.time
            self.emit("HEARTBEAT")

    # ---- a submission (§5.1, §2.3, §4.3)
    def _refuse(self, name, code, why):
        self.codes.append((name, code, why))
        self.emit("REFUSE", name)

    def _one_token_removal(self, se):
        b = se.body
        if b.change_type != 0x02 or len(se.approvals) != 1:
            return None
        return self.state.admin[se.approvals[0][0]]

    def _removal_count(self, key):
        return sum(1 for t in self.removals.get(key, []) if t > self.time - DAY)

    def _live_held(self):
        return [n for n, (eid, keys) in self.held.items() if not any(k in self.vetoed for k in keys)]

    def submit(self, name, se, via):
        b = se.body
        if self.not_signer:
            # §5.2 L355 (control draft 79): no longer the signer: it signs nothing and answers every submission 8
            return self._refuse(name, 8, "§5.2 L355 (draft 79): it is no longer the signer")
        eid0 = E.entry_id(b.encode())
        if eid0 in self.cosigned:
            # control draft 36 (README's AGAIN): a body it has co-signed, submitted again: code 0 and
            # the SAME stored co-signature, checked before every other check
            se.cosign_key, se.cosign = 1, self.cosigned[eid0]
            self.codes.append((name, 0, "§5.1 (draft 36): co-signed already: the stored co-signature"))
            self.emit("AGAIN", name)
            return
        if via == "net":
            fresh = self._head_fresh(via)
            if not self.caught_up or not fresh:
                return self._refuse(name, 8, "§5.1: not caught up, or no HEAD from a hub in the last 150 s (L341)")
        if b.change_type == E.REROOT:
            return self._submit_reroot(name, se)
        eid = E.entry_id(b.encode())
        # the saved position is checked before the head (T2-KS-11: a second body for a position
        # it has signed is code 4 though its head has moved on; with the records lost, KS-03, code 1)
        if self.positions.get(b.prev, eid) != eid:
            return self._refuse(name, 4, "§5.1: another body is saved for that position")
        if self.proof is not None:
            # control draft 68, §5.1: after 0-again, 4 and 8, before 1; nothing is saved for the position
            return self._refuse(name, 10, "§5.1 (control draft 68): it holds a fork proof that counts: the log is forked")
        if b.prev != self.head[1] or b.epoch != self.head[0] + 1:
            return self._refuse(name, 1, "§5.1: not next after its head")
        if self._live_held():
            return self._refuse(name, 9, "§4.3: it holds a live held re-root")
        try:
            new = E.accept_ordinary(self.state, self.head[1], self.head[0], self.network_id, se, check_cosign=False)
        except (Rejected, Malformed) as e:
            return self._refuse(name, 3, "§2.4: %s" % e)
        override = None
        if b.change_type == 0x03:
            verdict = self.binding_check(b.change[:16], via, name)
            if verdict is not None and verdict[0] == "refuse":
                return self._refuse(name, verdict[1], verdict[2])
            override = verdict[1] if verdict is not None else None
        key = self._one_token_removal(se)
        if key is not None:
            limited = self.counts_lost_until is not None and self.time < self.counts_lost_until
            if limited or self._removal_count(key) >= REMOVALS_PER_DAY:
                return self._refuse(name, 7, "§2.3: this token key has reached its removal limit"
                                    + (" (its counts were lost: every key at its limit for 86,400 s)" if limited else ""))
        self.positions[b.prev] = eid                      # saved before it signs
        if not self.key_ok:
            return self._come_again(name, b.prev)        # L334 (draft 78): the position stays saved
        if key is not None:
            self.removals.setdefault(key, []).append(self.time)
        if b.change_type == 0x03:
            self.binding_cosigned(b.change[:16])
        if b.change_type == 0x04:
            self.device_replaced(b.change[:16], decode_member_or_hub(b.change[16:]).peer_id)
        if override is not None:
            self.overrides.append((name, self.time, override))
            self.codes.append((name, 0, override))
        if not self._cosign(se):
            return self._refuse(name, 8, "§5.2 L355 (draft 79): its signature does not verify under the active key")
        self.held_chain.append((b.epoch, eid))
        self.state = new
        self.state_at[eid] = new
        self.emit("COSIGN", name)

    def _head_fresh(self, via):
        """§5.1 L341 (draft 72): a network submission needs a HEAD from a hub in the last 150 seconds; L343 (draft 78): the
        console skips that rule."""
        if via != "net":
            return True
        return self.last_head_at is not None and self.time - self.last_head_at <= FRESH_HEAD

    def binding_check(self, target, via, name):
        """§5.1 and §3.4, a binding (0x03) for `target`: ('refuse', code, why), ('override', note) or None."""
        last = self.bindings.get(target)
        if last is not None and self.time - last < BINDING_EVERY:
            self.alarms.append(("a second binding within 3,600 s", name))
            return ("refuse", 7, "§5.1 (draft 44): a second binding for one machine within 3,600 s")
        override = None
        if self.state.hub(target) is not None:
            young = [t for h, t in self.hub_bindings.items() if h != target and self.time - t < self.longest_absence]
            if young:
                if via != "force":
                    return ("refuse", 7, "§3.4 (draft 49): another hub's last binding is younger than longest_absence "
                                         "(%d s) in signer time" % self.longest_absence)
                override = ("§3.4 (draft 49): co-signed at the console with the explicit confirmation: the hub-binding "
                            "guard is overridden (another hub's last binding is %d s old, longest_absence %d s); logged"
                            % (self.time - max(young), self.longest_absence))
        # §5.1 (draft 56), after §3.4's hub guard (where both refuse, the reason given is the hub guard's; a console
        # override of that guard does not lift this one)
        if self.bindings_lost_at is not None and self.time - self.bindings_lost_at < BINDING_EVERY:
            # no alarm: it is not a second binding
            return ("refuse", 7, "§5.1 (draft 56): it started without its records %d s ago in signer time: every "
                                 "machine's last binding counts as made then (3,600 s)" % (self.time - self.bindings_lost_at))
        return ("override", override) if override is not None else None

    def binding_cosigned(self, target):
        self.bindings[target] = self.time
        if self.state.hub(target) is not None:
            self.hub_bindings[target] = self.time

    def device_replaced(self, old, new):
        """Control draft 138 (§5.1): a 0x04 leaves the machine what it was under a new peer_id, and both limits follow it:
        its last binding's time is kept under the new peer_id, and a hub's stays its own in §3.4's wait."""
        if old in self.bindings:
            self.bindings[new] = self.bindings.pop(old)
        if old in self.hub_bindings:
            self.hub_bindings[new] = self.hub_bindings.pop(old)

    def _come_again(self, name, prev):
        """§5.1 L334 (control draft 78): a signer that cannot use its key signs nothing and says "come again": code 8, with
        the alarm at its console. What it saved for the position stays saved: the same body is co-signed when it comes
        again and the key is back, and another body for that position gets code 4."""
        self.alarms.append(("the signer's key cannot be used", name))
        return self._refuse(name, 8, "§5.1 L334 (draft 78): it cannot use its key: come again")

    def _missed_heartbeat(self):
        """L334 (draft 78): a heartbeat that falls due while the key cannot be used is not signed, with the alarm; the next
        is tried when it falls due (60 seconds on)."""
        self.since_hb = self.time
        self.alarms.append(("the signer's key cannot be used", "a heartbeat due at %d" % self.time))

    def _stop(self, why):
        """§5.2 L355 (control draft 79): it is no longer the signer; it signs nothing from then on, and shows the alarm."""
        if not self.not_signer:
            self.not_signer = True
            self.alarms.append(("not the signer", why))

    def _sign_checked(self, label, msg):
        """§5.2 L355 (draft 79), the backstop: a signature its key makes is verified under the working state's active
        signer key before it is used. One that does not verify is not sent or saved, and the machine stops signing."""
        self.signatures_made += 1
        sig = self.me.sign(label, msg)
        if not hybrid_verify(self.state.active, label, msg, sig):
            self._stop("a signature its key made does not verify under the active signer key")
            return None
        return sig

    def _cosign(self, se):
        """Returns True when the co-signature is made and verified, and so saved."""
        msg = E.cosign_message(se.body.encode(), se.approvals_bytes(), len(se.approvals), se.device_sig)
        sig = self._sign_checked(b"k5r cosign", msg)
        if sig is None:
            return False
        se.cosign_key = 1
        se.cosign = sig
        self.cosigned[E.entry_id(se.body.encode())] = sig
        return True

    def give_reroot(self, se, name):
        """A re-root a hub delivers (control draft 79: the standby's switch reaches the old signer's machine like any
        entry): applied by §4.3 when it is of the form two tokens; if the state it makes names another key as active, this
        machine is no longer the signer (L355). Returns True when applied."""
        try:
            rr, form = E.accept_reroot(self.base, max(self.held_chain), self.network_id, E.SignedEntry.decode(se.encode()))
        except (Rejected, Malformed):
            return False
        if form != E.TWO_TOKENS:
            return False
        before = self.state.active
        eid = E.entry_id(se.body.encode())
        self.held_chain.append((se.body.epoch, eid))
        self.state = self.base = rr.state
        self.state_at[eid] = rr.state
        self.base_epoch = se.body.epoch
        self.reroot_time = rr.time
        self.emit("APPLY", name)
        if rr.state.active != before or rr.state.active != self.me.public:
            self._stop("the re-root %s names another key as active" % name)
        return True

    def _submit_reroot(self, name, se):
        b = se.body
        if b.prev != self.head[1]:
            return self._refuse(name, 1, "§4.3: its prev is not the signer's own head")
        try:
            rr, form = E.accept_reroot(self.base, max(self.held_chain), self.network_id, se, check_cosign=False)
        except (Rejected, Malformed) as e:
            return self._refuse(name, 3, "§4.3: %s" % e)
        if rr.base_epoch != self.base_epoch or rr.state.active != self.me.public:
            return self._refuse(name, 3, "§4.3: base_epoch is not its last re-root's, or it doesn't name its key active")
        # §4.3 (draft 46): it lists every veto the signer holds in force whose two keys are in its admin list
        # §3.6, §4.3 (draft 48): its state's lifted list holds every id in the signer's own lifted list at that prev
        if any(i not in rr.state.lifted for i in self.state.lifted):
            return self._refuse(name, 3, "§4.3 (draft 48): its state leaves out an id the signer's state holds as lifted")
        owed = sorted((v, by) for v, by in self.veto_pairs.items() if v in rr.state.admin and by in rr.state.admin)
        if any(x not in rr.vetoes for x in owed):
            return self._refuse(name, 3, "§4.3 (draft 46): it leaves out a veto the signer holds whose two keys it keeps")
        earlier = self.reroots_signed.get(b.prev, [])
        if any(not (f != E.TWO_TOKENS and any(k in self.vetoed for k in keys)) for _e, f, keys in earlier):
            return self._refuse(name, 4, "§4.3: it signed a re-root for that prev that no veto it holds has made void")
        eid = E.entry_id(b.encode())
        keys = [k for k, _ in se.approvals]
        self.reroots_signed.setdefault(b.prev, []).append((eid, form, keys))   # saved before it signs
        if not self.key_ok:
            return self._come_again(name, b.prev)        # L334 (draft 78)
        if not self._cosign(se):
            return self._refuse(name, 8, "§5.2 L355 (draft 79): its signature does not verify under the active key")
        self.emit("COSIGN", name)
        if form == E.TWO_TOKENS:
            # applied at once: its head, its last re-root; held re-roots dropped (§4.3); time (§5.2, §6.5)
            self.held_chain = [h for h in self.held_chain] + [(b.epoch, eid)]
            self.state = self.base = rr.state
            self.state_at[eid] = rr.state
            self.base_epoch = b.epoch
            self.reroot_time = rr.time
            self.held = OrderedDict()
            if self.proof is not None:
                self.proof = None                 # §4.2: the freeze lasts until it accepts a re-root
                self.emit("THAW", name)
            if rr.flags & 1 or rr.time > self.time:
                self.time = rr.time
            # §5.1 (draft 44): a heartbeat at once, issued = max(own time, time + 1), and it counts as the
            # last one signed; positions saved under entries the re-root closed are dropped
            self.hb_issued = max(self.time, rr.time + 1)
            self.since_hb = self.time
            path = {eid_ for _ep, eid_ in self.held_chain}
            self.positions = {p_: e_ for p_, e_ in self.positions.items() if p_ in path}
            self.emit("HEARTBEAT")
        else:
            self.held[name] = (eid, keys)

    # ---- control draft 68, §5.1: a FORK_PROOF from a hub
    def give_fork_proof(self, a, b, label):
        """§4.1: two signed entries with this network_id and one prev B, different entry_ids, each passing §2.4 steps 2 to 4
        at B (step 1's epoch rule is not asked of a half). It counts if B is on its chain at or above its last re-root
        (§4.1 "Which proofs count"). Returns True when it now holds a proof that counts."""
        if self.proof is not None:
            return True
        ids = [E.entry_id(x.body.encode()) for x in (a, b)]
        B = a.body.prev
        on_chain = {eid: ep for ep, eid in self.held_chain}
        if ids[0] == ids[1] or b.body.prev != B or a.body.network_id != self.network_id \
                or b.body.network_id != self.network_id or B not in self.state_at or B not in on_chain:
            self.emit("REFUSE", label)
            return False
        for x in (a, b):
            try:
                # §2.4 steps 2 to 4 at B; step 1's epoch rule is not asked of a half (L212)
                E.accept_ordinary(self.state_at[B], B, on_chain[B], self.network_id, E.SignedEntry.decode(x.encode()),
                                  check_epoch=False)
            except (Rejected, Malformed):
                self.emit("REFUSE", label)
                return False
        if on_chain[B] < self.base_epoch:
            self.alarms.append(("a fork proof below the last re-root", label))   # §4.1: an alarm, no change
            return False
        self.proof = tuple(ids)
        self.alarms.append(("the log is forked", label))                         # shown at its console (§5.1)
        self.emit("FREEZE", label)
        return True

    # ---- §9.1 (draft 44), §8.1 (draft 45): INVITE_SIGN, answered with INVITE_SIGNED
    def invite_sign(self, b):
        """The answer to an INVITE_SIGN carrying `b`: the INVITE_SIGNED body (invite_id, code, and for
        code 0 the whole invite of 3,607 bytes), or None when the bytes hold no invite_id."""
        if len(b) != 234:
            return (b[34:42] + bytes([6])) if len(b) >= 42 else None
        invite_id = b[34:42]
        answer = lambda code, extra=b"": invite_id + bytes([code]) + extra
        if self.not_signer:
            return answer(1)                             # §5.2 L355 (draft 79): no longer the signer
        if not self.caught_up:
            return answer(1)
        if b[:2] != bytes([0x13, 1]) or b[2:34] != self.network_id:
            return answer(5)
        k = b[169]
        st = self.state
        if k >= len(st.admin) or st.admin[k][0] not in (1, 2) or \
                not token_verify(st.admin[k], token_digest(b"k5r invite", b[:169]), b[170:234]):
            return answer(2)
        issuer = st.member(b[153:169])
        if issuer is None or issuer.role != 1:
            return answer(3)
        name, v4, v6 = b[74:106], b[107:111], b[111:127]
        if any(m.name == name or m.v4 == v4 or m.v6[:8] == v6[:8] for m in st.members):
            return answer(4)
        if int.from_bytes(b[129:137], "little") > self.head[0]:
            return answer(5)
        if not self.key_ok:
            self.alarms.append(("the signer's key cannot be used", "an invite"))
            return answer(1)                             # L334 (draft 78): INVITE_SIGNED 1, "come again"
        sig = self._sign_checked(b"k5r invite", b)
        if sig is None:
            return answer(1)                             # L355 (draft 79): the backstop stopped it
        return answer(0, b + sig)

    def give_veto(self, vb, key_rec):
        r = vb
        ok = (len(r) == 198 and r[:2] == bytes([0x17, 2]) and r[2:34] == self.network_id and r[34:66] == self.base_id
              and r[66:100] == key_rec and r[66:100] in self.base.admin and r[100:134] in self.base.admin
              and r[100] in (1, 2) and r[66:100] != r[100:134]
              and token_verify(r[100:134], token_digest(b"k5r object", r[:134]), r[134:]))
        if ok:
            self.vetoed.add(key_rec)
            self.veto_pairs[key_rec] = r[100:134]

    # ---- §5.2: TIME reports
    def report(self, hub, hb, est):
        h = O.heartbeat_check(hb, self.network_id, self.state.signer_gen, self.me.public)
        if h is None:
            h = None
        if h is not None and est >= h["issued"]:
            self.candidates[hub] = h["issued"] + min(est - h["issued"], CAP)
        else:
            self.candidates.pop(hub, None)

    def evaluate(self, n_hubs):
        if len(self.candidates) * 2 > n_hubs:
            low = min(self.candidates.values())
            if low > self.time:
                self.time = low
                self.emit("TIMESET", str(low))


# --- running a case ----------------------------------------------------------------

class StandbyMedium:
    """§4.3 "What keeps honest operation out of this": the standby key is bound as the active one is: it signs a re-root
    only for a prev it has not signed one for, and saves what it signed before it signs (control CN52)."""

    def __init__(self, key):
        self.key = key
        self.signed = {}                          # prev -> entry_id it signed for that position (saved before signing)
        self.refused = []

    def cosign(self, se):
        b = se.body
        eid = E.entry_id(b.encode())
        if self.signed.get(b.prev, eid) != eid:
            self.refused.append((eid, "a re-root for a prev it has already signed one for"))
            return None
        self.signed[b.prev] = eid
        msg = E.cosign_message(b.encode(), se.approvals_bytes(), len(se.approvals), None)
        return self.key.sign(b"k5r cosign", msg)


def notice_id_of(name):
    """README (draft 48): a notice id is its name's bytes, zero-padded to 8."""
    b = name.encode("ascii")
    assert len(b) <= 8
    return b + bytes(8 - len(b))


LAST_ALARMS = []


def run_case(g, case):
    defs = [d.split() for d in case["definitions"]]
    hubs = [d[1] for d in defs if d[0] == "HUB"]
    lifts = [notice_id_of(x) for d in defs if d[0] == "LIFTED" for x in d[1].split(",")]
    W = World(g, len(hubs), lifts=lifts)
    w = W.w
    hub_kind = {d[1]: d[2] for d in defs if d[0] == "HUB"}
    n_hubs = next(int(d[1]) for d in defs if d[0] == "NHUBS")
    assert n_hubs == len(hubs)
    sig = next(d for d in defs if d[0] == "SIGNER")
    assert sig[1] == "p0" and sig[3] == "s1"
    entries = OrderedDict((n, v) for n, v in W.entries.items())
    named = {"p0": W.p0}
    bodies, true_names, held_at = OrderedDict(), [], {}
    n_ord = n_rr = n_bh = n_b = 0
    removed_so_far = []

    def at(name):
        return entries[named.get(name, name)]

    for d in defs:
        if d[0] == "BODY":
            name, prev, kind, key = d[1:5]
            se_p, st_p = at(prev)
            pid = E.entry_id(se_p.body.encode())
            if kind == "bindhub":
                # README (draft 49): a binding (0x03) of hub `key`, counter + 1, its own suites, new static keys from
                # 0x60 + k and 0x70 + k for the case's k-th bindhub line, signed by that hub's device key, no approval
                n_bh += 1
                dev = W.hub_dev[key]
                hpid = derive_peer_id(dev.ed_pk, dev.mldsa_pk)
                old = st_p.hub(hpid)
                ek, _ = KEM_keygen(rep(0x70 + n_bh, 64))
                ch = hpid + le(old.counter + 1, 8) + x25519_public(rep(0x60 + n_bh, 32)) + ek + bytes([old.suites])
                new = apply_change(st_p, 0x03, ch)
                body = E.Body(W.network_id, se_p.body.epoch + 1, pid, 0x03, ch, new.hash())
                w.hybrids["_hub_" + key] = dev
                se, rec = sign_entry(w, st_p, body, [], device="_hub_" + key)
                entries[name] = (se, new)
                bodies[name] = dict(kind=kind, key=key, prev=prev, se=se, record=rec)
                continue
            if kind == "bind":
                # README (draft 56): a binding (0x03) of the ordinary member `key` (m01 to m08), signed by its device
                # key (seed A0 + its number), new static keys made as for bindhub: static_keys(0x60 + k, 0x70 + k) for
                # the case's k-th bind line (k from 1, counted apart from bindhub lines: a reading); counter + 1, its
                # own suites
                n_b += 1
                num = int(key[1:])
                dev = Hybrid(rep(0xA0 + num, 32))
                mpid = derive_peer_id(dev.ed_pk, dev.mldsa_pk)
                assert mpid == W.members[key]
                old = st_p.member(mpid)
                ek, _ = KEM_keygen(rep(0x70 + n_b, 64))
                ch = mpid + le(old.counter + 1, 8) + x25519_public(rep(0x60 + n_b, 32)) + ek + bytes([old.suites])
                new = apply_change(st_p, 0x03, ch)
                body = E.Body(W.network_id, se_p.body.epoch + 1, pid, 0x03, ch, new.hash())
                w.hybrids["_member_" + key] = dev
                se, rec = sign_entry(w, st_p, body, [], device="_member_" + key)
                entries[name] = (se, new)
                bodies[name] = dict(kind=kind, key=key, prev=prev, se=se, record=rec)
                continue
            if kind == "ord":
                n_ord += 1
                leases = list(st_p.leases)
                leases[3] = 600 + n_ord
                ch = encode_leases(leases)
                new = apply_change(st_p, 0x07, ch)
                body = E.Body(W.network_id, se_p.body.epoch + 1, pid, 0x07, ch, new.hash())
                se, rec = sign_entry(w, st_p, body, ["tokA", "tokB"])
            elif kind == "remove1":
                target = next(m for m in ("m%02d" % i for i in range(1, 9)) if m not in removed_so_far)
                removed_so_far.append(target)
                ch = W.members[target]
                new = apply_change(st_p, 0x02, ch)
                body = E.Body(W.network_id, se_p.body.epoch + 1, pid, 0x02, ch, new.hash())
                se, rec = sign_entry(w, st_p, body, [key])
            else:
                n_rr += 1
                # README (draft 46): the last word names the keys whose vetoes its change lists, each by the
                # token the case's VETO lines use (tokB, or tokA for tokB itself)
                listed = d[5].split(",") if len(d) > 5 and d[5] != "-" else []
                vl = [(w.tokens[k].record, w.tokens["tokA" if k == "tokB" else "tokB"].record) for k in listed]
                # README (draft 48): its state is its parent's with exactly the lifted ids its seventh word lists
                st_r = st_p.copy()
                st_r.lifted = sorted(notice_id_of(x) for x in d[6].split(",")) if len(d) > 6 else []
                rr = E.Reroot(0, 1000, 0, check_readme_state(st_r, "%s: the re-root %s" % (case["id"], name)), vl)
                body = E.Body(W.network_id, (1 << 40) + n_rr, pid, E.REROOT, rr.encode(), rr.state.hash())
                se, rec = sign_entry(w, st_p, body, ["tokA", "tokB"] if kind == "rr2" else [key])
                new = rr.state
            entries[name] = (se, new)
            bodies[name] = dict(kind=kind, key=key, prev=prev, se=se, record=rec)
        elif d[0] == "TRUE":
            true_names.append(d[1])
        elif d[0] == "HUBHELD":
            held_at.setdefault(d[1], []).append(d[2])
    reports = {d[1]: d[2:] for d in defs if d[0] == "REPORTDEF"}

    log = []
    se_p0, st_p0 = entries[W.p0]
    chain = [(entries[n][0].body.epoch, E.entry_id(entries[n][0].body.encode())) for n in W.entries]
    s = Signer(W.network_id, chain, st_p0, W.g.state0, E.entry_id(W.g.e0.body.encode()), int(sig[2]),
               w.hybrids["signer_active"], log)
    s.base_epoch = 0
    for d in defs:
        if d[0] == "ABSENCE":
            s.longest_absence = int(d[1])            # README (draft 49): the signer's setting in this case
    s._prev_of_held = {n: E.entry_id(at(bodies[n]["prev"])[0].body.encode()) for n in bodies}
    fail_count = {}
    objects = OrderedDict()
    for n, b in bodies.items():
        objects[n] = OrderedDict([("kind", b["kind"]), ("approved by", b["key"] if b["key"] != "-" else "tokA,tokB"),
                                  ("prev", b["prev"]), ("entry_id", b["record"]["entry_id"]),
                                  ("body", b["record"]["body"]),
                                  ("submitted (without co-signature)",
                                   H(E.SignedEntry(b["se"].body, b["se"].approvals, b["se"].device_sig, 0, None).encode()))])
    for ev in case["events"]:
        p = ev.split()
        if p[0] == "TICKS":
            for _ in range(int(p[1])):
                log.append("TICK")
                s.tick()
            continue
        log.append(ev if p[0] != "START" else ev)
        if p[0] == "START":
            s.start(p[1] == "lost")
        elif p[0] == "HEADFROM":
            hub = p[1]
            kind = hub_kind[hub]
            deliver = []
            if kind == "true":
                deliver = [(n, entries[n][0], entries[n][1]) for n in true_names]
            held = [(n, (E.entry_id(bodies[n]["se"].body.encode()), [k for k, _ in bodies[n]["se"].approvals]))
                    for n in held_at.get(hub, [])]
            fname = None
            if kind == "fail":
                k = sum(fail_count.values())
                fail_count[hub] = fail_count.get(hub, 0) + 1
                fname = "F%X" % k
            s.head_from(hub, kind, deliver, held, fname)
        elif p[0] == "MEMBERHEAD":
            pass                                   # the signer has no session with members
        elif p[0] == "SUBMIT":
            name, via = p[1], p[2]
            b = bodies[name]
            se = E.SignedEntry.decode(E.SignedEntry(b["se"].body, b["se"].approvals, b["se"].device_sig, 0, None).encode())
            s.submit(name, se, via)
            if log[-1] == "> COSIGN %s" % name:
                entries[name] = (se, entries[name][1])
                objects[name]["co-signed entry"] = H(se.encode())
            elif log[-1] == "> AGAIN %s" % name:
                assert H(se.encode()) == objects[name]["co-signed entry"], "AGAIN: the same co-signature, byte for byte"
                objects[name].setdefault("answers to it again (code 0)", []).append(H(se.cosign))
        elif p[0] == "PREPARE":
            b = bodies[p[1]]
            s.positions[b["se"].body.prev] = E.entry_id(b["se"].body.encode())
        elif p[0] == "VETO":
            key = w.tokens[p[1]].record
            by = w.tokens["tokA" if p[1] == "tokB" else "tokB"]
            vb = veto(w, W.network_id, s.base_id, key, by)
            objects["veto of " + p[1]] = OrderedDict([("kind", "veto"), ("bytes", H(vb))])
            s.give_veto(vb, key)
        elif p[0] == "REPORT":
            key, issued, est = reports[p[1]]
            hyb, gen = (w.hybrids["signer_active"], 1) if key == "s1" else (w.hybrids["signer_standby"], 1)
            hb = O.heartbeat(hyb, W.network_id, gen, int(issued), se_p0.body.epoch, E.entry_id(se_p0.body.encode()))
            objects["TIME report of " + p[1]] = OrderedDict([("kind", "TIME report (kind 1)"),
                                                             ("body", H(bytes([1]) + hb + le(int(est), 8)))])
            s.report(p[1], hb, int(est))
        elif p[0] == "EVAL":
            s.evaluate(n_hubs)
        else:
            raise AssertionError(ev)
    head_name = next((n for n, (se_, _st) in entries.items()
                      if E.entry_id(se_.body.encode()) == s.head[1]), None)
    end = OrderedDict([("head", "p0" if head_name == W.p0 else head_name), ("signer time", s.time),
                       ("caught up", s.caught_up), ("holds (held re-roots)", list(s.held)),
                       ("hubs ignored", sorted(h for h, t in s.ignored_until.items() if t > s.time))])
    global LAST_ALARMS
    LAST_ALARMS = list(s.alarms)          # for the tests: alarms are not part of the signer log
    return W, objects, log, end, s.codes


def summarise(case, log):
    """A run of TICK lines as the case files write it: one comment with the number of
    HEARTBEAT lines in it, then a comment listing any other answers or '(none)'."""
    out, i = [], 0
    while i < len(log):
        if log[i] == "TICK":
            n, hb, others = 0, 0, []
            while i < len(log) and (log[i] == "TICK" or log[i].startswith("> ")):
                if log[i] == "TICK":
                    n += 1
                elif log[i] == "> HEARTBEAT":
                    hb += 1
                else:
                    others.append(log[i])
                i += 1
            out.append("# %d TICK lines (one a second); in them %d > HEARTBEAT line(s), and these others:" % (n, hb))
            out += others if others else ["# (none)"]
        else:
            out.append(log[i])
            i += 1
    return out


def codes_in_note(note):
    return [int(x) for x in re.findall(r"code (\d+)", note or "")]


def main(cases_dir, out_dir, full_log_path=None):
    g = Gen(cases_dir)
    g.run()
    t2 = os.path.join(cases_dir, "tier2")
    os.makedirs(out_dir, exist_ok=True)
    summary = OrderedDict()
    full = []
    for fn in sorted(x for x in os.listdir(t2) if x.startswith("t2-ks-") and x.endswith(".json")):
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        W, objects, log, end, codes = run_case(g, case)
        short = summarise(case, log)
        ok_t = short == case["trace"]
        ok_e = json.loads(json.dumps(end)) == case["at the end"]
        summary[case["id"]] = ("agrees" if ok_t and ok_e else
                               "DISAGREES (finding: %s)" % FINDINGS[case["id"]] if case["id"] in FINDINGS else "DISAGREES")
        if not (ok_t and ok_e):
            summary[case["id"] + " diff"] = {"mine": short, "case": case["trace"], "end mine": end, "end case": case["at the end"]}
        rec = OrderedDict([("case", case["id"]), ("rows", case.get("rows")), ("what", case["what"]),
                           ("note", case.get("note")),
                           ("network_id", H(W.network_id)),
                           ("p0", H(E.entry_id(W.entries[W.p0][0].body.encode()))), ("objects", objects),
                           ("log, TICK runs summarised as in the case", short), ("full log lines", len(log)),
                           ("at the end", end),
                           ("refusal codes (SUBMIT_RESULT, not part of the log)",
                            [OrderedDict([("body", n), ("code", c), ("why", y)]) for n, c, y in codes]),
                           ("codes the note names", codes_in_note(case.get("note"))),
                           ("trace agrees", ok_t), ("at the end agrees", ok_e),
                           ("finding", FINDINGS.get(case["id"])),
                           ("the case's trace", case["trace"] if not ok_t else None),
                           ("the case's end", case["at the end"] if not ok_e else None)])
        with open(os.path.join(out_dir, fn), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        full += ["# %s (%s)" % (case["id"], case.get("rows"))] + case["definitions"] + log + ["RESET"]
    if full_log_path:
        with open(full_log_path, "w") as f:
            f.write("\n".join(full) + "\n")
    return summary
