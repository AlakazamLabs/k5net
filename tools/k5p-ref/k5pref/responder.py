"""The responder (§4.1 steps 1-8, §4.2, §4.5 CONF, §4.6, §4.7, §9.2).

It keeps no per-handshake state. Its memory is exactly §9.2's list.
Time is passed in as `now` (seconds on a continuous clock); randomness
comes from `rand(label, n)` so vectors can fix it.
"""

from collections import OrderedDict
from .primitives import (HASH, MAC, ct_eq, DH, DHAbort, x25519_public, AEAD_open,
                         KEM_encaps, mlkem)
from .handshake import (INDEX_FURTHER_DRAWS, SymState, mac1_key, resp_mac_key, cookie_value, cookie_reply,
                        payload2, parse_payload1, biscuit_plaintext, parse_biscuit_plaintext,
                        seal_biscuit, open_biscuit, INIT_LEN, CONF_LEN, COOKIE_REQ_LEN, P1_LEN)
from .keyupdate import key_iv, nonce_for
from .transport import Session, session_secrets
from .budgets import SourceBudget, PrincipalBudgets, DuplicateFilter
from .wire import (u8, le64, rd64, Z8, Z16, Z32, Drop, VERSION, source_ok,
                   T_INIT, T_RESP, T_CONF, T_COOKIE_REQ)

ROTATION_SECONDS = 24 * 3600
LOAD_QUEUE = 64
LOAD_HOLD = 2.0


class RosterEntry:
    def __init__(self, ident, kind="member", status="ok", admit="yes"):
        self.ident = ident             # Identity (only public parts are used)
        self.peer_id = ident.peer_id
        self.S = ident.S
        self.prev_S = None
        self.prev_until = None
        self.kind = kind               # 'member' or 'hub'
        self.status = status           # 'ok', 'removed', 'suspended'
        self.admit_answer = admit      # 'yes', 'control-only', 'no' (the control plane's answer)


class Roster:
    """What K5P asks the control plane (§2). Membership is never decided here."""

    def __init__(self):
        self.entries = {}
        self.self_listed = True        # control draft 139 (§6.3 rule 6): this machine is listed in the roster it holds

    def add(self, entry):
        self.entries[entry.peer_id] = entry

    def rotate(self, peer_id, new_ident, now):
        """This machine applies peer_id's rotation entry at `now`: the old S is accepted for the 86,400 s
        that begin then, half-open (K5P §2, draft 42); a second rotation drops the older key at once."""
        e = self.entries[peer_id]
        e.prev_S, e.prev_until = e.S, now + ROTATION_SECONDS
        e.ident, e.S = new_ident, new_ident.S

    def restart(self):
        """K5P §2: every other machine forgets the old record at its own restart."""
        for e in self.entries.values():
            e.prev_S, e.prev_until = None, None

    def prev_until_of(self, peer_id, S, now):
        """When S stops being peer_id's previous key, if it is that now (else None)."""
        e = self.entries.get(peer_id)
        if e is not None and e.prev_S == S and e.prev_until is not None and now < e.prev_until:
            return e.prev_until
        return None

    def by_static(self, S, now):
        """The one member or hub whose current (or previous, within 24 h) S is S. If that S is also
        some record's CURRENT key, the current record wins (control §3.4, 'Keys are never shared')."""
        cur = [e for e in self.entries.values() if e.S == S]
        if cur:
            return cur[0] if len(cur) == 1 else None
        found = [e for e in self.entries.values()
                 if e.prev_S == S and e.prev_until is not None and now < e.prev_until]
        return found[0] if len(found) == 1 else None

    def admits_while_unlisted(self):
        """Control §6.3 rule 6 (draft 139): a machine that holds a roster and is listed in it neither as a member nor as
        a hub admits no one, a hub included."""
        return getattr(self, "self_listed", True)

    def static_ok(self, peer_id, S, now):
        e = self.entries.get(peer_id)
        return e is not None and (e.S == S or (e.prev_S == S and now < e.prev_until))

    def admit(self, peer_id, at_hub):
        if not self.admits_while_unlisted():
            return "no"                # control draft 139: a machine not in the roster it holds admits no one
        e = self.entries.get(peer_id)
        if e is None or e.status == "removed":
            return "no"
        if e.status == "suspended":
            return "control-only" if at_hub else "no"
        return e.admit_answer


class Invite:
    def __init__(self, invite_id, join_psk):
        self.invite_id = invite_id
        self.join_psk = join_psk
        self.live = True
        self.bound_S = None


class PairKeyStore:
    """Per peer: current and previous (and, at O, a pending) pair key (§8.3)."""

    def __init__(self):
        self.current = None    # (pair_key, pair_key_id)
        self.previous = None
        self.pending = None

    def find(self, pkid):
        for slot in ("current", "previous", "pending"):
            v = getattr(self, slot)
            if v is not None and v[1] == pkid:
                return slot, v[0]
        return None, None


class Responder:
    # job 81: the vector printers read copies of a RESP's secrets (`last_resp_detail`) and its rmk (`last_rmk`); with the
    # tap off nothing of a handshake is kept once its RESP is sent (§4.2), but the rmk that RESP fragments are keyed by
    # (§4.8 step 7), which the fragment layer takes and clears in the same call
    tap = True

    def __init__(self, *, me, network_id, roster, rand, suites=(1, 2), is_hub=False,
                 roster_epoch=0, roster_head=Z8, lanes_max=8, load_rate=1000,
                 invites=None, pair_keys=None):
        self.me = me
        self.me_pending = None         # control §3.4 (draft 49): a submitted new key not yet applied (kept on disk)
        self.rotation_entry_epoch = None
        self.alt = {}                  # peer -> the key the last attempt used, after a give-up with the old one
        self.init_epoch = None         # the roster epoch the last INIT's payload showed (K5P draft 98: the peer's last)
        self.peer_init_epochs = {}     # K5P draft 106 (§8.4): peer_id -> the roster epoch that peer's latest INIT showed
        self.submitted_end = None      # K5P draft 101: how the last submitted key ended ("applied" or "withdrawn")
        self.me_prev = None
        self.me_prev_until = None
        self.network_id = network_id
        self.roster = roster
        self.rand = rand
        self.suites = tuple(suites)
        self.is_hub = is_hub
        self.roster_epoch = roster_epoch
        self.roster_head = roster_head
        self.lanes_max = lanes_max
        self.load_rate = load_rate
        self.load_rate_measured = False   # §4.6 (job 82): a value the daemon measured on its machine, or the default
        self.invites = invites if invites is not None else {}
        self.pair_keys = pair_keys if pair_keys is not None else {}
        # §9.2 memory
        self.bk = None            # (bk, first_no)
        self.bk_prev = None
        self.rk = None
        self.rk_prev = None
        self.biscuit_counter = 1
        self.last_used = {}
        self.source = SourceBudget(load_rate)
        self.principal_budgets = PrincipalBudgets()
        self.filter = DuplicateFilter()
        self.sessions = {}        # local index -> Session
        self.step5_times = []
        self.load_until = -1.0
        self.force_load = False
        self.queue_len = 0
        self.log = []             # (event, detail) for vectors and tests
        self.step5_runs = 0       # how many INITs began step 5 (public-key work)
        self.index_redraws = []   # draft 65: each RESP sender_index drawn that was in use, and drawn again
        self.alarms = []          # draft 66: the responder's alarms in the machine's status (a broken randomness source)
        self.new_bk(rand("bk", 32))
        self.new_rk(rand("rk", 32))

    # ---------------------------------------------------------- keys

    def new_bk(self, bk):
        """§4.4: a new bk; the current one becomes previous; first_no is the counter now."""
        self.bk_prev = self.bk
        self.bk = (bk, self.biscuit_counter)

    def new_rk(self, rk):
        self.rk_prev = self.rk
        self.rk = rk

    def rotate_static(self, new_ident, now):
        """Submitted and applied at the same instant (V13)."""
        self.submit_rotation(new_ident)
        self.apply_rotation(now)

    def submit_rotation(self, new_ident, entry_epoch=None):
        """control §3.4 (draft 49), K5P §2: from the submission it answers an INIT addressed to the new S
        too, and initiates with the old key until it has applied the entry; the new key is on disk."""
        self.me_pending, self.rotation_entry_epoch = new_ident, entry_epoch

    def apply_rotation(self, now):
        """It applies its own rotation entry: the old keys are held for the 86,400 s that begin now
        (half-open); one previous key at most, so an older one is dropped at once."""
        assert self.me_pending is not None
        self.me_prev, self.me_prev_until = self.me, now + ROTATION_SECONDS
        self.me, self.me_pending = self.me_pending, None
        self.submitted_end = "applied"
        for s in self.sessions.values():          # K5P draft 101: from the apply, a session made with current keys
            if getattr(s, "submitted_key", None) == "until the apply":
                s.submitted_key = None

    def withdraw_rotation(self):
        """Control §3.4: the operator withdraws the submitted rotation; a session answered under that key stays one in
        which no exchange runs, for good (K5P draft 101)."""
        self.me_pending = None
        self.submitted_end = "withdrawn"
        for s in self.sessions.values():
            if getattr(s, "submitted_key", None) == "until the apply":
                s.submitted_key = "for good"

    def restart(self):
        """K5P §2 (draft 42): at its own restart it forgets its old keys (in memory only) and every other
        machine's old record; a submitted, not yet applied, new key is kept (on disk)."""
        self.me_prev, self.me_prev_until = None, None
        self.roster.restart()

    def _statics(self, now):
        out = [self.me]
        if self.me_pending is not None:
            out.append(self.me_pending)
        if self.me_prev is not None and now < self.me_prev_until:
            out.append(self.me_prev)
        return out

    def initiating_identity(self, peer, now, peer_epoch=None):
        """control §3.4: the key the rotated machine initiates with toward `peer`. Until it has applied
        the entry: the old (its current, since the new is only pending). Within the old key's 24 hours:
        the new key toward a peer whose last handshake payload showed an epoch at or above the entry's,
        the old otherwise; after a handshake with the old key gives up, the next uses the new key and
        the one after that the old again."""
        if self.me_pending is not None:
            return self.me
        if self.me_prev is None or now >= self.me_prev_until:
            return self.me
        ahead = peer_epoch is not None and self.rotation_entry_epoch is not None and peer_epoch >= self.rotation_entry_epoch
        if ahead and self.ahead_takes_new():
            self.alt.pop(peer, None)
            return self.me
        if peer in self.alt:
            last = self.alt.pop(peer)
            return self.me if last is self.me_prev else self.me_prev
        return self.me if ahead else self.me_prev

    def ahead_takes_new(self):
        """K5P draft 98 (§2): toward a peer at or above the entry's epoch every handshake is made with the new key,
        whatever gave up before; the turn after a give-up is only toward a peer that is behind."""
        return True

    def gave_up(self, peer, used):
        """A handshake toward `peer` with key `used` gave up (control §3.4's alternation): the next attempt toward a
        peer that is behind uses the other key (K5P draft 98: the new one and then the old one in turn)."""
        if self.me_prev is not None and used in (self.me, self.me_prev):
            self.alt[peer] = used

    def expire_old_key_sessions(self, now):
        """K5P §2 (draft 42): a session made with a previous static key is erased when that key's 24
        hours end on this machine's clock, if REJECT_AFTER has not ended it first."""
        gone = []
        for idx, s in sorted(self.sessions.items()):
            until = getattr(s, "old_key_until", None)
            if until is not None and not s.erased and now >= until:
                s.erased = True
                gone.append(idx)
        return gone

    # ---------------------------------------------------------- load

    def count_for_load(self, now):
        """§4.6 (draft 62): an INIT that passed step 4."""
        self.step5_times.append(now)

    def passed_step5(self, now):
        """Step 5 found it good: nothing more for the load rule (draft 62 counts at step 4)."""

    def under_load(self, now):
        if self.force_load:
            return True
        self.step5_times = [t for t in self.step5_times if now - t < 1.0]
        if self.queue_len > LOAD_QUEUE or len(self.step5_times) > self.load_rate:
            self.load_until = now + LOAD_HOLD
        return now < self.load_until

    # ---------------------------------------------------------- cookies

    def cookies_for(self, src):
        addr, port = src
        out = [cookie_value(self.rk, addr, port)]
        if self.rk_prev is not None:
            out.append(cookie_value(self.rk_prev, addr, port))
        return out

    def _cookie_reply(self, receiver_index, S_r, mac1, src):
        nonce = self.rand("cookie_nonce", 24)
        c = cookie_value(self.rk, src[0], src[1])
        return cookie_reply(receiver_index, nonce, S_r, mac1, c)

    # ---------------------------------------------------------- dispatch

    def handle(self, pkt, src, now):
        """Returns a list of (bytes, destination); raises Drop."""
        if len(pkt) < 16:
            raise Drop("4/len", "shorter than 16 bytes")
        t = pkt[0]
        if t == T_INIT:
            return self.handle_init(pkt, src, now)
        if t == T_COOKIE_REQ:
            return self.handle_cookie_request(pkt, src, now)
        if t == T_CONF:
            return self.handle_conf(pkt, src, now)
        if t == 0x06:
            s = self.sessions.get(pkt[4:8])
            if s is None:
                raise Drop("4.5/no-session", "transport for an unknown index")
            return s.open(pkt, now)
        raise Drop("4/type", "unknown or reserved type 0x%02x" % t)

    # ---------------------------------------------------------- §4.7

    def handle_cookie_request(self, pkt, src, now, relayed=False):
        source_ok(src, relayed)
        if len(pkt) != COOKIE_REQ_LEN or pkt[0] != T_COOKIE_REQ or pkt[1] != VERSION \
                or pkt[2:4] != b"\x00\x00" or pkt[8:48] != b"\x00" * 40:
            raise Drop("4.7", "header or reserved")
        for ident in self._statics(now):
            if ct_eq(MAC(mac1_key(ident.S), pkt[:48]), pkt[48:64]):
                return [(self._cookie_reply(pkt[4:8], ident.S, pkt[48:64], src), src)]
        raise Drop("4.7", "mac1")

    # ---------------------------------------------------------- §4.1

    def invite_usable(self, inv, S_i):
        """§4.1 step 6, §4.5 step 4 (K5P draft 60, §4.9): a join handshake only on a known, live invite, bound to this
        S_i if bound at all; an invite that has ended answers no new join handshake."""
        return inv is not None and inv.live and (inv.bound_S is None or inv.bound_S == S_i)

    def handle_init(self, pkt, src, now, trace=None, frag_total=None, relayed=False, expect=None):
        """`expect` (relay §4, a peer's step 4): the peer the relayed path set names; an INIT whose S_i belongs to
        anyone else is dropped after K5P has opened it and before anything is answered."""
        source_ok(src, relayed)
        # 1
        if len(pkt) != INIT_LEN:
            raise Drop("4.1/1", "length")
        if pkt[0] != T_INIT or pkt[1] != VERSION or not self.suite_listed(pkt[2]) or pkt[3] != 0:
            raise Drop("4.1/1", "header")
        suite = pkt[2]
        # 2
        ident = None
        for cand in self._statics(now):
            if ct_eq(MAC(mac1_key(cand.S), pkt[:1368]), pkt[1368:1384]):
                ident = cand
                break
        if ident is None:
            raise Drop("4.1/2", "mac1")
        mac1 = pkt[1368:1384]
        # 3
        mac2_ok = False
        self.last_mac2_ok = False
        for c in self.cookies_for(src):
            if ct_eq(MAC(c, pkt[:1384]), pkt[1384:1400]):
                mac2_ok = True
                self.last_mac2_ok = True
                break
        if frag_total is not None and not mac2_ok:
            raise Drop("4.8/6", "reassembled INIT without a valid mac2")
        # 4
        E_i = pkt[8:40]
        d = HASH(pkt[:1384])[:16]
        entry = self.filter.get(E_i, now)
        repeat = entry is not None and entry.d == d
        reused = entry is not None and entry.d != d
        if repeat:
            if not self.filter.answers_left(entry, src):
                raise Drop("4.1/4", "repeat: answers for this source used up")
        else:
            if not mac2_ok and self.under_load(now):
                # K5P draft 62, §4.6: judged where it is used, at a new INIT without a valid mac2, and nowhere else
                self.log.append(("cookie", "4.1/4 under load"))
                return [(self._cookie_reply(pkt[4:8], ident.S, mac1, src), src)]
            if mac2_ok and not self.source.take(src[0], now):
                raise Drop("4.1/4", "source budget empty")
        # §4.6 (K5P draft 62): the load rule counts every INIT that step 4 lets on to step 5, a repeat still answered
        # among them, not only those step 5 then finds good
        self.count_for_load(now)
        # 5
        self.step5_runs += 1
        st = SymState.initialise(suite, self.network_id, ident.S, trace)
        st.mix_hash(pkt[0:8], "INIT bytes 0..8")
        st.mix_hash(E_i, "E_i")
        st.mix_key(E_i, "E_i")
        try:
            st.mix_key(DH(ident.s, E_i), "DH(s_r, E_i)")
        except DHAbort:
            raise Drop("4.1/5", "all-zero DH(s_r, E_i)")
        ek_i = st.decrypt_and_hash(pkt[40:1240], "ek_i")
        if ek_i is None:
            raise Drop("4.1/5", "ek_i tag")
        if not mlkem.ek_check(ek_i):
            raise Drop("4.1/5", "ek_i fails the FIPS 203 check")
        S_i = st.decrypt_and_hash(pkt[1240:1288], "S_i")
        if S_i is None:
            raise Drop("4.1/5", "S_i tag")
        try:
            st.mix_key(DH(ident.s, S_i), "DH(s_r, S_i)")
        except DHAbort:
            raise Drop("4.1/5", "all-zero DH(s_r, S_i)")
        p1raw = st.decrypt_and_hash(pkt[1288:1368], "payload1")
        if p1raw is None:
            raise Drop("4.1/5", "payload1 tag")
        p1 = parse_payload1(p1raw)
        if not self.payload1_ok(p1):
            raise Drop("4.1/5", "lanes_offered or reserved")
        self.init_epoch = p1["roster_epoch"]
        self.passed_step5(now)
        # 6
        # Draft 26: in either case, S_i MUST NOT be one of this machine's own static keys
        # (the current one, or the previous one within its 24 hours).
        if any(S_i == own.S for own in self._statics(now)):
            raise Drop("4.1/6", "S_i is this machine's own static key")
        join = bool(p1["flags"] & 1)
        if not join:
            e = self.roster.by_static(S_i, now)
            if e is None:
                raise Drop("4.1/6", "S_i is not exactly one member's or hub's key")
            if self.roster.admit(e.peer_id, self.is_hub) == "no":
                raise Drop("4.1/6", "admit says no")
            if not self.member_invite_ok(p1):
                raise Drop("4.1/6", "invite_id not zero")
            principal = ("peer", e.peer_id)
            if expect is not None and e.peer_id != expect:
                raise Drop("relay 4/4", "the INIT's S_i belongs to another peer than the path set names")
            peer_entry = e
        else:
            if not self.takes_joins():
                raise Drop("4.1/6", "join to a machine that is not a hub")
            if self.joins_refused():
                raise Drop("4.1/6", "a suspension of this hub is in force here: no join is answered (§4.9, draft 77)")
            inv = self.invites.get(p1["invite_id"])
            if not self.invite_usable(inv, S_i):
                raise Drop("4.1/6", "invite unknown, not live, or bound to another S_i")
            if not self.join_pkid_ok(p1):
                raise Drop("4.1/6", "pair_key_id in a join")
            principal = ("invite", p1["invite_id"])
            if expect is not None:
                # relay §4 step 4 (draft 9): a join's INIT too: an invite is never the peer a path names; after it
                # is opened, before anything is answered or any budget charged
                raise Drop("relay 4/4", "a join's INIT on a relayed path: an invite is never the peer the path set names")
            peer_entry = None
        # 7
        if repeat:
            self.filter.count(entry, src)
        elif reused:
            raise Drop("4.1/7", "same E_i, different INIT")
        else:
            if mac2_ok:
                if not self.principal_budgets.take_verified(principal, src[0], now):
                    raise Drop("4.1/7", "verified budget empty")
            else:
                if not self.principal_budgets.take_unverified(principal, now):
                    self.log.append(("cookie", "4.1/7 unverified budget empty"))
                    return [(self._cookie_reply(pkt[4:8], ident.S, mac1, src), src)]
            self.filter.enter(E_i, d, principal, src, now)
        # 8
        rmk = resp_mac_key(st.ck)
        if principal[0] == "peer":
            self.peer_init_epochs[principal[1]] = p1["roster_epoch"]     # K5P draft 106 (§8.4): kept for each peer
        resp = self._build_resp(st, suite, pkt, E_i, ek_i, S_i, p1, principal, peer_entry, rmk, join, old_key=ident is self.me_prev,
                                submitted=self.me_pending is not None and ident is self.me_pending,
                                behind=self.answers_behind(p1))
        self.log.append(("resp", principal))
        self.last_rmk = rmk if (self.tap or frag_total is not None) else None
        return [(resp, src)]

    # ---------------------------------------------------------- §4.2

    def _psk_for(self, p1, principal, join):
        if join:
            return self.invites[p1["invite_id"]].join_psk, False, Z8
        store = self.pair_keys.get(principal[1])
        if store is not None and p1["pair_key_id"] != Z8:
            slot, key = store.find(p1["pair_key_id"])
            if key is not None:
                return key, False, p1["pair_key_id"]
        return Z32, True, Z8

    def status(self):
        """§4.6 (job 82): the status says the LOAD_RATE it runs with and whether it was measured."""
        return OrderedDict([("LOAD_RATE", self.load_rate), ("LOAD_RATE measured", self.load_rate_measured)])

    # job 81: §4.1's checks, each a method of its own so a test can put a mutation in its place
    def payload1_ok(self, p1):
        """step 5: lanes_offered in 1..8; flags other than bit 0 zero; reserved zero."""
        return 1 <= p1["lanes_offered"] <= 8 and not p1["flags"] & ~1 and p1["reserved"] == b"\x00" * 30

    def member_invite_ok(self, p1):
        """step 6, join flag clear: invite_id MUST be zeros."""
        return p1["invite_id"] == Z8

    def joins_refused(self):
        """K5P draft 77, §4.9: while a suspension of this hub itself is in force at it, it answers no join handshake."""
        return getattr(self, "suspended_here", False)

    def takes_joins(self):
        """step 6, join flag set: the responder MUST be a hub."""
        return self.is_hub

    def join_pkid_ok(self, p1):
        """step 6, join flag set: pair_key_id MUST be zeros."""
        return p1["pair_key_id"] == Z8

    def suite_listed(self, suite):
        """§4.1 step 1: a suite this responder lists."""
        return suite in self.suites

    def conf_index_taken(self, idx):
        """§4.5 step 5 (job 81): a CONF's receiver_index that belongs to another (live) session."""
        return idx in self.sessions and not self.sessions[idx].erased

    def index_in_use(self, idx):
        """§4 (K5P draft 65, "unused locally"): not the index of any session the machine holds, with any peer and of any
        kind and state, and not the sender_index of a handshake of its own in progress. The responder knows its own
        sessions; the machine it is part of tells it the rest (`also_in_use`)."""
        s = self.sessions.get(idx)
        if s is not None and not s.erased:
            return True
        also = getattr(self, "also_in_use", None)
        return bool(also and also(idx))

    def source_broken(self, what):
        """§4 (K5P draft 66): counted, with an alarm in the status that the source of randomness is broken."""
        self.alarms.append(("randomness source broken", what))

    def fresh_index(self):
        """Draw the RESP's sender_index until it is unused locally (draft 65), the first draw and at most 32 further
        (draft 66). None when all 33 are in use: the INIT is dropped with no answer."""
        for _ in range(1 + INDEX_FURTHER_DRAWS):
            idx = self.rand("index_r", 4)
            if not self.index_in_use(idx):
                return idx
            self.index_redraws.append(idx)      # draft 65: drawn again before the RESP is built
        return None

    def answers_behind(self, p1):
        """K5P draft 106 (§4.4): bit 3, set when the INIT's payload 1 shows a roster_epoch above this machine's own at the
        moment the RESP is made."""
        return p1["roster_epoch"] > self.roster_epoch

    def _build_resp(self, st, suite, init, E_i, ek_i, S_i, p1, principal, peer_entry, rmk, join, old_key=False,
                    submitted=False, behind=False):
        psk, restricted, pkid = self._psk_for(p1, principal, join)
        sender_index = self.fresh_index()
        if sender_index is None:
            # §4 (K5P draft 66): 33 draws all in use; the source of randomness is broken. Counted, with an alarm
            self.source_broken("33 RESP sender_index draws all in use")
            raise Drop("4/index", "33 sender_index draws all in use: the INIT is dropped with no answer (§4)")
        hdr = bytes([T_RESP, VERSION, suite, 1 if restricted else 0]) + sender_index + init[4:8]
        st.mix_hash(hdr, "RESP bytes 0..12")
        e_r = self.rand("e_r", 32)
        E_r = x25519_public(e_r)
        st.mix_hash(E_r, "E_r")
        st.mix_key(E_r, "E_r")
        try:
            st.mix_key(DH(e_r, E_i), "DH(e_r, E_i)")
            st.mix_key(DH(e_r, S_i), "DH(e_r, S_i)")
        except DHAbort:
            raise Drop("4.2", "all-zero DH")
        ct, ss = KEM_encaps(ek_i, self.rand("kem_m", 32))
        sealed_ct = st.encrypt_and_hash(ct, "ct")
        st.mix_key(ss, "ss")
        st.mix_key_and_hash(psk, "psk")
        lanes = min(p1["lanes_offered"], self.lanes_max)
        p2 = payload2(roster_epoch=self.roster_epoch, roster_head=self.roster_head, lanes_agreed=lanes)
        p2 = getattr(self, "craft_payload2", None) or p2     # negative vectors only
        sealed_p2 = st.encrypt_and_hash(p2, "payload2")
        if join:
            kind, prin = 1, p1["invite_id"] + Z8
        else:
            kind, prin = 0, principal[1]
        bpt = biscuit_plaintext(kind=kind, restricted=restricted, suite=suite, lanes=lanes,
                                index_i=init[4:8], principal=prin, pair_key_id=pkid,
                                S_i=S_i, ck=st.ck, h=st.h, old_key=old_key, submitted=submitted, behind=behind)
        biscuit_no = self.biscuit_counter
        self.biscuit_counter += 1
        biscuit = seal_biscuit(self.bk[0], suite, biscuit_no, bpt)
        st.mix_hash(biscuit, "biscuit")
        body = hdr + E_r + sealed_ct + sealed_p2 + biscuit
        assert len(body) == 1340
        resp = body + MAC(rmk, body) + Z16
        if self.tap:
            self.last_resp_detail = {"e_r": e_r, "E_r": E_r, "ct": ct, "ss": ss, "psk": psk,
                                     "payload2": p2, "biscuit_plaintext": bpt, "biscuit_no": biscuit_no,
                                     "biscuit": biscuit, "rmk": rmk, "th": st.h, "ck": st.ck,
                                     "restricted": restricted}
        else:
            self.last_resp_detail = None
        return resp

    # ---------------------------------------------------------- §4.5 CONF

    def _bk_for(self, no):
        if self.bk is not None and no >= self.bk[1]:
            return self.bk[0]
        if self.bk_prev is not None and self.bk_prev[1] <= no < self.bk[1]:
            return self.bk_prev[0]
        return None

    def handle_conf(self, pkt, src, now, relayed=False, expect=None):
        source_ok(src, relayed)
        # 1
        if len(pkt) != CONF_LEN or pkt[0] != T_CONF or pkt[1] not in self.suites \
                or pkt[2] != 0 or pkt[3] != 0 or rd64(pkt, 8) != 0:
            raise Drop("4.5/1", "header")
        suite = pkt[1]
        biscuit = pkt[16:168]
        # 2
        no = rd64(biscuit, 0)
        bk = self._bk_for(no)
        if bk is None:
            raise Drop("4.5/2", "no bk for this biscuit_no")
        bpt = open_biscuit(bk, suite, biscuit)
        if bpt is None:
            raise Drop("4.5/2", "biscuit does not open")
        b = parse_biscuit_plaintext(bpt)
        if b["suite"] != suite:
            raise Drop("4.5/2", "biscuit suite differs from header")
        if b["kind"] not in (0, 1) or b["flags"] & ~15 or b["flags"] & 6 == 6:
            raise Drop("4.5/2", "reserved biscuit kind or flags")
        # 3
        th = HASH(b["h"] + biscuit)
        sess = Session(suite=suite, role="r", ck=b["ck"], th=th, lanes=b["lanes"],
                       local_index=pkt[4:8], remote_index=b["index_i"], tap=self.tap)
        key0, iv0 = sess.rx[0].keys[0]                         # lane 0's phase-0 key, i2r (§4.5)
        if AEAD_open(suite, key0, nonce_for(iv0, 0), pkt[:168], pkt[168:184]) is None:
            raise Drop("4.5/3", "CONF tag")
        if not self.tap:
            sess.forget_ls0()
        # 4
        if b["kind"] == 1 and expect is not None:
            # relay §4 step 4 (draft 9): the biscuit names an invite, never the peer a path names; before a session
            # is made or an ACK sent
            raise Drop("relay 4/4", "the CONF's biscuit names an invite, not the peer the path set names")
        if b["kind"] == 1:
            if self.joins_refused():
                raise Drop("4.5/4", "a suspension of this hub is in force here: no join is answered (§4.9, draft 77)")
            inv = self.invites.get(b["principal"][:8])
            if not self.invite_usable(inv, b["S_i"]):
                raise Drop("4.5/4", "invite not live or bound to another S_i")
            pkey = ("invite", inv.invite_id)
            admit = "yes"
            peer_is_hub = False
        else:
            pid = b["principal"]
            if expect is not None and pid != expect:
                raise Drop("relay 4/4", "the CONF's principal is another peer than the path set names")
            admit = self.roster.admit(pid, self.is_hub)
            if admit == "no":
                raise Drop("4.5/4", "admit says no")
            if not self.roster.static_ok(pid, b["S_i"], now):
                raise Drop("4.5/4", "S_i is no longer the principal's key")
            pkey = ("peer", pid)
            peer_is_hub = self.roster.entries[pid].kind == "hub"
        if b["flags"] & 2 and (self.me_prev is None or now >= self.me_prev_until):
            # draft 42: a CONF for a handshake answered under the old S_r, at or after that key's end
            raise Drop("4.5/4", "this machine's previous static key's 24 hours are over")
        # 5
        last = self.last_used.get(pkey, 0)
        if no > last:
            if self.conf_index_taken(pkt[4:8]):
                raise Drop("4.5/5", "receiver_index belongs to another session")
            if b["kind"] == 1:
                sess.kind = "join"
                inv.bound_S = b["S_i"]
            elif b["flags"] & 1:
                sess.kind = "restricted"
            elif admit == "control-only":
                sess.kind = "control-only"
                # K5P draft 69 (§2, §5): made so by the lease (promoted when admit is yes again), or a hub's door with a
                # suspended member (never promoted)
                sess.by_lease = self.roster.entries[pid].status != "suspended"
            else:
                sess.kind = "normal"
            sess.peer_is_hub = peer_is_hub
            sess.hub_end = self.is_hub          # job 81: §6, no IP on a session with a hub, in both directions
            sess.principal = pkey
            sess.biscuit_no = no
            sess.pair_key_id = b["pair_key_id"]
            sess.created_at = now
            # K5P §2 (draft 42): made with a previous static key (bit 1, or S_i the principal's previous key)
            ends = []
            if b["flags"] & 2:
                ends.append(self.me_prev_until)
            if b["kind"] == 0:
                u = self.roster.prev_until_of(b["principal"], b["S_i"], now)
                if u is not None:
                    ends.append(u)
            sess.old_key_until = min(ends) if ends else None
            # K5P draft 101 (§4.5 step 4): answered under a key this machine had submitted: no exchange at this machine
            # until it applies the entry; for good if the key was withdrawn; nothing if it has applied it since
            sess.submitted_key = None
            if b["flags"] & 4:
                if self.me_pending is not None:
                    sess.submitted_key = "until the apply"
                elif self.submitted_end == "withdrawn":
                    sess.submitted_key = "for good"
            # K5P draft 106 (§4.5 step 4): bit 3: a session this machine answered while behind on the roster (§8.4)
            sess.behind_bit = bool(b["flags"] & 8)
            self.last_used[pkey] = no
            self.sessions[pkt[4:8]] = sess
            sess.ack_times = []       # repeat ACKs only (§4.5 step 5, second case)
            ack = sess.seal(b"", lane=0, now=now)
            sess.ack_bytes = ack       # draft 29: a repeat gets these same bytes; nothing is sealed again
            self.log.append(("session", pkey, no))
            return [(ack, src)]
        live = [s for s in self.sessions.values()
                if not s.erased and s.principal == pkey and s.biscuit_no == no]
        if live:
            s = live[0]
            if s.ack_times and now - s.ack_times[-1] < 1.0:
                self.log.append(("conf-repeat-dropped", pkey))
                raise Drop("4.5/5", "a second ACK within one second (counted)")
            s.ack_times.append(now)
            return [(s.ack_bytes, src)]
        raise Drop("4.5/5", "biscuit_no not above last_used and not a live session's")
