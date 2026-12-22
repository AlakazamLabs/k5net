"""The pair-key exchange (§8.2-§8.6): derivation, frames, and the refresher
(R) and other (O) state machines.

The machines are pure: events go in, frames to send come out as
(session, ctype, body). Sessions are opaque objects with `kind` and
`erased`; the caller owns transport.
"""

from .mstime import ms
from .primitives import HASH, HMAC, hkdf_extract, hkdf_expand, ct_eq, KEM_encaps, KEM_decaps
from .responder import PairKeyStore

PK1, PK2, PK3, PK_REQ, PK_ACK = 0x01, 0x02, 0x03, 0x04, 0x05
PK_PING = 0x06                 # §8.2 (draft 51): empty; sent only by §8.5's rule; nothing is done on receipt
T_FIRST, T_MAX = 0.5, 8.0
R_ABANDON = 30.0
O_STOP = 30.0
O_PENDING = 630.0
REQ_COOLDOWN = 60.0
O_REQ_WAIT = 5.0
AGE_R = 24 * 3600
AGE_O = 26 * 3600


def roles(pid_a, pid_b):
    """§8.2: the smaller peer_id (as 16-byte strings) is the refresher."""
    return ("R", "O") if pid_a < pid_b else ("O", "R")


def derive(th, ss_R, ss_O, pid_R, pid_O, ekS_R, ekS_O, ct_R, ct_O):
    """§8.2. Returns pm, pair_key, tag_key, pair_key_id."""
    info = (b"k5p pair" + pid_R + pid_O + HASH(ekS_R) + HASH(ekS_O) + HASH(ct_R) + HASH(ct_O))
    pm = hkdf_expand(hkdf_extract(th, ss_R + ss_O), info, 32)
    pair_key = hkdf_expand(pm, b"k5p pair psk", 32)
    tag_key = hkdf_expand(pm, b"k5p pair tag", 32)
    return pm, pair_key, tag_key, pair_key_id(pair_key)


def pair_key_id(pair_key):
    return HASH(b"k5p pkid" + pair_key)[:8]


def tag_O(tag_key, xid):
    return HMAC(tag_key, b"k5p pair O" + xid)


def tag_R(tag_key, xid):
    return HMAC(tag_key, b"k5p pair R" + xid)


def is_limited(sess):
    return sess.kind in ("restricted", "control-only")


def counts(sess):
    """§8.4 (draft 36): whether a session counts where §8.4 and §8.5 say a normal or
    control-only session with the peer *exists*. A normal session on which DEAD_AFTER
    (§5) has fired and nothing has authenticated since does not; a control-only one
    always does (DEAD_AFTER never fires on it)."""
    if sess.erased:
        return False
    if sess.kind == "control-only":
        return True
    return sess.kind == "normal" and not getattr(sess, "dead_fired", False)


def old_key(sess):
    """K5P §2, §8.4 (draft 42): a session made with a previous static key, this machine's or the peer's: no pair-key
    exchange runs in it and no pair-key frame goes on it."""
    return getattr(sess, "old_key_until", None) is not None or getattr(sess, "submitted_key", None) is not None


def is_previous(sess):
    """§5: a session a newer one replaced (the machine sets prev_at when it becomes previous; it never stops being so)."""
    return getattr(sess, "prev_at", None) is not None


def caused_on(sessions, came_on):
    """K5P draft 79 (§8.4): where a frame that an arriving frame caused goes (a PK_ACK, a PK_REQ answering a PK3, a PK3
    sent again for a PK2): the session the rule picks; but when the rule picks no normal or control-only session and the
    causing frame came in on a restricted session, that restricted session (the two ends can hold two restricted
    sessions in opposite order, N45, N46)."""
    p = pick(sessions)
    if (p is None or p.kind == "restricted") and came_on.kind == "restricted" and not came_on.erased:
        return came_on
    return p


def pick(sessions):
    """K5P draft 78 (§8.4, §5): the session an exchange runs in and a pair-key frame goes on: §5's rule for a control
    frame among the sessions that count: whichever of the current normal session and the control-only session became
    Established last (this machine's establishment order, est_order), a session DEAD_AFTER has judged dead left out;
    else the restricted session Established first. Never a previous session: it counts while it lasts and carries
    nothing. (Whether a restricted session may carry one while a session counts is the callers' test, as before.)"""
    ss = [s for s in sessions if not s.erased and not old_key(s)]
    both = [s for s in ss if s.kind in ("normal", "control-only") and not is_previous(s) and counts(s)]
    if both:
        return max(both, key=lambda s: getattr(s, "est_order", 0))
    # §8.4 (draft 34): of two restricted sessions, the one Established first at R
    rs = [s for s in ss if s.kind == "restricted"]
    return min(rs, key=lambda s: getattr(s, "established_at", 0.0)) if rs else None


class Refresher:
    """R's machine (§8.4). `ctx` supplies: me (Identity), peer (O's roster
    identity: peer_id, ekS), rand(label, n), sessions() -> live sessions with O.

    `tap` (job 81): the vector printers read `last_derivation` (pm, ss_R, ss_O, tag_key ...); with it off they are not
    kept (§8.2: pm erased after the tags; §8.4: ss_R and ss_O erased)."""

    tap = True

    def __init__(self, ctx, store=None):
        self.ctx = ctx
        self.store = store or PairKeyStore()
        self.state = "Idle"
        self.x = None              # the exchange in progress
        self.kept_pk3 = None       # (xid, body)
        self.last_begin = None
        self.trigger_pending = False
        self.key_made_at = None
        self.restarted = False
        self.committed_on = None   # the session the last exchange committed on (§8.4, draft 35)

    # -- which key a handshake names (§8.4 "A handshake names its key")
    def named_key(self):
        """§8.4: R in Done names its previous key (if it has one) until a handshake completes
        with the new one; except (draft 38) that if the exchange committed on a restricted
        session R itself initiated with an INIT naming a pair key (non-zero pair_key_id), it
        names the new key, for every handshake while it is in Done. `init_named` is what this
        machine's own INIT for a session named; a session the peer initiated has none."""
        if self.state == "Done" and self.store.previous is not None:
            c = self.committed_on
            if c is not None and c.kind == "restricted" and getattr(c, "init_named", None) not in (None, bytes(8)):
                return self.store.current
            return self.store.previous
        return self.store.current

    def _exchange_session(self):
        return pick(self.ctx.sessions())

    def under_way(self):
        """§8.4 (draft 35): in AwaitPK2, and in Done while the restricted session R
        committed on still exists."""
        if self.state == "AwaitPK2":
            return True
        c = self.committed_on
        return self.state == "Done" and c is not None and c.kind == "restricted" and not c.erased

    def process_restarted(self):
        """§8.4: 'this process has restarted since the key was made (ages aren't saved, so the first session after a
        restart refreshes)': with a stored key, the trigger is pending from the start of the process."""
        self.restarted = True
        if self.store.current is not None:
            self.trigger_pending = True

    def trigger(self, now):
        """A trigger (§8.4): start now if a session with O is Established."""
        self.trigger_pending = True
        if self.state == "AwaitPK2":
            return []
        sess = self._exchange_session()
        if sess is None:
            return []
        if sess.kind == "restricted" and any(counts(s) for s in self.ctx.sessions()):
            return []
        return self._begin(sess, now)

    def _begin(self, sess, now):
        if old_key(sess):
            return []                     # §8.4: R starts no exchange in a session made with a previous static key
        f = getattr(self.ctx, "behind", None)
        if f is not None and f(sess):
            # K5P draft 105 (§8.4): R behind the peer on the roster in that session starts no exchange there; the
            # trigger stays pending, and starts in the step that brings this machine level
            self.trigger_pending = True
            return []
        self.kept_pk3 = None
        xid = self.ctx.rand("xid", 8)
        ct_R, ss_R = KEM_encaps(self.ctx.peer.ekS, self.ctx.rand("pair_m_R", 32))
        self.x = {"xid": xid, "ct_R": ct_R, "ss_R": ss_R, "th": sess.th, "sess": sess,
                  "begin": now, "next": now + T_FIRST, "T": T_FIRST,
                  "ekS_R": self.ctx.me.ekS, "ekS_O": self.ctx.peer.ekS}
        self.last_begin = now
        self.trigger_pending = False
        self.state = "AwaitPK2"
        return [(sess, PK1, xid + ct_R)]

    def age_due(self):
        """§8.4's trigger (job 82): the current pair key is 24 hours old on this machine's continuous clock."""
        return self.store.current is not None and self.key_made_at is not None and not getattr(self, "age_fired", False)

    def kem_changed(self, now):
        """§8.2, §8.4 (job 82): either machine's static KEM key changed in the roster. An exchange under way is abandoned
        without a §8.6 alarm, and the change is a trigger: a new exchange (a new xid) under the new keys."""
        if self.state == "AwaitPK2":
            self.x = None
            self.state = "Idle"
        return self.trigger(now)

    def tick(self, now):
        out = []
        if self.age_due() and ms(now) - ms(self.key_made_at) >= ms(AGE_R) and self.state != "AwaitPK2":
            self.age_fired = True
            out += self.trigger(now)
        if self.state == "AwaitPK2":
            if ms(now) - ms(self.x["begin"]) >= ms(R_ABANDON):
                sess = self.x["sess"]
                self._abandon()
                if sess.kind == "restricted":
                    sess.erased = True
                return out
            if ms(now) >= ms(self.x["next"]):
                out.append((self.x["sess"], PK1, self.x["xid"] + self.x["ct_R"]))
                self.x["T"] = min(T_MAX, self.x["T"] * 2)
                self.x["next"] = now + self.x["T"]
        return out

    def next_deadline(self):
        """The earliest instant a timer of this machine is due (§8.4), or None."""
        if self.state == "AwaitPK2":
            return min(self.x["next"], self.x["begin"] + R_ABANDON)
        if self.age_due():
            return self.key_made_at + AGE_R
        return None

    def _abandon(self):
        self.x = None
        self.state = "Idle"
        self.trigger_pending = True

    def session_erased(self, sess):
        if self.state == "AwaitPK2" and self.x["sess"] is sess:
            self._abandon()

    def _restricted_first(self):
        rs = [s for s in self.ctx.sessions() if s.kind == "restricted" and not s.erased and not old_key(s)
              and getattr(s, "established_at", None) is not None]
        return min(rs, key=lambda s: s.established_at) if rs else None

    def _start_session(self, changed):
        """§8.4 L532 (draft 55): with two restricted sessions R starts on the one that became Established first at R,
        among those it holds when the trigger fires, whichever session's change caused the trigger (here `changed`, the
        one that has just become Established)."""
        return self._restricted_first() or changed

    def _stale_exchange(self):
        """§8.4's row (draft 50): AwaitPK2, the exchange in a normal session that no longer counts."""
        return self.state == "AwaitPK2" and self.x["sess"].kind == "normal" and not counts(self.x["sess"])

    def counting_lost(self, now):
        """§8.4 (draft 50), the trigger's second form: R's last normal or control-only session with O is erased or
        stops counting (it is dead) while a restricted session with O is Established (with two, the one Established
        first at R). In AwaitPK2 on a normal session that no longer counts, that exchange is abandoned and a new one
        (a new xid) starts on the restricted session."""
        if any(counts(s) for s in self.ctx.sessions()):
            return []
        sess = self._restricted_first()
        if sess is None:
            return []
        if self.state == "AwaitPK2":
            if not self._stale_exchange():
                return []
            self._abandon()
            return self._begin(sess, now)
        if self.under_way():
            return []
        return self._begin(sess, now)

    def on_frame(self, sess, ctype, body, now):
        """Returns (frames to send, verdict) where verdict is None, 'wrong-tag' or 'dropped'."""
        if ctype == PK_REQ:
            if sess.kind == "restricted" and any(counts(s) for s in self.ctx.sessions()):
                return [], "ignored"
            if self.state in ("Idle", "Done") and (self.last_begin is None or ms(now) - ms(self.last_begin) >= ms(REQ_COOLDOWN)):
                return self.trigger(now), None
            return [], "dropped"
        if ctype == PK2:
            if len(body) != 8 + 1088 + 32:
                return [], "dropped"
            xid = body[:8]
            if self.state == "Done" and self.kept_pk3 is not None and xid == self.kept_pk3[0]:
                # draft 78: the kept PK3 goes on the session the rule picks, whichever session the PK2 came on
                p = self._pk3_again_on(sess)
                return ([(p, PK3, self.kept_pk3[1])] if p is not None else []), None
            if not self._pk2_matches(sess, xid):
                return [], "dropped"
            ct_O, tO = body[8:1096], body[1096:1128]
            ss_O = KEM_decaps(self.ctx.me.dkS, ct_O)
            pm, pk, tk, pkid = derive(self.x["th"], self.x["ss_R"], ss_O, self.ctx.me.peer_id, self.ctx.peer.peer_id,
                                      self.x["ekS_R"], self.x["ekS_O"], self.x["ct_R"], ct_O)
            self.last_derivation = {"pm": pm, "pair_key": pk, "tag_key": tk, "pair_key_id": pkid,
                                    "ss_R": self.x["ss_R"], "ss_O": ss_O, "ct_R": self.x["ct_R"], "ct_O": ct_O,
                                    "tag_O": tO, "tag_R": tag_R(tk, xid), "th": self.x["th"], "xid": xid} \
                if self.tap else None
            if not ct_eq(tag_O(tk, xid), tO):
                self.x = None
                self.state = "Idle"
                self.trigger_pending = True      # §8.4/§8.6 (draft 21): the trigger stays pending
                return [], "wrong-tag"
            self.store.previous = self.store.current
            self.store.current = (pk, pkid)
            self.key_made_at = now
            self.age_fired = False
            self.restarted = False
            body3 = xid + tag_R(tk, xid)
            self.kept_pk3 = (xid, body3)
            self.x = None
            self.state = "Done"
            self.committed_on = sess
            return [(sess, PK3, body3)], None
        if ctype == PK_ACK:
            if self.state == "Done" and self.kept_pk3 is not None and body == self.kept_pk3[0]:
                self.kept_pk3 = None
                self.state = "Idle"
                return [], None
            return [], "dropped"
        return [], "dropped"   # PK1 (sent by O: N30), PK3, anything else

    def _replaced(self, sess):
        """Draft 78, R's row: in AwaitPK2, `sess` (normal or control-only, just Established) is now the session the rule
        picks, and the exchange runs in another."""
        return self.state == "AwaitPK2" and sess.kind in ("normal", "control-only") and self.x["sess"] is not sess \
            and self._exchange_session() is sess

    def _pk3_again_on(self, sess):
        """Draft 78/79: a PK3 sent again for a PK2 that came on `sess` goes on the session the rule picks; with only
        restricted sessions, on `sess` (draft 79)."""
        return caused_on(self.ctx.sessions(), sess)

    def _pk2_matches(self, sess, xid):
        """§8.4 (AwaitPK2): a PK2 with this exchange's xid, in the session its PK1 went out in (§8.2); anything else is
        dropped."""
        return self.state == "AwaitPK2" and xid == self.x["xid"] and sess is self.x["sess"]

    def handshake_completed(self, sess, used_pkid, now):
        """A session with O became Established; used_pkid is the key its handshake used."""
        out = []
        if self._replaced(sess):
            # K5P draft 78, R's row: the session the exchange runs in is no longer the one the rule picks (a newer
            # normal or control-only session became Established): abandon it and start a new one (a new xid) on the
            # session the rule picks now. No PK1 is sent again on the older session.
            self.abandoned_for_newer = getattr(self, "abandoned_for_newer", []) + [(now, self.x["xid"])]
            self._abandon()
            out += self.trigger(now)
        if self.state == "Done":
            if self.store.previous is not None and used_pkid == self.store.previous[1] and self.kept_pk3:
                p = self._exchange_session()          # draft 78 (L542): on the session the rule picks
                if p is not None:
                    out.append((p, PK3, self.kept_pk3[1]))
            elif self.store.current is not None and used_pkid == self.store.current[1]:
                self.kept_pk3 = None
                self.state = "Idle"
        if self.store.current is not None and used_pkid == self.store.current[1]:
            self.store.previous = None   # erased after the first handshake with the new key
        if sess.kind == "restricted" and not any(counts(s) for s in self.ctx.sessions() if s is not sess):
            # §8.5: R sends PK1 as soon as a restricted session is Established and it has no other,
            # unless an exchange is under way (§8.4, draft 35); draft 50's row: an exchange in AwaitPK2 on a normal
            # session that no longer counts is abandoned, and a new one starts here
            first = self._start_session(sess)
            if self._stale_exchange():
                self._abandon()
                out += self._begin(first, now)
            elif not self.under_way():
                out += self._begin(first, now)
        elif self.trigger_pending and self.state != "AwaitPK2":
            out += self.trigger(now)
        return out


class Other:
    """O's machine (§8.4). `tap` as R's."""

    tap = True

    def __init__(self, ctx, store=None):
        self.ctx = ctx
        self.store = store or PairKeyStore()
        self.state = "Idle"
        self.x = None
        self.last_committed_xid = None
        self.req_sent = set()      # sessions that already got a PK_REQ
        self.key_made_at = None
        self.restarted = False

    def process_restarted(self):
        """§8.4: this process restarted since the key was made (its age is not saved); read by the PK_REQ row."""
        self.restarted = True

    def named_key(self):
        return self.store.current

    def _answer_pk1(self, sess, body, now):
        xid, ct_R = body[:8], body[8:1096]
        ct_O, ss_O = KEM_encaps(self.ctx.peer.ekS, self.ctx.rand("pair_m_O", 32))
        ss_R = KEM_decaps(self.ctx.me.dkS, ct_R)
        pm, pk, tk, pkid = derive(sess.th, ss_R, ss_O, self.ctx.peer.peer_id, self.ctx.me.peer_id,
                                  self.ctx.peer.ekS, self.ctx.me.ekS, ct_R, ct_O)
        body2 = xid + ct_O + tag_O(tk, xid)
        self.store.pending = (pk, pkid)
        self.x = {"xid": xid, "pk2": body2, "tag_key": tk, "begin": now, "next": now + T_FIRST,
                  "T": T_FIRST, "sess": sess}
        self.last_derivation = {"pm": pm, "pair_key": pk, "tag_key": tk, "pair_key_id": pkid,
                                "ss_R": ss_R, "ss_O": ss_O, "ct_R": ct_R, "ct_O": ct_O} if self.tap else None
        self.state = "AwaitPK3"
        return [(sess, PK2, body2)]

    def _commit(self, now):
        self.store.previous = self.store.current
        self.store.current = self.store.pending
        self.store.pending = None
        self.last_committed_xid = self.x["xid"]
        self.key_made_at = now
        self.restarted = False
        self.x = None
        self.state = "Idle"

    def tick(self, now):
        out = []
        if self.state == "AwaitPK3":
            age = ms(now) - ms(self.x["begin"])
            if age >= ms(O_PENDING):
                self.store.pending = None
                self.x = None
                self.state = "Idle"
            elif age < ms(O_STOP) and ms(now) >= ms(self.x["next"]):
                # draft 78: in the session PK1 came in, while that is still the one the rule picks; else nothing
                if self._pk2_again_ok():
                    out.append((self.x["sess"], PK2, self.x["pk2"]))
                self.x["T"] = min(T_MAX, self.x["T"] * 2)
                self.x["next"] = now + self.x["T"]
        return out

    def on_frame(self, sess, ctype, body, now):
        # §8.4 (draft 19): O takes pair-key frames from one session only. A PK1 or PK3 on a
        # restricted session is ignored while a normal or control-only session with R exists
        # (draft 36: one that counts; a dead normal session doesn't).
        if ctype == PK1 and self._previous_drops_pk1(sess):
            # K5P draft 78, O's row: a PK1 on a previous session is dropped, counted, no state change, no answer (its
            # PK2 could only go there)
            self.previous_pk1_drops = getattr(self, "previous_pk1_drops", 0) + 1
            return [], "dropped: a previous session (counted: %d)" % self.previous_pk1_drops
        if ctype in (PK1, PK3) and sess.kind == "restricted" and any(counts(s) for s in self.ctx.sessions()):
            self.ignored = getattr(self, "ignored", 0) + 1
            return [], "ignored"
        if ctype == PK1:
            if len(body) != 8 + 1088:
                return [], "dropped"
            if self.state == "AwaitPK3" and body[:8] == self.x["xid"]:
                # draft 21: resend only in the session the first PK1 arrived in; elsewhere drop
                if sess is self.x["sess"]:
                    return [(sess, PK2, self.x["pk2"])], None
                return [], "dropped"
            if self.state == "AwaitPK3":
                self.store.pending = None
            return self._answer_pk1(sess, body, now), None
        if ctype == PK3:
            if len(body) != 40:
                return [], "dropped"
            xid, tR = body[:8], body[8:]
            if self.state == "AwaitPK3" and xid == self.x["xid"]:
                if not ct_eq(tag_R(self.x["tag_key"], xid), tR):
                    self.store.pending = None
                    self.x = None
                    self.state = "Idle"
                    return [], "wrong-tag"
                self._commit(now)
                return self._on_pick(sess, PK_ACK, xid), None
            if self.state == "AwaitPK3":
                # draft 21: a PK3 with another xid gets PK_REQ (once per session); the pending key is kept
                return self._req_once(sess)
            if self.state == "Idle" and xid == self.last_committed_xid:
                return self._on_pick(sess, PK_ACK, xid), None
            if self.state == "Idle":
                return self._req_once(sess)
            return [], "dropped"
        return [], "dropped"   # PK2, PK_REQ, PK_ACK at O

    def _pk2_again_ok(self):
        """Draft 79, O's T row: PK2 is sent again in the session PK1 came in until a newer normal or control-only session
        has become Established (and never once it is previous). A session DEAD_AFTER has judged dead, with no newer one,
        still carries it (V16, N43)."""
        s = self.x["sess"]
        if is_previous(s) or s.erased:
            # K5P draft 103 (§8.5): the session PK1 came in may be erased while O still resends (DEAD_AFTER's 15 s on a
            # restricted only-session); nothing goes on an erased session (§9.3), and O keeps its pending key (§8.4)
            return False
        order = getattr(s, "est_order", 0)
        return not any(o is not s and not o.erased and o.kind in ("normal", "control-only") and not is_previous(o)
                       and getattr(o, "est_order", 0) > order for o in self.ctx.sessions())

    def _previous_drops_pk1(self, sess):
        """Draft 78, O's row: a PK1 on a previous session is dropped."""
        return is_previous(sess)

    def _on_pick(self, sess, ctype, body):
        """Draft 78/79: a PK_ACK goes on the session the rule picks, whichever session the PK3 came on (`sess`); with only
        restricted sessions, on the one the PK3 came in (draft 79)."""
        p = caused_on(self.ctx.sessions(), sess)
        return [(p, ctype, body)] if p is not None else []

    def _req_once(self, sess):
        """A PK_REQ answering a PK3, once per session: the session it is sent on, the one the rule picks (draft 78); with
        only restricted sessions, the one the PK3 came in (draft 79)."""
        p = caused_on(self.ctx.sessions(), sess)
        if p is None or id(p) in self.req_sent:
            return [], "dropped"
        self.req_sent.add(id(p))
        return [(p, PK_REQ, b"")], None

    def next_deadline(self):
        if self.state != "AwaitPK3":
            return None
        cands = [self.x["begin"] + O_PENDING]
        if ms(self.x["next"]) < ms(self.x["begin"]) + ms(O_STOP):
            cands.append(self.x["next"])
        return min(cands)

    def conf_named_pending(self, sess, now):
        """§8.4: a CONF from R creates a session whose biscuit names the pending key."""
        if self.state == "AwaitPK3":
            self._commit(now)
            return [(sess, PK_ACK, self.last_committed_xid)]
        return []

    def handshake_completed(self, sess, used_pkid, now):
        """§8.4: O erases its previous key after the first handshake that completes with the new one."""
        if self.store.current is not None and used_pkid == self.store.current[1]:
            self.store.previous = None
        return []

    def established(self, sess, now):
        """Idle, session Established: PK_REQ if the key is old or we restarted (§8.4).
        The 5-second wait for a PK1 is the caller's (it calls `want_req` after 5 s)."""
        return []

    def kem_changed(self, now):
        """§8.2 (job 82): a static KEM key changed in the roster: the exchange under way (the pending key) is abandoned,
        without a §8.6 alarm; R's trigger starts the next."""
        if self.state == "AwaitPK3":
            self.store.pending = None
            self.x = None
            self.state = "Idle"
        return []

    def want_req(self, sess, now):
        """§8.4's row: Idle, a session Established, the CURRENT key 26 hours old or this process restarted since it was
        made, and no PK1 within 5 s: PK_REQ once per session (job 82: a machine with no key has no such row)."""
        if self.req_can_fire(sess, now):
            p = pick(self.ctx.sessions())          # draft 78: sent on the session the rule picks
            self.req_sent.add(id(p))
            return [(p, PK_REQ, b"")]
        return []

    def req_can_fire(self, sess, at):
        """K5P draft 70 (§8.4, §10): the row can fire at the session's 5 s mark `at`: O Idle, no PK_REQ on that session
        yet, and the current key 26 hours old at that instant or made before this process restarted. (No PK1 on the
        session: the watch is gone once one came.) Only then is the mark a timer."""
        p = pick(self.ctx.sessions())
        # draft 78: "once per session" is the session the PK_REQ is sent on, the one the rule picks
        if self.state != "Idle" or p is None or id(p) in self.req_sent or self.store.current is None:
            return False
        return self.key_made_at is None or ms(at) - ms(self.key_made_at) >= ms(AGE_O) or self.restarted
