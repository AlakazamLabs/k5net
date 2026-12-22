"""Two machines on a clock (spec §10, draft 22's clock rule).

- A vector starts at t = 0. A packet is delivered at the instant it is sent,
  unless it is lost or the path is down (a vector may also give the path a
  latency; only V12's crossing order does).
- Each machine is asked what is due at each of its own deadlines and at no
  other instant, so every timer fires exactly on time.
- At one instant a machine first takes the packets delivered to it, in the
  order they were sent, then its hand actions for that instant, and is then
  asked what is due. V1's initiator (machine A) goes first.
- The jitter byte of §9.1's back-off is 0x00.

The timers: §9.1 (INIT resends at 1 s and 3 s, the cookie request at 1 s,
give-up at 5 s, CONF resends 0.25 s doubling to 2 s, AwaitAck's 5 s, the
back-off 1 s doubling to 60 s, and the retries a DEAD_AFTER handshake gets
while its session is still dead); §5 (REKEY_AFTER, REJECT_AFTER,
KEEP_PREVIOUS, KEEPALIVE_AFTER on every session, DEAD_AFTER on the current
one); §8.4 (PK1 and PK2 resends, R's 30 s, O's 30 s and 630 s); and §8.5
(the restricted session's initiator handshakes at once after it commits).
"""

from collections import OrderedDict

from . import fixtures as F
from . import vectors as V
from . import pairkey as PKM
from . import scenarios as SC
from . import stated as ST
from .scenarios import Machine, hs_inputs, ex_inputs, CTYPE_NAMES, keys_view, sessions_view
from .handshake import Initiator, initiator_index
from .responder import Roster, RosterEntry, PairKeyStore
from .control import split, parse as parse_frame, Reassembler
from .mstime import ms, sec
from .keyupdate import PREV_KEY_SECONDS
from .wire import rep, Drop, Z8, T_INIT, T_RESP, T_CONF, T_DATA, T_COOKIE, T_COOKIE_REQ, T_FRAG
from .fragments import FragmentResponder, RespReassembly

REKEY_I, REKEY_R = 120.0, 135.0
REJECT_AFTER = 180.0
KEEP_PREVIOUS = 10.0
KEEPALIVE_AFTER = 10.0
DEAD_AFTER = 15.0
RESTRICTED_AFTER = 45.0             # §5 L410, §8.5 L577 (K5P draft 56)
INIT_RESENDS = (1.0, 3.0)
GIVE_UP = 5.0
KEY_EVERY = 120.0                  # §4.4, §4.6: a new bk and a new rk every 120 s; the one before stays 120 s more
CONF_FIRST, CONF_MAX = 0.25, 2.0
ACK_WAIT = 5.0
BACKOFF_FIRST, BACKOFF_MAX = 1.0, 60.0
# K5P draft 82 (§5), switches for the mutations of tests/test_n85.py only
DEAD_NEW_RUN = True         # a non-empty packet on a dead session after DEAD_AFTER's handshake is over begins a new run
DEAD_ONCE = True            # False: a completion that leaves the dead session current re-arms DEAD_AFTER (the loop)
REKEY_RETRY = True          # REKEY_AFTER's handshake is tried again under the back-off after a give-up
OWED_AT_RESET = True        # draft 83 (N86): an owed DEAD_AFTER attempt goes the instant the back-off is reset
AGE_FROM_KEYS = True        # draft 84: a session's age counts from its keys (False: from Established, a mutation)
REKEY_JOIN_AS_HUB = True    # draft 89 (CQ-88-1): a join session renews at REKEY_AFTER as a hub session (False: a mutation)
# K5P draft 94 (§5), switches for the mutations of tests/test_k94.py only
KEEP_WAITS = True           # a peer's session replaced by this machine's own waits for the peer's use of a newer one
HUB_DEAD_QUIET = True       # DEAD_AFTER at a hub starts no handshake toward a machine that is not a hub
# K5P draft 103 (§5 DEAD_AFTER, §8.5), switches for the mutations of tests/test_k103.py only
RESTRICTED_DEAD = True      # a restricted only-session is erased 15 s after the first unanswered non-empty packet sent
RUN_DROPPED = True          # a run under way is dropped when a normal or control-only session counts again


def age0(s):
    """K5P draft 84 (§5, after the timer table): the instant a session's age, which REKEY_AFTER and REJECT_AFTER read,
    counts from at this end: the instant this end derived its keys (at the initiator the RESP it took, §4.3; at the
    responder the CONF that made it, §4.5, which is when it became Established there). None before it is Established."""
    est = getattr(s, "established_at", None)
    if est is None:
        return None
    k = getattr(s, "keys_at", None)
    return k if AGE_FROM_KEYS and k is not None else est
BACKOFF_NO_SESSION = 8.0           # §9.1 (draft 39): with no session at all the doubling stops here
COOKIE_LIFE = 120.0                # §4.6: a cookie younger than 120 s goes in mac2
SMALL_LIFE = 600.0                 # §4.8: the small_path mark is cleared after 10 minutes
IMMEDIATE_RESENDS = 4              # §4.6: at most 4 immediate resends with mac2 per handshake


def jittered(w_ms, b):
    """§9.1 (K5P draft 67): a back-off wait of w milliseconds plus floor(w * b / 1020) ms, b the random byte: nothing
    for 0x00, exactly a quarter of the wait for 0xFF. §10 fixes the byte at 0x00 for the vectors."""
    return w_ms + (w_ms * b) // 1020


def fmt_addr(addr):
    a, port = addr
    return ("%d.%d.%d.%d:%d" % (tuple(a[12:]) + (port,))) if a[:12] == bytes(10) + b"\xff\xff" else "%s:%d" % (a.hex(), port)


class TMachine(Machine):
    """A Machine whose timers run. Every send goes through _seal or _emit so the
    §5 timers see it; every firing is logged."""

    def __init__(self, *a, sim=None, **kw):
        super().__init__(*a, **kw)
        self.sim = sim
        self.backoff = BACKOFF_FIRST
        self.retry = None              # (time, session) of a DEAD_AFTER retry
        self.not_before = None         # §9.1: the next attempt waits until then (the back-off)
        self.hand_handshakes = 0       # §9.1 (draft 40): handshakes asked for by hand, for the status
        self.want = False              # §9.1 (draft 41): a standing want (something to send, no session)
        self.fired = []                # (t, what) every timer firing
        # §4.6 and §4.8, per responder ADDRESS: the cookie (with its receipt time) and the small_path mark
        self.cookies = {}              # address -> (cookie, received at)
        self.small = {}                # address -> when the mark was set
        self.fr = None                 # the responder's side of §4.8 (made at the first fragment)
        # §8.5 (draft 56): when this machine's last normal or control-only session with the peer was erased or stopped
        # counting; with the established instant of a restricted session, RESTRICTED_AFTER runs from the later of the two
        self.counting_lost_at = None
        self._counted = False
        # §4.4, §4.6 (job 86): when the responder next makes a new bk and rk; every 120 s from its start
        self.keys_due = KEY_EVERY
        self.key_rotations = []        # the instants each was made at (and the time it was due)
        self.no_session_drops = []     # (t, index) of each transport packet for an index with no session (counted)
        # K5P draft 98 (§2): the roster epoch the peer's last handshake payload showed (None: never heard), and the key
        # each handshake this machine began was made with
        self.peer_epoch = None
        self.hs_keys = []              # [t, handshake, "current" or "previous", why]

    # ---------------------------------------------------------------- inputs

    def _rand(self, label, n):
        if label in ("xid", "pair_m_R"):
            k = self.sim.ex_for_new(self)
            return ex_inputs(k)["xid" if label == "xid" else "m_R"]
        if label == "pair_m_O":
            return ex_inputs(self.sim.ex_by_xid[self._answering_xid])["m_O"]
        if label == "cookie_nonce":
            return F.cookie_nonce      # K5P §10's fixed input
        if label == "jitter":
            return b"\x00"             # K5P §10: the jitter byte of §9.1's back-off
        if label in ("index_r", "e_r", "kem_m"):
            inp = hs_inputs(self.sim.hs_by_index[self._answering_index])
            return inp[{"index_r": "index_r", "e_r": "e_r", "kem_m": "m"}[label]]
        return self._r(label, n)

    def fire(self, now, what):
        self.fired.append((now, what))
        self.log("t=%g" % now, "timer: " + what)

    # ---------------------------------------------------------------- sending

    def _expired(self, sess, now):
        """The authors' ruling (K5P draft 40): from the instant a session's age reaches
        REJECT_AFTER nothing is sent or accepted on it, before the timer pass erases it."""
        est = age0(sess)
        return est is not None and ms(now) >= ms(est) + ms(REJECT_AFTER)

    def _keep_limit(self, sess):
        """§5 KEEP_PREVIOUS: the instant a previous session's limit is reached, or None (no limit now). 10 s after the
        later of its last authenticated packet and the moment it became previous. K5P draft 94: a session the peer
        initiated, replaced as current by one this machine initiated, has no limit until a non-empty packet has
        authenticated on a normal session newer than it; from then, 10 s after the latest of that packet, its own last
        packet and its becoming previous."""
        if sess not in self.previous:
            return None
        last = max(sess.last_rx, sess.prev_at if sess.prev_at is not None else sess.last_rx)
        if getattr(sess, "waits", False):
            if sess.seen_newer is None:
                return None
            last = max(last, sess.seen_newer)
        return last + KEEP_PREVIOUS

    def _past_keep(self, sess, now):
        """§5 KEEP_PREVIOUS (K5P draft 68): a previous session's limit holds from its instant, whether or not the timer
        that erases it has run."""
        lim = self._keep_limit(sess)
        return lim is not None and ms(now) >= ms(lim)

    def _seen_newer(self, sess, kind, now):
        """K5P draft 94 (§5 KEEP_PREVIOUS): a non-empty packet (data or a control frame; not a handshake's own message,
        an empty packet or a path probe) that authenticated on a normal session begins the 10 s of every waiting
        previous session older than it, by the order in which this machine established them."""
        if kind not in ("ip", "control") or sess.kind != "normal":
            return
        for p in self.previous:
            if getattr(p, "waits", False) and p.seen_newer is None and not p.erased \
                    and getattr(p, "est_order", 0) < getattr(sess, "est_order", 0):
                if not self.newer_counts(p, now):
                    self.log("t=%g" % now, "a non-empty packet on the newer session %s: it does not count for %s, %g s "
                                           "after that one became Established here (draft 100: 5 s or more)"
                             % (sess.local_index.hex(), p.local_index.hex(), now - p.established_at))
                    continue
                p.seen_newer = now
                self.log("t=%g" % now, "the peer used a newer session (%s): the 10 s of %s begin (draft 94)"
                         % (sess.local_index.hex(), p.local_index.hex()))

    def newer_counts(self, p, now):
        """K5P draft 100 (§5 KEEP_PREVIOUS): a non-empty packet on a newer session counts for the waiting session p only
        if it authenticates 5 s or more after p became Established at this machine (AwaitAck's 5 s, §9.1)."""
        return ms(now) - ms(p.established_at) >= 5000

    def _seal(self, sess, pt, now, desc):
        if self._expired(sess, now):
            self.log("t=%g" % now, "%s not sent: session %s is at REJECT_AFTER" % (desc, sess.local_index.hex()))
            return []
        if self._past_keep(sess, now):
            self.log("t=%g" % now, "%s not sent: session %s is past KEEP_PREVIOUS (draft 68)" % (desc, sess.local_index.hex()))
            return []
        try:
            pkt = sess.seal(pt, lane=0, now=now)
        except Drop as d:
            if d.step != "7/sender":
                raise
            # §7 (job 82): a sender that would reach phase 250 starts a new handshake instead; nothing is sent there
            self.fire(now, "phase 250 on %s: a new handshake instead; %s not sent" % (sess.local_index.hex(), desc))
            return self.start_hs(now, "phase 250") if self.hs is None else []
        sess.ka_from = None
        if pt and getattr(sess, "dead_from", None) is None:
            sess.dead_from = now
        if pt and sess.kind == "restricted" and getattr(sess, "r_run", None) is None and not self.counts_any():
            # K5P draft 103 (§8.5, §5 DEAD_AFTER): on a restricted session that is the machine's only session with the
            # peer, the 15 s run from the first non-empty packet sent since a packet last authenticated on it; none
            # begins while a normal or control-only session with the peer counts
            sess.r_run = now
        elif DEAD_NEW_RUN and pt and getattr(sess, "dead_fired", False) and getattr(sess, "dead_over", False) \
                and getattr(sess, "dead_run", None) is None:
            # K5P draft 82 (§5): DEAD_AFTER's handshake gave a normal or control-only session, so its run is over; a
            # non-empty packet sent on the still-dead session after that begins a new run: 15 s from this packet
            sess.dead_run = now
        out = [(desc, pkt)]
        # §5 REKEY_AFTER: the session's initiator (the responder at 135 s) starts a new
        # handshake when it next has something to send.
        if self._rekeyable(sess) and self.hs is None and not self._renews_as_hub(sess) \
                and self._backoff_allows(now):
            age = now - age0(sess)
            if age >= (REKEY_I if sess.role == "i" else REKEY_R):
                self.fire(now, "REKEY_AFTER on %s" % sess.local_index.hex())
                out += self.start_hs(now, "rekey")
        return out

    def _send(self, frames, now):
        out = []
        for sess, ctype, body in frames:
            if self._member_door(sess) and not SC.door_member_sends(ctype, body):
                # K5P draft 72 (§2): the member's end of the door sends only what the hub's end takes, and GET_ENTRIES
                self.door_send_refusals = getattr(self, "door_send_refusals", 0) + 1
                self.log("t=%g" % now, "refused to send 0x%02x on %s: the member's end of the door does not send it "
                         "(counted: %d)" % (ctype, sess.local_index.hex(), self.door_send_refusals))
                continue
            n = self.msg_no.get(sess.local_index, 0)
            self.msg_no[sess.local_index] = n + 1
            self.log("t=%g" % now, "sent %s on the %s session %s" % (CTYPE_NAMES.get(ctype), sess.kind, sess.local_index.hex()))
            out += self._seal(sess, split(ctype, n, body)[0], now, CTYPE_NAMES.get(ctype, "0x%02x" % ctype))
        return out

    def own_admit(self):
        """This machine's own answer for its peer (the roster it holds), as the responder reads it."""
        e = self.resp.roster.entries.get(self.peer.peer_id)
        if e is None or e.status == "suspended":
            return None
        return self.resp.roster.admit(self.peer.peer_id, self.resp.is_hub)

    def _rekeyable(self, sess):
        """§5 (draft 23): REKEY_AFTER applies to the current session, a control-only
        session and a joiner's join session, and to no other. §4.9 (job 82): the hub never initiates on a join session."""
        if sess.kind == "join":
            return self._joiners_newest(sess)
        return sess is self.current or sess.kind == "control-only"

    def _renews_as_hub(self, sess):
        """§5's REKEY_AFTER row: a session with a hub is renewed as soon as REKEY_AFTER has passed, without waiting for
        something to send. K5P draft 89 (L425; CQ-88-1): a joiner's join session is a session with a hub from its first
        one; the joiner knows its peer is the hub from its join line, before it holds the hub's record."""
        if REKEY_JOIN_AS_HUB and sess.kind == "join" and getattr(self, "join_code", None):
            return True
        return getattr(sess, "peer_is_hub", False)

    def _joiners_newest(self, sess):
        """K5P draft 64 (§4.9, §5): REKEY_AFTER and DEAD_AFTER are for the joiner's newest join session only, and for
        none once a J_DONE has been delivered; the hub never initiates on a join session."""
        return getattr(sess, "role", None) == "i" and sess is self.join_session() and not self.join_done_delivered()

    def _draw_index_i(self, k):
        """An INIT's sender_index (§4): §10's draw for handshake k, then the machine's further draws (`index_draws`),
        the first unused among at most 33. Returns (the index or None, the first draw)."""
        first = self._hs_inputs(k)["index_i"]
        return initiator_index([first] + list(getattr(self, "index_draws", [])), self.indexes_in_use()), first

    def _hs_inputs(self, k):
        """An INIT's random inputs (e_i, the ephemeral ML-KEM seed, sender_index): §10's pattern for handshake k. The
        interop peer (interop/peer_ref.py) takes them from the driver instead."""
        return hs_inputs(k)

    def _acked_again(self, now):
        """§4.5 step 5 (job 82): an ACK sent again is the same bytes and changes nothing: it is not something sent for
        KEEPALIVE_AFTER or DEAD_AFTER."""

    def _abandons(self, sess):
        """§5 (job 82): this machine's own handshake is abandoned only in AwaitResp, on a CONF that created a NORMAL
        session, when this machine's peer_id is greater."""
        return self.hs is not None and self.hs.state == "AwaitResp" and sess.kind == "normal" \
            and self.me.peer_id > self.peer.peer_id

    def _cookie_request_due(self, hs, which):
        """§9.1 (job 82): on a path not marked small, the 1 s resend goes with a cookie request when no cookie younger
        than 120 s is held."""
        return ms(which) - ms(hs.started) == 1000 and hs.cookie is None

    def status(self):
        """§9.1 (draft 40) and §4.6 (job 82): what this machine's status shows of K5P here."""
        out = OrderedDict([("handshakes asked for by hand", self.hand_handshakes)] + list(self.resp.status().items()))
        if self.offered_suite() is None:
            out["no suite in common"] = self.no_suite_line()     # §4.1 (draft 88): it names the peer
        return out

    # ---------------------------------------------------------------- handshakes (§9.1)

    def start_hs(self, now, reason, dead_sess=None):
        if self.hs is not None:
            return []
        if getattr(self, "self_removed", False) and not getattr(self, "join_code", None) and self.starts_none_removed():
            # control draft 139 (§6.3 rule 6): a machine not in the roster it holds starts no handshake but a join's
            self.log("t=%g" % now, "no handshake (%s): this machine is not in the roster it holds (control §6.3 rule 6, "
                                   "draft 139)" % reason)
            return []
        if self.suspended_from_member():
            # K5P draft 75 (§2): no handshake with a member that is not a hub while the suspension is in force here
            self.log("t=%g" % now, "no handshake (%s): a suspension is in force at this machine and the peer is not a "
                                   "hub (§2, draft 75)" % reason)
            return []
        if getattr(self, "join_code", None) and self.join_done_delivered():
            # §4.9 (draft 64): a joiner delivered a J_DONE starts no join handshake again, for any cause
            self.log("t=%g" % now, "no join handshake (%s): a J_DONE has been delivered (§4.9)" % reason)
            return []
        suite = self.offered_suite()
        if suite is None:
            # §4.1 (draft 88): no INIT, no cookie request, no handshake, whatever it has to send, until one of the two
            # records changes; its status names the peer
            self.log("t=%g" % now, "no handshake (%s): %s" % (reason, self.no_suite_line()))
            return []
        k = self.sim.hs_for_new(self)
        # §4 (K5P drafts 65, 66): the sender_index is drawn again until it is unused locally, before the INIT is built;
        # a clash never makes the machine give up or put the attempt off. After 32 further draws all in use it stops:
        # no attempt (a standing want stays), counted, with an alarm that the source of randomness is broken
        idx, first = self._draw_index_i(k)
        if idx is None:
            self.source_broken("33 INIT sender_index draws all in use")
            self.log("t=%g" % now, "no handshake (%s): 33 sender_index draws all in use; the source of randomness is "
                     "broken (§4); counted, alarm" % reason)
            return []
        if idx != first:
            self.log("t=%g" % now, "sender_index %s is in use: drawn again, %s (§4)" % (first.hex(), idx.hex()))
        inp = self._hs_inputs(k)
        me = self.initiating_key(now)
        named = self.pk.named_key()
        pkid, pk = (named[1], named[0]) if named else (Z8, None)
        join = getattr(self, "join_code", None)     # job 82: a joiner's handshakes are join handshakes (§4.9)
        if join:
            pkid, pk = Z8, None
        self.hs = Initiator(suite=suite, network_id=F.network_id, me=me,
                            S_r=self.peer.S, e_i=inp["e_i"], kem_seed=inp["kem_seed"], sender_index=idx,
                            roster_epoch=self.resp.roster_epoch, roster_head=F.roster_head, lanes_offered=2,
                            pair_key_id=pkid, pair_key=pk, dest="peer", join_code=join)
        hs = self.hs
        hs.k, hs.reason, hs.dead_sess, hs.started = k, reason, dead_sess, now
        hs.me_used = me
        prev = getattr(self.resp, "me_prev", None)
        if prev is not None and me is prev:
            hs.old_key_until = self.resp.me_prev_until     # §2: begun with its previous static key, which ends then
        if prev is not None:
            self.hs_keys.append([now, k, "previous" if me is prev else "current", reason])
        if reason.startswith("by hand"):
            self.hand_handshakes += 1             # §9.1 (draft 40): counted in the machine's status
        hs.resend_at = [now + d for d in INIT_RESENDS]
        hs.give_up = now + GIVE_UP
        hs.cookie = self.cookie_for(self.peer_addr, now)
        hs.frag_sent, hs.immediate = False, 0
        if self.is_small(self.peer_addr, now):
            # §9.1's Idle row on a path marked small: fragments under a held cookie, or a cookie request alone
            out = self._small_send(hs, "start")
            self.log("t=%g" % now, "handshake %d (%s) on a path marked small, names %s: %s"
                     % (k, reason, pkid.hex(), "a cookie request and nothing else" if hs.cookie is None
                        else "the INIT as fragments under the cookie received at t=%g" % self.cookies[self.peer_addr][1]))
            return out
        self.log("t=%g" % now, "INIT (handshake %d, %s), names %s" % (k, reason, pkid.hex()))
        return [("INIT (handshake %d)" % k, hs.init_packet(hs.cookie))]

    # ---------------------------------------------------------------- cookies and small paths (§4.6, §4.8)

    def starts_none_removed(self):
        """Control draft 139: a removed machine starts no handshake but a join's."""
        return True

    def initiating_key(self, now):
        """K5P §2 (draft 98), control §3.4: the static key a handshake this machine begins is made with. A machine
        with no previous key has one."""
        if getattr(self.resp, "me_prev", None) is None:
            return self.me
        return self.resp.initiating_identity(self.peer.peer_id, now, self.peer_epoch)

    def new_key_now(self, sess, hs, now):
        """K5P §2 (draft 98): a session this machine initiated with its previous key has become Established, and the
        RESP showed the peer at or above the entry's epoch: a handshake with the new key at once, not held by §9.1's
        back-off. Only for a handshake this machine began."""
        entry = getattr(self.resp, "rotation_entry_epoch", None)
        if getattr(hs, "old_key_until", None) is None or entry is None or self.peer_epoch is None \
                or self.peer_epoch < entry or self.hs is not None:
            return []
        self.log("t=%g" % now, "its session %s, made with its previous static key, is Established and the RESP showed "
                               "epoch %d: a handshake with its new key at once (§2, draft 98)"
                 % (sess.local_index.hex(), self.peer_epoch))
        return self.start_hs(now, "§2 (draft 98): the peer has the entry; its session was made with the previous key")

    def submit_own_rotation(self, new_ident, entry_epoch, now):
        """Control §3.4, K5P §2: it submits a rotation; from then it answers an INIT addressed to the new S too."""
        self.resp.submit_rotation(new_ident, entry_epoch=entry_epoch)
        self.log("t=%g" % now, "submits a rotation of its static keys (entry at epoch %d); not applied" % entry_epoch)
        return []

    def withdraw_own_rotation(self, now):
        """Control §3.4, K5P §4.5 step 4 (draft 101): the rotation this machine submitted is withdrawn; its key is in no
        entry. A session answered under it is one in which no exchange runs, for good, and so is one whose CONF comes
        after the withdrawal; nothing an entry brings later opens it (K5P draft 108's N100 (k))."""
        self.resp.withdraw_rotation()
        self.log("t=%g" % now, "withdraws the rotation of its static keys it submitted: a session answered under that key "
                               "runs no exchange, for good (§4.5 step 4, draft 101)")
        return []

    def apply_own_rotation(self, new_ident, entry_epoch, now):
        """Control §3.4, K5P §2: this machine applies the entry that rotates its own static keys (submitted now, unless it
        was before). It keeps the old ones for 86,400 s; its sessions with the peer, made with the key that is now its
        previous one, are sessions made with a previous static key, except one it answered under the submitted key
        (draft 101: from the apply, one made with current keys); the change is a pair-key trigger (§8.2)."""
        if self.resp.me_pending is None:
            self.resp.submit_rotation(new_ident, entry_epoch=entry_epoch)
        answered = [x for x in self.live() if getattr(x, "submitted_key", None) == "until the apply"]
        self.resp.apply_rotation(now)
        self.me = self.pk.ctx.me = new_ident
        self.resp.roster_epoch = entry_epoch
        self._mark_old_key(self.resp.me_prev_until, now, "its own", keep=answered)
        for x in answered:
            self.log("t=%g" % now, "session %s, answered under the key it submitted, is one made with current keys from "
                                   "this apply (draft 101)" % x.local_index.hex())
        out = self._send(self.pk.kem_changed(now), now)
        return out + self.apply_starts(now, own=True)

    def apply_starts(self, now, own):
        """K5P §2 (draft 101), 'What an apply starts': a pair in the middle of a first contact does not wait. At an apply
        of the peer's keys: a handshake at once if this machine holds a restricted session with the peer and no normal
        or control-only session that counts. At its own apply, the rotated machine: toward a peer whose last payload
        showed the entry's epoch or above, with a restricted session made with what is now a previous key, none made
        with its current keys, and no normal or control-only session that counts. Not held by §9.1's back-off."""
        live = [x for x in self.live() if not x.erased]
        if self.hs is not None or any(PKM.counts(x) for x in live if x.kind in ("normal", "control-only")):
            return []
        restricted = [x for x in live if x.kind == "restricted"]
        if own:
            entry = self.resp.rotation_entry_epoch
            old = [x for x in restricted if getattr(x, "old_key_until", None) is not None]
            cur = [x for x in restricted if getattr(x, "old_key_until", None) is None
                   and getattr(x, "submitted_key", None) is None]
            if not (old and not cur and self.peer_epoch is not None and entry is not None and self.peer_epoch >= entry):
                return []
        elif not restricted:
            return []
        if not self.apply_starts_rule():
            return []
        self.log("t=%g" % now, "the apply: a restricted session and no normal one that counts: a handshake at once "
                               "(§2, draft 101)")
        return self.start_hs(now, "§2 (draft 101): the apply, in the middle of a first contact")

    def apply_starts_rule(self):
        """K5P draft 101 (§2): the apply starts a handshake for a pair in the middle of a first contact."""
        return True

    def apply_peer_rotation(self, new_ident, entry_epoch, now):
        """This machine applies the entry that rotates the peer's static keys: it accepts the old S_i for 86,400 s;
        its sessions with the peer are sessions made with a previous static key (the peer's)."""
        pid = self.peer.peer_id
        self.resp.roster.rotate(pid, new_ident, now)
        self.peer = self.pk.ctx.peer = new_ident
        self.resp.roster_epoch = entry_epoch
        until = self.resp.roster.entries[pid].prev_until
        self._mark_old_key(until, now, "the peer's")
        hs, out = self.hs, []
        if hs is not None and hs.state == "AwaitResp" and self.gives_up_on_key_change():
            # §9.1 (draft 101): a handshake without its RESP is given up: no back-off, no give-up counted; its RESP is
            # dropped as one for no handshake. A standing want is tried again at once, with the new key
            self.hs = None
            hs.state = "Abandoned"
            self.keys_gave_up = getattr(self, "keys_gave_up", []) + [(now, hs.k)]
            self.log("t=%g" % now, "the peer's static keys changed: handshake %d, without its RESP, is given up (§9.1, "
                                   "draft 101; no back-off)" % hs.k)
            if self.want and not self._any_session():
                out += self.start_hs(now, "§9.1 (draft 101): the standing want, with the peer's new key")
        elif hs is not None and hs.state == "AwaitAck":
            hs.conf_out_at_apply, hs.peer_prev_until = True, until      # §9.1: finish it; its session: a previous key
        out = self._send(self.pk.kem_changed(now), now) + out
        return out + self.apply_starts(now, own=False)

    # ---------------------------------------------------------------- K5P drafts 105 and 106 (§8.2, §8.4), control §3.4
    def open_behind(self, now):
        """K5P draft 105 (§8.4): in the step that brings this machine level with the peer, a session it was behind in is
        one in which an exchange runs: R's pending trigger starts there, where the rule picks it. (A PK1 the peer sends
        again is answered, the test being read at the moment.)"""
        if self.role == "R" and self.pk.trigger_pending and self.pk.state != "AwaitPK2":
            frames = self.pk.trigger(now)
            if frames:
                self.log("t=%g" % now, "level with the peer on the roster: R's pending trigger starts (draft 105)")
            return self._send(frames, now)
        return []

    def apply_entry(self, epoch, now):
        """This machine applies an entry at `epoch` that touches neither machine of the pair: its payloads show it from
        now, and a session it was behind in may open (§8.4, draft 105)."""
        self.resp.roster_epoch = epoch
        self.log("t=%g" % now, "applies an entry at roster epoch %d" % epoch)
        return self.open_behind(now)

    def _new_pair(self, me, peer, now):
        """K5P §8.2 (draft 105): the roles are read from the two peer_ids as this machine's roster has them; a device-key
        replacement makes another pair, with its own roles and no pair key."""
        self.me, self.peer = me, peer
        self.store = PairKeyStore()
        self.role = "R" if me.peer_id < peer.peer_id else "O"
        self.resp.pair_keys = {peer.peer_id: self.store}
        ctx = V.Ctx(me, peer, None, self._rand)
        ctx.sessions = self.live
        ctx.behind = self.behind_on
        self.pk = (PKM.Refresher if self.role == "R" else PKM.Other)(ctx, self.store)

    def _erase_all(self, now, why):
        for s in sorted(self.live(), key=lambda x: x.local_index):
            s.erased = True
            self.log("t=%g" % now, "erased the %s session %s: %s" % (s.kind, s.local_index.hex(), why))
        self.current, self.previous = None, []
        self.slot = {k: None for k in self.slot}
        self.join_current = None
        if self.hs is not None:
            self.log("t=%g" % now, "erased its handshake %d: %s" % (self.hs.k, why))
            self.hs = None
        self.retry = None

    def apply_peer_replacement(self, new_peer, epoch, now):
        """Control §3.4, §2.4 and K5P §8.2 (draft 105): this machine applies the entry that replaces the peer's device key.
        The peer's old peer_id leaves its roster, so every session with it, and the pair key, are erased in this step;
        the peer is held under its new peer_id, with the same static keys: another pair, no pair key, its roles read
        from the new peer_ids. Its payloads show `epoch` from now."""
        self._erase_all(now, "the entry takes the peer's old peer_id out of the roster (control §2.4, §3.4)")
        ro = Roster()
        for e in self.resp.roster.entries.values():
            if e.peer_id != self.peer.peer_id:
                ro.add(e)
        old = self.resp.roster.entries[self.peer.peer_id]
        ro.add(RosterEntry(new_peer, kind=old.kind))
        self.resp.roster = ro
        self._new_pair(self.me, new_peer, now)
        self.backoff, self.not_before = BACKOFF_FIRST, None     # another pair: none of the old pair's §9.1 state
        self.resp.roster_epoch = epoch
        self.log("t=%g" % now, "applies the entry at roster epoch %d: the peer's device key is replaced, its peer_id now "
                               "%s; the pair key with the old one erased; this machine is %s" % (epoch, new_peer.peer_id.hex(), self.role))
        return []

    def apply_own_replacement(self, new_me, epoch, now):
        """Control §3.4 and §2.4: this machine applies the entry that replaces its own device key: every session it holds
        is erased in this step, and from it it runs under its new peer_id, with the same static keys: another pair with
        each peer, no pair key (K5P §8.2, draft 105)."""
        self._erase_all(now, "the entry replaces this machine's own device key (control §2.4, §3.4)")
        ro = Roster()
        for e in self.resp.roster.entries.values():
            if e.peer_id != self.me.peer_id:
                ro.add(e)
        old = self.resp.roster.entries.get(self.me.peer_id)
        ro.add(RosterEntry(new_me, kind=old.kind if old is not None else "member"))
        self.resp.roster = ro
        self.resp.me = new_me
        self._new_pair(new_me, self.peer, now)
        self.backoff, self.not_before = BACKOFF_FIRST, None     # another pair: none of the old pair's §9.1 state
        self.resp.roster_epoch = epoch
        self.log("t=%g" % now, "applies the entry at roster epoch %d: its own device key is replaced, its peer_id now %s; "
                               "this machine is %s" % (epoch, new_me.peer_id.hex(), self.role))
        return []

    def gives_up_on_key_change(self):
        """K5P draft 101 (§9.1): AwaitResp, the peer's static keys change: give the handshake up."""
        return True

    def after_conf_at_apply(self, sess, hs, now):
        """K5P draft 101 (§2, §9.1): a handshake whose CONF was out at the apply goes on; its session is one made with a
        previous static key; if it is restricted and no normal or control-only session counts, a handshake at once."""
        if not getattr(hs, "conf_out_at_apply", False):
            return []
        if getattr(sess, "old_key_until", None) is None:
            sess.old_key_until = hs.peer_prev_until
        return self.apply_starts(now, own=False)

    def _mark_old_key(self, until, now, whose, keep=()):
        for s in self.live():
            if s in keep:
                continue
            if not s.erased and getattr(s, "old_key_until", None) is None:
                s.old_key_until = until
                self.log("t=%g" % now, "session %s was made with %s previous static key from now (until t=%g)"
                         % (s.local_index.hex(), whose, until))

    def cookie_for(self, addr, now):
        c = self.cookies.get(addr)
        return c[0] if c is not None and ms(now) - ms(c[1]) < ms(COOKIE_LIFE) else None

    def is_small(self, addr, now):
        at = self.small.get(addr)
        return at is not None and ms(now) - ms(at) < ms(SMALL_LIFE)

    def forget_cookie(self, addr, now, why):
        if self.cookies.pop(addr, None) is not None:
            self.log("t=%g" % now, "forgot the cookie for %s (%s, §4.6)" % (fmt_addr(addr), why))

    def _small_send(self, hs, event):
        out = hs.timer_send(event, small_path=True)
        if any(d.startswith("INIT fragment") for d, _p in out):
            hs.frag_sent = True
        return [("%s (handshake %d)" % (d, hs.k), p) for d, p in out]

    def restart_responder(self, now, new_rk, new_bk):
        """This machine restarts: a new process. Everything K5P holds in memory is new (§4.4: a restarted responder
        has a new bk, and biscuit_no starts at 1; §4.6: a new rk, the previous one gone; §9.2's whole memory:
        last_used, the budgets, the filter, the reassembly table; §6: keys and counters exist only in memory), and so
        is the pair-key machine's state; what is on disk stays (the pair key, §8). Every session is erased."""
        from .responder import Responder
        roster, keys = self.resp.roster, self.resp.pair_keys
        self._r = F.FixedRand({"bk": new_bk, "rk": new_rk})
        self.resp = Responder(me=self.me, network_id=F.network_id, roster=roster, rand=self._rand,
                              roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_max=2, pair_keys=keys,
                              suites=self.resp.suites)        # its own record's list is on disk, not in memory
        self.resp.also_in_use = self._index_held
        self.keys_due = now + KEY_EVERY          # §4.4, §4.6: the new process's keys, made anew 120 s from now
        ctx = V.Ctx(self.me, self.peer, None, self._rand)
        ctx.sessions = self.live
        ctx.behind = self.behind_on
        self.pk = (PKM.Refresher if self.role == "R" else PKM.Other)(ctx, self.store)
        self.pk.process_restarted()      # §8.4: the key's age is not saved; the first session after a restart refreshes
        for s in self.sessions.values():
            s.erased = True
        self.current, self.previous = None, []
        self.slot = {k: None for k in self.slot}
        self.hs, self.retry, self.fr = None, None, None
        self.log("t=%g" % now, "restarted: a new process (bk %s, rk %s, biscuit_no from 1); every session erased; the "
                 "pair key kept" % (new_bk.hex()[:8], new_rk.hex()[:8]))

    def initiate(self, k_ignored, now):
        return self.start_hs(now, "by hand")

    def _given_up(self, now, why):
        hs = self.hs
        self.hs = None
        if getattr(hs, "frag_sent", False):
            # §4.6, §9.1 (draft 48): a handshake whose INIT went as fragments is given up: forget that cookie
            self.forget_cookie(self.peer_addr, now, "handshake %d, whose INIT went as fragments, is given up" % hs.k)
        if self._any_session() or self.backoff <= BACKOFF_NO_SESSION:
            self.fire(now, "%s: handshake %d given up; back-off %g s" % (why, hs.k, self.backoff))
        else:
            self.fire(now, "%s: handshake %d given up; back-off %g s (the doubling is at %g s; no session, §9.1)"
                      % (why, hs.k, BACKOFF_NO_SESSION, self.backoff))
        self._back_off(now, hs)
        if getattr(self.resp, "me_prev", None) is not None and getattr(hs, "me_used", None) is not None:
            self.resp.gave_up(self.peer.peer_id, hs.me_used)    # §2 (draft 98): the next toward a peer behind: the other

    def _still_dead(self, s):
        """§9.1: the session DEAD_AFTER fired on still exists, is still the current one
        (§5: DEAD_AFTER is the current session's), and nothing has authenticated on it."""
        return s is not None and not s.erased and (s is self.current or s is self.join_session()) \
            and getattr(s, "dead_fired", False)

    def _rekey_due(self, s):
        """REKEY_AFTER for a hub session: at REKEY_I; after its handshake was given up, when the back-off allows (draft 82)."""
        due = age0(s) + REKEY_I
        again = getattr(s, "rekey_retry_at", None)
        return due if again is None else max(due, again)

    def _hub_toward_member(self):
        """K5P draft 94 (§5 DEAD_AFTER): this machine is a hub and its peer is not one, by the roster it holds."""
        e = self.resp.roster.entries.get(self.peer.peer_id)
        return bool(self.resp.is_hub) and not (e is not None and e.kind == "hub")

    def _dead_after_applies(self, s):
        """§5: DEAD_AFTER runs on the current session only. K5P draft 58, L539: a previous session is dead only if it fired
        while that session was current (the mark is kept across the change of slot) and nothing has authenticated since;
        otherwise it counts until KEEP_PREVIOUS erases it. K5P draft 64: and on the joiner's newest join session."""
        return s is self.current or (s.kind == "join" and self._joiners_newest(s))

    def _track_counting(self, now):
        """§8.5 (draft 56): note the moment the machine's last counting normal or control-only session stops counting."""
        c = self.counts_any()
        if self._counted and not c:
            self.counting_lost_at = now
        self._counted = c
        if c and RUN_DROPPED:
            # K5P draft 103 (§8.5): a run under way on a restricted session is dropped when a normal or control-only
            # session with the peer counts again; the next non-empty packet sent once none counts begins a new one
            for s in self.live():
                s.r_run = None

    def _restricted_deadline(self, s):
        """§8.5 L577 (draft 56): a restricted session that is this machine's only session with the peer (no normal or
        control-only session counts) is erased 45 s after the later of when it became Established here and when the
        last such session stopped counting. None while one counts (the 45 s are dropped, and start from nothing next
        time). Whether an exchange ran or committed on it makes no difference."""
        if s.kind != "restricted" or s.erased or getattr(s, "established_at", None) is None or self.counts_any():
            return None
        start = s.established_at
        if self.counting_lost_at is not None and self.counting_lost_at > start:
            start = self.counting_lost_at
        return start + RESTRICTED_AFTER

    def _restricted_run_deadline(self, s):
        """K5P draft 103 (§8.5 L609, §5 DEAD_AFTER L432): a restricted session that is this machine's only session with the
        peer is erased 15 s after the first non-empty packet sent on it since a packet last authenticated there. None
        while a normal or control-only session counts (the run is dropped then) or while no run is under way."""
        if not RESTRICTED_DEAD or s.kind != "restricted" or s.erased or getattr(s, "r_run", None) is None:
            return None
        if self.counts_any():
            return None
        return s.r_run + DEAD_AFTER

    def _restricted_erase(self, s, now, run=None):
        """§8.5 L577 (draft 56): RESTRICTED_AFTER erases the session at this end, and does nothing else: it starts no
        handshake (the next thing either machine has to send is a standing want, §9.1). Returns what it sends: nothing.
        K5P draft 103 (§8.5 L609): so does DEAD_AFTER's 15 s on a restricted only-session (run: the run's first packet);
        R's exchange in it is abandoned with its trigger pending, and O keeps its pending key (§8.4)."""
        s.erased = True
        for key in ("restricted-i", "restricted-r"):
            if self.slot.get(key) is s:
                self.slot[key] = None
        if run is None:
            self.fire(now, "RESTRICTED_AFTER: restricted session %s erased (the only session with the peer)" % s.local_index.hex())
        else:
            s.r_run = None
            self.fire(now, "DEAD_AFTER: restricted session %s erased (the only session with the peer; nothing answered "
                           "the packet sent at t=%g; draft 103)" % (s.local_index.hex(), run))
        self.pk_session_erased(s)
        self._session_erased(now)
        return []

    def _any_session(self):
        """§9.1 (draft 39): a session with the peer in any slot (erased ones don't count)."""
        return any(not s.erased for s in self.live())

    def _backoff_allows(self, now):
        """§9.1: after a give-up the next attempt waits (the handshake §8.5 asks for, and one
        given by hand, are not held)."""
        return self.not_before is None or ms(now) >= ms(self.not_before)

    def send_ip(self, now):
        """§10's IP packet given to the machine: sealed on the current session; with none, it is
        dropped and a handshake starts if the back-off allows and none is under way (§9.1's Idle row)."""
        s = self.current
        if self.suspended_from_member():
            # control draft 103 (§6.4, §7): the peer is gone at this machine while the notice against it is in force
            # here (admit no): the packet is dropped, and no want is left to start a handshake when the notice ends
            self.log("t=%g" % now, "IP packet dropped: the peer is gone while a notice against this machine is in force "
                                   "here (control §6.4)")
            return []
        if self.hub_ip_refused(s, now):
            return []                      # §6 (draft 75): no IP on any session with a hub, refused at the sender
        if s is not None and not s.erased and not self._expired(s, now):
            return self._seal(s, F.ip_packet, now, "IP packet")
        if (s is None or s.erased) and self._any_session():
            # §9.1: something to send to a peer with which a session exists (restricted or control-only: no data on it,
            # §6) is no standing want; the packet is dropped and nothing starts (K5P draft 56, N60)
            self.log("t=%g" % now, "IP packet dropped: no session for data; a session with the peer exists, so nothing "
                                   "starts (§9.1)")
            return []
        none = ("no usable session (%s is at REJECT_AFTER)" % s.local_index.hex()
                if s is not None and not s.erased else "no session")
        if not self.want:
            self.want = True               # §9.1 (draft 41): given once; the machine goes on trying by itself
            none += "; a standing want is set"
        if self.hs is not None:
            self.log("t=%g" % now, "IP packet dropped: %s; handshake %d is under way" % (none, self.hs.k))
            return []
        if not self._backoff_allows(now):
            self.log("t=%g" % now, "IP packet dropped: %s; the back-off holds the next attempt until t=%g"
                     % (none, self.not_before))
            return []
        self.log("t=%g" % now, "IP packet dropped: %s; a handshake starts" % none)
        return self.start_hs(now, "something to send, no session")

    def _session_erased(self, now):
        """§9.1 (draft 39): when the last session with the peer is erased, a running wait longer
        than 8 s is cut to 8 s from that instant."""
        if self._any_session() or self.not_before is None:
            return
        if ms(self.not_before) - ms(now) > ms(BACKOFF_NO_SESSION):
            self.log("t=%g" % now, "the last session is erased: the wait until t=%g is cut to t=%g"
                     % (self.not_before, now + BACKOFF_NO_SESSION))
            self.not_before = now + BACKOFF_NO_SESSION

    @staticmethod
    def _held(hs):
        """§9.1 (draft 40): the back-off holds every handshake the machine starts for its own
        reasons; §8.5's and one asked for by hand are not held, and change no count of give-ups."""
        return not (hs.reason == "§8.5" or hs.reason.startswith("by hand"))

    def _back_off(self, now, hs):
        wait = self.backoff
        b = self._rand("jitter", 1)[0]            # §9.1 (draft 67): the random byte of the 0-25 %
        if self._held(hs):
            self.backoff = min(BACKOFF_MAX, self.backoff * 2)
        if not self._any_session() and wait > BACKOFF_NO_SESSION:
            wait = BACKOFF_NO_SESSION             # §9.1 (draft 39); the count of give-ups is kept
        wait = sec(jittered(ms(wait), b))
        self.not_before = now + wait
        rs = getattr(hs, "rekey_sess", None)
        if REKEY_RETRY and rs is not None and not rs.erased and self._rekeyable(rs):
            # K5P draft 82 (§5): REKEY_AFTER's one handshake for a session is tried again under the back-off after a
            # give-up, as any is
            rs.rekey_fired, rs.rekey_retry_at = False, now + wait
        # §9.1 (draft 22): tried again while the session looks dead. A handshake started otherwise
        # (§8.5's, by hand) that ends while the current session is dead owes the attempt too (N49)
        s = hs.dead_sess if hs.dead_sess is not None else self.current
        if self._owes_dead_attempt(s):
            self.retry = (now + wait, s)
        return wait

    def _owes_dead_attempt(self, s):
        """§9.1 'Established | DEAD_AFTER' (K5P draft 85, CQ-82-1): while the run is not over (§5) any handshake that is
        given up, or completes restricted, while the current session is dead owes the next attempt. Once the run is over
        a give-up owes nothing for DEAD_AFTER, though the session is still current and still dead."""
        return self._still_dead(s) and not getattr(s, "dead_over", False)

    def _reset_backoff(self, now, why, log=False):
        if log and self.backoff != BACKOFF_FIRST:
            self.log("t=%g" % now, "back-off reset (%s)" % why)
        self.backoff = BACKOFF_FIRST
        self.not_before = None

    # ---------------------------------------------------------------- receiving

    def suspension_ended(self, now, head=None, still_member=True):
        """K5P draft 72 (§2), control draft 100 (§7 rule 3): a hub at which a suspension ends, the machine still being a
        member, sends its HEAD (naming the head whose entry ended it) on each door session with it, then erases them."""
        head = ST.state("the head the hub names in its last HEAD when the suspension ends (32 bytes)", rep(0x48, 32)) \
            if head is None else head
        out = []
        if still_member:
            for x in sorted(self.live(), key=lambda x: x.local_index):
                if x.kind == "control-only" and not getattr(x, "by_lease", True):
                    self.log("t=%g" % now, "the suspension ended: one last HEAD on the door %s (§2, draft 72)"
                             % x.local_index.hex())
                    out += self.last_head(x, head, now)
        return out + super().suspension_ended(now)

    def last_head(self, x, head, now):
        return self._send([(x, SC.HEAD, SC.head_body(head))], now)

    def member_suspension_ended(self, now):
        """K5P draft 69, §2; draft 74 (§2, §9.3): at the member, its suspension ends here: EVERY session it holds with
        the hub (the door's and any older one, of any kind) is erased, and it starts ONE handshake with that hub at
        once. K5P draft 75 (§2): with a member that is not a hub nothing is owed (its sessions and pair key went when
        the suspension came into force)."""
        self.self_suspended = False
        if not self.peer_is_a_hub():
            return []
        for x in sorted(self.live(), key=lambda x: x.local_index):
            self.erase_door(x, now)
        self.previous = [x for x in self.previous if not x.erased]
        return self.member_handshake(now)

    def member_handshake(self, now):
        return self.start_hs(now, "§2 (draft 69): the suspension ended")

    def count_no_session(self, now, idx):
        """§9.3, §4.9 (draft 67, N65): a transport packet for an index with no session is dropped and counted."""
        self.no_session_drops.append((now, idx))

    def rotate_keys(self, now):
        """§4.4 and §4.6 (job 86): every 120 s the responder makes a new bk (with its first_no, the biscuit counter
        then) and a new rk; the ones before stay valid 120 s more, and older ones are erased (Responder.new_bk and
        new_rk keep exactly one previous). K5P draft 70: a timer of §10's step (0) on the schedule from the start (key n
        at n x 120 s), before anything else at its instant; a machine not run at one makes every rotation due, in order,
        bk then rk."""
        while self.keys_due is not None and ms(now) >= ms(self.keys_due):
            self.resp.new_bk(self._rand("bk", 32))
            self.resp.new_rk(self._rand("rk", 32))
            self.key_rotations.append((now, self.keys_due))
            self.keys_due += KEY_EVERY

    def refused_while_suspended(self, pkt):
        """K5P draft 75 (§2): what a machine suspended here refuses from a member that is not a hub: an INIT. Sent as
        fragments, each fragment is taken as §4.8 says and the INIT the last one completes is dropped (`_init_gate`).
        Not a cookie request (N79): it names no principal (§4.7), so the machine
        cannot tell whom it is from, and answers it with a cookie reply as it answers any."""
        return pkt[0] == T_INIT

    def _init_gate(self, whole):
        if self.suspended_from_member():
            raise Drop("2/suspended", "a suspension is in force at this machine and the peer is not a hub (the INIT "
                                      "its fragments complete)")

    def receive(self, desc, pkt, now, src=None):
        self.housekeeping(now)
        t = pkt[0]
        if self.suspended_from_member() and self.refused_while_suspended(pkt):
            # K5P draft 75 (§2): it answers no handshake with a member that is not a hub while suspended here
            raise Drop("2/suspended", "a suspension is in force at this machine and the peer is not a hub")
        if t == T_INIT:
            self._answering_index = pkt[4:8]
        if t == T_COOKIE_REQ:
            out = self.resp.handle_cookie_request(pkt, src or self.peer_addr, now)
            self.log("t=%g" % now, "got a cookie request; sent a cookie reply")
            return [("cookie reply", p) for p, _d in out]
        if t == T_FRAG and pkt[2] == T_INIT:
            self._answering_index = pkt[4:8]
            if self.fr is None:
                self.fr = FragmentResponder(self.resp)
            self.fr.gate = self._init_gate
            out = self.fr.handle(pkt, src or self.peer_addr, now)
            if not out:
                self.log("t=%g" % now, "got an INIT fragment; kept")
                return []
            self.log("t=%g" % now, "got an INIT fragment; the INIT is joined and answered: %d RESP fragment(s)" % len(out))
            return [("RESP fragment %d/%d" % (i, len(out)), p) for i, (p, _d) in enumerate(out)]
        if t == T_FRAG and pkt[2] == T_RESP:
            if self.hs is None or self.hs.state != "AwaitResp":
                raise Drop("4.8/initiator", "no handshake in AwaitResp")
            if getattr(self.hs, "reasm", None) is None:
                self.hs.reasm = RespReassembly(self.hs)
            whole = self.hs.reasm.handle(pkt, now, process=False)
            if whole is None:
                self.log("t=%g" % now, "got a RESP fragment; kept")
                return []
            self.log("t=%g" % now, "got a RESP fragment; the RESP is joined")
            return self.receive("RESP (joined)", whole, now, src)
        if t == T_COOKIE:
            if self.hs is None:
                raise Drop("4.6/initiator", "no handshake")
            hs = self.hs
            which, c = hs.on_cookie_reply(pkt)
            self.cookies[self.peer_addr] = (c, now)
            hs.cookie = c
            if which == "init":
                # §4.6: resend the INIT with mac2 at once (at most 4 a handshake; the timers unchanged)
                if hs.immediate >= IMMEDIATE_RESENDS:
                    self.log("t=%g" % now, "got a cookie reply to the INIT; stored; no immediate resend (4 already)")
                    return []
                hs.immediate += 1
                self.log("t=%g" % now, "got a cookie reply to the INIT; stored; the INIT resent with mac2 at once")
                if self.is_small(self.peer_addr, now):
                    return self._small_send(hs, "start")
                return [("INIT with mac2 (handshake %d)" % hs.k, hs.init_packet(c))]
            # §9.1: a cookie reply answering the cookie request, and nothing has answered the whole INIT
            if not self.is_small(self.peer_addr, now):
                self.small[self.peer_addr] = now
                self.log("t=%g" % now, "got a cookie reply to the cookie request; stored; small_path set")
            else:
                self.log("t=%g" % now, "got a cookie reply to the cookie request; stored (the path is marked small already)")
            hs.frag_sent = True
            return [("%s (handshake %d)" % (d, hs.k), p) for d, p in hs.send_fragments(2)]
        if t == T_RESP:
            if self.hs is None or self.hs.state != "AwaitResp":
                raise Drop("4.3/2", "no handshake in AwaitResp")
            out = super().receive(desc, pkt, now, src)      # notes the RESP's source (draft 104, §8.6)
            hs = self.hs
            hs.conf_at = now
            hs.conf_iv = CONF_FIRST
            hs.conf_next = now + CONF_FIRST
            hs.ack_deadline = now + ACK_WAIT
            return out
        if t == T_DATA:
            idx = pkt[4:8]
            if self.hs is not None and self.hs.state == "AwaitAck" and idx == self.hs.sender_index:
                kind, pt = self.hs.on_session_packet(pkt, now)
                sess = self.hs.session
                sess.role = "i"
                sess.src = self.began_src(self.hs)          # K5P draft 104 (§8.6): the RESP's source
                self.note_shown(sess, self.hs)              # K5P draft 105 (§8.4): the epoch its RESP showed
                sess.init_named = self.hs.pair_key_id      # what this machine's INIT named (§8.4, draft 38)
                self._prime(sess)
                self.sessions[idx] = sess
                used = Z8 if sess.kind == "restricted" else self.hs.pair_key_id
                self.log("t=%g" % now, "got ACK; own %s session %s Established (handshake %d)" % (sess.kind, idx.hex(), self.hs.k))
                hs = self.hs
                self.hs_log.append(hs)
                self.hs = None
                p2 = getattr(hs, "payload2", None)
                if p2:
                    self.peer_epoch = int.from_bytes(p2[:8], "little")      # §2 (draft 98): the peer's last payload
                if getattr(hs, "old_key_until", None) is not None:
                    sess.old_key_until = hs.old_key_until              # made with this machine's previous static key
                if sess.kind != "restricted" and hs.dead_sess is not None:
                    # K5P draft 82 (§5): DEAD_AFTER's handshake is over when it gives a normal or control-only session
                    hs.dead_sess.dead_over = True
                    if not DEAD_ONCE:
                        hs.dead_sess.dead_fired, hs.dead_sess.dead_from = False, now      # a mutation only
                if sess.kind == "restricted":
                    # §9.1 (draft 36): a handshake that completes restricted counts as a give-up for the
                    # back-off, and the DEAD_AFTER attempt is owed again while its session is still dead
                    before = self.backoff
                    wait = self._back_off(now, hs)
                    if hs.dead_sess is not None:
                        self.log("t=%g" % now, "handshake %d completed restricted: a give-up for the back-off (next wait %g s); %s"
                                 % (hs.k, wait, "attempt owed at t=%g" % self.retry[0] if self.retry else "no attempt owed"))
                self._after_auth(sess, now, pt)
                out = self._send(self._established(sess, used, now), now)
                out += self.new_key_now(sess, hs, now)
                out += self.after_conf_at_apply(sess, hs, now)
                self._seen_newer(sess, kind, now)
                return out + self._deliver(sess, kind, pt, now)
            sess = self.sessions.get(idx)
            if sess is None or sess.erased:
                self.count_no_session(now, idx)
                raise Drop("4.5/no-session", "no live session for this index")
            if self._expired(sess, now):
                raise Drop("5/REJECT_AFTER", "the session is at REJECT_AFTER (Q41)")
            if self._past_keep(sess, now):
                # §5 (draft 68): from the limit's instant, dropped as one for no session, timer or no timer
                self.count_no_session(now, idx)
                raise Drop("4.5/no-session", "past KEEP_PREVIOUS's limit: as for no session (draft 68)")
            kind, pt = sess.open(pkt, now)
            self._after_auth(sess, now, pt)
            self._seen_newer(sess, kind, now)
            return self._deliver(sess, kind, pt, now)
        if t == T_CONF:
            before = set(self.resp.sessions)
            out = self.resp.handle_conf(pkt, src or self.peer_addr, now)
            new = set(self.resp.sessions) - before
            res = [("ACK", p) for p, _ in out]
            if not new:
                self.log("t=%g" % now, "got a repeated CONF; ACK again")
                self._acked_again(now)
                return res
            sess = self.resp.sessions[new.pop()]
            sess.role = "r"
            sess.src = src or self.peer_addr
            self._prime(sess)
            self.sessions[sess.local_index] = sess
            self.log("t=%g" % now, "got CONF; created a %s session %s" % (sess.kind, sess.local_index.hex()))
            if self._abandons(sess):
                self.log("t=%g" % now, "abandoned own handshake %d (AwaitResp, peer_id greater)" % self.hs.k)
                self.hs = None
            frames = []
            if self.role == "O" and self.store.pending is not None and sess.pair_key_id == self.store.pending[1]:
                frames += self.pk.conf_named_pending(sess, now)
                self.log("t=%g" % now, "the CONF's biscuit names the pending key: committed")
            frames += self._established(sess, sess.pair_key_id, now)
            self.overtaken(sess, now)               # K5P draft 91 (§9.1): read once the session is Established
            return res + self._send(frames, now)
        return super().receive(desc, pkt, now, src)

    def _prime(self, s):
        for attr in ("ka_from", "dead_from", "prev_at"):
            if not hasattr(s, attr):
                setattr(s, attr, None)
        s.last_auth = getattr(s, "last_auth", None)

    def _after_auth(self, sess, now, pt):
        if getattr(sess, "dead_fired", False):
            self._reset_backoff(now, "a packet authenticated on the dead session %s" % sess.local_index.hex(), log=True)
        sess.last_auth = now
        sess.last_rx = now
        sess.dead_from = None
        sess.dead_fired = False
        sess.dead_over, sess.dead_run = False, None
        sess.r_run = None                  # K5P draft 103 (§8.5): any packet that authenticates ends the run, an empty one too
        self.had_counting = self.had_counting or PKM.counts(sess)
        if pt and sess.ka_from is None:
            sess.ka_from = now
        self._track_counting(now)

    def _deliver(self, sess, kind, pt, now):
        if kind == "control":
            f = parse_frame(pt)
            if f["ctype"] == PKM.PK1:
                self._answering_xid = f["body"][:8]
                if not PKM.is_previous(sess):
                    # draft 78: a PK1 on a previous session is dropped with no state change; it ends no watch
                    self.req_watch = None       # §8.4's row: a PK1 came
        cur_before = self.store.current
        out = super()._deliver(sess, kind, pt, now)
        # §8.5: when the exchange commits on a restricted session, the session's initiator
        # starts a new handshake at once, naming the new key.
        if self.store.current != cur_before and sess.kind == "restricted" and getattr(sess, "role", None) == "i":
            self.fire(now, "§8.5: committed on a restricted session it initiated")
            out += self.start_hs(now, "§8.5")
        return out

    def _established(self, sess, used, now):
        if sess.kind == "normal" and getattr(sess, "role", None) == "i" and self.own_admit() == "control-only":
            # K5P §2 (draft 69/76: "the kind follows the answer"; N80): a session this machine initiated while its own
            # answer for the peer is control-only, by the lease, is control-only at this end (made so by the lease)
            sess.kind, sess.by_lease = "control-only", True
            self.log("t=%g" % now, "the session %s is control-only at this end: admit(peer) is control-only here (§2)"
                     % sess.local_index.hex())
        if getattr(self, "self_suspended", False) and sess.kind == "normal" and self._member_door(sess):
            # K5P draft 72 (§2): the member's own end of a session with a hub, while the suspension is in force at the
            # member, is the door's: control-only, mirrored, never made normal
            sess.kind, sess.by_lease = "control-only", False
            self.log("t=%g" % now, "the session %s is the door at this end: the suspension is in force here (§2)"
                     % sess.local_index.hex())
        self._prime(sess)
        replaced = self.current if sess.kind == "normal" and self.current is not None and self.current is not sess \
            else None
        if self.want:
            self.want = False              # §9.1 (draft 41): a session with the peer exists
            self.log("t=%g" % now, "the standing want is met: a %s session is Established" % sess.kind)
        if sess.kind in ("normal", "control-only"):
            # §9.1 (draft 36): only a normal or control-only session becoming Established (or a packet
            # on the dead session) resets the back-off
            self._reset_backoff(now, "a %s session is Established" % sess.kind)
        out = super()._established(sess, used, now)
        if OWED_AT_RESET and sess.kind in ("normal", "control-only") and self.retry is not None \
                and self._still_dead(self.retry[1]) and ms(self.retry[0]) > ms(now):
            # §9.1, K5P draft 83 (N86): the back-off starts from nothing, so the attempt DEAD_AFTER still owes for its
            # session (a session the peer's handshake gave ends no run) goes in this instant; judged after this step has
            # chosen the current session (a normal session made current here leaves nothing dead, and nothing owed)
            self.retry = (now, self.retry[1])
            self.log("t=%g" % now, "the back-off starts from nothing: the attempt DEAD_AFTER owes for %s is due now"
                     % self.retry[1].local_index.hex())
        if self.role == "O" and sess.kind != "join":
            # §8.4's row (job 82): the 5 s for a PK1 are measured on the session with R that most recently became
            # Established
            self.req_watch = (sess, now)
        if sess.kind == "normal":
            if self.previous and self.previous[-1].prev_at is None:
                self.previous[-1].prev_at = now
            if replaced is not None and replaced in self.previous:
                # K5P draft 94 (§5 KEEP_PREVIOUS): the peer's session, replaced here by this machine's own, waits
                replaced.waits = KEEP_WAITS and getattr(replaced, "role", None) == "r" and getattr(sess, "role", None) == "i"
                replaced.seen_newer = None
                if replaced.waits:
                    self.log("t=%g" % now, "%s is previous and waits: the peer's, replaced by this machine's own %s "
                             "(draft 94)" % (replaced.local_index.hex(), sess.local_index.hex()))
        self._track_counting(now)
        return out

    # ---------------------------------------------------------------- the clock

    def next_deadline(self):
        c = []
        hs = self.hs
        if hs is not None:
            if hs.state == "AwaitResp":
                c += hs.resend_at[:1] + [hs.give_up]
            elif hs.state == "AwaitAck":
                c += [hs.conf_next, hs.ack_deadline]
        if self.retry is not None:
            c.append(self.retry[0])
        if self.want and self.hs is None and self.not_before is not None:
            c.append(self.not_before)
        for s in self.live():
            est = age0(s)
            if est is None:
                continue
            c.append(est + REJECT_AFTER)
            lim = self._keep_limit(s)
            if lim is not None:
                c.append(lim)
            if getattr(s, "ka_from", None) is not None:
                c.append(s.ka_from + KEEPALIVE_AFTER)
            if self._renews_as_hub(s) and self._rekeyable(s) and s.role == "i" and self.hs is None \
                    and not getattr(s, "rekey_fired", False):
                c.append(self._rekey_due(s))
            if self._dead_after_applies(s) and getattr(s, "dead_from", None) is not None and self.hs is None \
                    and not getattr(s, "dead_fired", False):
                c.append(s.dead_from + DEAD_AFTER)
            if self._dead_after_applies(s) and getattr(s, "dead_run", None) is not None and self.hs is None:
                c.append(s.dead_run + DEAD_AFTER)
            ra = self._restricted_deadline(s)
            if ra is not None:
                c.append(ra)
            rr = self._restricted_run_deadline(s)
            if rr is not None:
                c.append(rr)
            c += self._lane_prev_deadlines(s)
        d = self.pk.next_deadline()
        if d is not None:
            c.append(d)
        w = getattr(self, "req_watch", None)
        if w is not None and not w[0].erased and self.pk.req_can_fire(w[0], w[1] + PKM.O_REQ_WAIT):
            c.append(w[1] + PKM.O_REQ_WAIT)        # K5P draft 70: a timer only when the row can fire at the mark
        if self.keys_due is not None:
            c.append(self.keys_due)                 # K5P draft 70 (§4.4, §4.6, §10): bk and rk rotate on a timer
        c += self._static_ends()
        return min(c) if c else None

    # ---------------------------------------------------------------- K5P draft 70: timers of step (0) and §7's 3 s
    def _static_ends(self):
        """§2, §10 (draft 70): the end of a previous static key's 24 hours, this machine's own and a session's made with a
        previous key (its own or the peer's), is a timer."""
        out = []
        if getattr(self.resp, "me_prev", None) is not None and self.resp.me_prev_until is not None:
            out.append(self.resp.me_prev_until)
        for s in self.live():
            u = getattr(s, "old_key_until", None)
            if u is not None and not s.erased:
                out.append(u)
        return out

    def housekeeping(self, now):
        """§10 step (0) (draft 70): the rotation of bk and rk, and the end of a previous static key's 24 hours, before
        anything else at the instant, the packets delivered at it included."""
        self.rotate_keys(now)
        r = self.resp
        if getattr(r, "me_prev", None) is not None and r.me_prev_until is not None and ms(now) >= ms(r.me_prev_until):
            r.me_prev = None
            self.fire(now, "the previous static key's 24 hours ended: it is erased (§2)")
        for s in sorted(self.live(), key=lambda x: x.local_index):
            u = getattr(s, "old_key_until", None)
            if u is not None and not s.erased and ms(now) >= ms(u):
                s.erased = True
                if self.current is s:
                    self.current = None
                if s in self.previous:
                    self.previous.remove(s)
                for k, v in list(self.slot.items()):
                    if v is s:
                        self.slot[k] = None
                self.fire(now, "a previous static key's 24 hours ended: session %s erased (§2)" % s.local_index.hex())
                self._session_erased(now)

    def _lane_prev_deadlines(self, s):
        """§7, §10 (draft 70): a lane's previous key is erased 3 s after the first packet under its current key."""
        return [rx.cur_first_time + PREV_KEY_SECONDS for rx in getattr(s, "rx", [])
                if rx.prev is not None and rx.cur_first_time is not None]

    def _lane_prev_erase(self, s, now):
        for L, rx in enumerate(getattr(s, "rx", [])):
            if rx.prev is not None and rx.cur_first_time is not None \
                    and ms(now) >= ms(rx.cur_first_time) + ms(PREV_KEY_SECONDS):
                rx.keys.pop(rx.prev, None)
                rx.prev = None
                self.fire(now, "lane %d's previous phase key dropped, 3 s after its current key's first packet (§7; "
                               "on the session %s)" % (L, s.local_index.hex()))

    def due(self, now):
        self.housekeeping(now)
        out = []
        hs = self.hs
        if hs is not None and hs.state == "AwaitResp":
            if hs.resend_at and ms(hs.resend_at[0]) <= ms(now):
                which = hs.resend_at.pop(0)
                if self.is_small(self.peer_addr, now):
                    ev = "1s" if ms(which) - ms(hs.started) == 1000 else "3s"
                    self.fire(now, "resend at %g s on a path marked small (handshake %d)" % (which - hs.started, hs.k))
                    out += self._small_send(hs, ev)
                else:
                    self.fire(now, "INIT resend at %g s (handshake %d)" % (which - hs.started, hs.k))
                    out.append(("INIT resend (handshake %d)" % hs.k, hs.init_packet(hs.cookie)))
                    if self._cookie_request_due(hs, which):
                        out.append(("cookie request (handshake %d)" % hs.k, hs.cookie_request()))
            if ms(hs.give_up) <= ms(now):
                self._given_up(now, "give-up at 5 s")
        elif hs is not None and hs.state == "AwaitAck":
            if ms(hs.ack_deadline) <= ms(now):
                self._given_up(now, "AwaitAck 5 s")
            elif ms(hs.conf_next) <= ms(now):
                self.fire(now, "CONF resend (handshake %d)" % hs.k)
                out.append(("CONF resend (handshake %d)" % hs.k, hs.conf))
                hs.conf_iv = min(CONF_MAX, hs.conf_iv * 2)
                hs.conf_next = now + hs.conf_iv
        if self.retry is not None and ms(self.retry[0]) <= ms(now):
            _t, s = self.retry
            self.retry = None
            if self._still_dead(s) and self.hs is None:
                self.fire(now, "DEAD_AFTER retry after back-off")
                out += self.start_hs(now, "DEAD_AFTER retry", dead_sess=s)
            elif self._still_dead(s):
                self.fire(now, "back-off over; no retry (handshake %d is under way)" % self.hs.k)
            else:
                self.fire(now, "back-off over; no retry (the session is erased or no longer looks dead)")
        if self.want and self.hs is None and self.not_before is not None and ms(self.not_before) <= ms(now):
            if self._any_session():
                self.want = False
                self.fire(now, "back-off over; the standing want is met (a session exists)")
            else:
                self.fire(now, "back-off over; the standing want starts an attempt")
                out += self.start_hs(now, "standing want")
        for s in sorted(self.live(), key=lambda x: x.local_index):
            est = age0(s)
            if est is None or s.erased:
                continue
            if ms(now) >= ms(est) + ms(REJECT_AFTER):
                s.erased = True
                self.fire(now, "REJECT_AFTER: session %s erased" % s.local_index.hex())
                if self.current is s:
                    self.current = None
                if s in self.previous:
                    self.previous.remove(s)
                self._session_erased(now)
                continue
            self._track_counting(now)
            ra = self._restricted_deadline(s)
            if ra is not None and ms(now) >= ms(ra):
                out += self._restricted_erase(s, now)
                continue
            rr = self._restricted_run_deadline(s)
            if rr is not None and ms(now) >= ms(rr):
                out += self._restricted_erase(s, now, run=s.r_run)
                continue
            if self._past_keep(s, now):
                s.erased = True
                self.previous.remove(s)
                self.fire(now, "KEEP_PREVIOUS ended: session %s erased" % s.local_index.hex())
                self._session_erased(now)
                continue
            self._lane_prev_erase(s, now)          # §10 (draft 70): after KEEP_PREVIOUS, before KEEPALIVE_AFTER
            if self._renews_as_hub(s) and self._rekeyable(s) and s.role == "i" and self.hs is None \
                    and not getattr(s, "rekey_fired", False) and ms(now) >= ms(self._rekey_due(s)):
                s.rekey_fired = True            # a hub session renews at once (draft 23); one handshake (draft 82)
                again = getattr(s, "rekey_retry_at", None) is not None
                self.fire(now, "REKEY_AFTER (hub session) on %s%s" % (s.local_index.hex(), ": tried again after a give-up"
                                                                     if again else ""))
                out += self.start_hs(now, "rekey (hub)" + (", again" if again else ""))
                if self.hs is not None:
                    self.hs.rekey_sess = s
            if s.ka_from is not None and ms(now) >= ms(s.ka_from) + ms(KEEPALIVE_AFTER):
                self.fire(now, "KEEPALIVE_AFTER on %s" % s.local_index.hex())
                out += self._seal(s, b"", now, "keepalive")
            new_run = getattr(s, "dead_run", None)
            if self._dead_after_applies(s) and s.dead_from is not None and self.hs is None and (
                    (not getattr(s, "dead_fired", False) and ms(now) >= ms(s.dead_from) + ms(DEAD_AFTER))
                    or (new_run is not None and ms(now) >= ms(new_run) + ms(DEAD_AFTER))):
                s.dead_fired = True             # once for a run of unanswered sends (draft 82); after a give-up only
                                                # the back-off retries
                s.dead_over, s.dead_run = False, None
                self.fire(now, "DEAD_AFTER on %s%s" % (s.local_index.hex(), "" if new_run is None else
                                                       ": a new run, from the packet at t=%g (draft 82)" % new_run))
                # §4.6, §9.1 (draft 48): every cookie held for the peer's addresses is forgotten
                self.forget_cookie(self.peer_addr, now, "DEAD_AFTER on %s" % s.local_index.hex())
                if HUB_DEAD_QUIET and self._hub_toward_member():
                    # K5P draft 94 (§5 DEAD_AFTER): the session is dead here all the same; a hub starts no handshake
                    # toward a machine that is not a hub. K5P draft 97 (§5, §9.1 L651, §10 L693): a timer all the same,
                    # acting on the hub's own state: the cookies are forgotten (above), no attempt is owed, and the run
                    # is over, so nothing more is due until a non-empty packet sent on the session after it
                    s.dead_over = True
                    self.fire(now, "a hub starts no handshake toward a member: the run is over (drafts 94, 97)")
                else:
                    out += self.start_hs(now, "DEAD_AFTER", dead_sess=s)
        w = getattr(self, "req_watch", None)
        if w is not None and ms(now) >= ms(w[1]) + ms(PKM.O_REQ_WAIT):
            self.req_watch = None
            if not w[0].erased:
                frames = self.pk.want_req(w[0], w[1] + PKM.O_REQ_WAIT)   # draft 70: read at the mark, nowhere else
                if frames:
                    self.fire(now, "no PK1 within 5 s of %s: PK_REQ (§8.4)" % w[0].local_index.hex())
                out += self._send(frames, now)
        self._track_counting(now)
        out += self.sync_counting(now)       # §8.4 (draft 50): after the session timers, before the pair-key timers
        before = (self.pk.state, self.store.pending)
        frames = self.pk.tick(now)
        if frames:
            self.fire(now, "pair-key resend (%s)" % ", ".join(CTYPE_NAMES[c] for _s, c, _b in frames))
        elif (self.pk.state, self.store.pending) != before:
            self.fire(now, "pair-key timer: %s -> %s" % (before[0], self.pk.state))
        out += self._send(frames, now)
        return out


class Sim:
    def __init__(self, latency=0.0):
        I, R = V.identities()
        roster = V.roster_of(I, R)
        self.A = TMachine("A", I, R, roster, addr=F.src, sim=self)
        self.B = TMachine("B", R, I, roster, addr=F.other_src, sim=self)
        self.A.peer_addr, self.B.peer_addr = self.B.addr, self.A.addr
        self.m = {"A": self.A, "B": self.B}
        self.other = {"A": "B", "B": "A"}
        self.next_hs = 1
        self.hs_by_index = {}
        self.next_ex = 1
        self.ex_by_xid = {}
        self.queue = []          # [deliver_at, seq, dst, desc, pkt]
        self.seq = 0
        self.trace = []
        self.hand = []           # [(t, name, fn)]
        self.lose = None         # fn(t, frm, desc) -> bool
        self.latency = ms(latency)   # whole milliseconds (mstime)
        self.delay = None        # fn(t, frm, desc) -> extra seconds for that one packet
        self.down = []           # [(t0, t1)]: path down for t0 <= t < t1
        self.t = 0               # the clock, in whole milliseconds
        self.sinks = {}          # receiver index -> a name: transport packets to it go there, not to the peer (an attacker)

    def hs_for_new(self, m):
        k = self.next_hs
        self.next_hs += 1
        self.hs_by_index[hs_inputs(k)["index_i"]] = k
        return k

    def ex_for_new(self, m):
        # the xid and m_R of one exchange are drawn together: key them by the exchange R is beginning
        if getattr(m, "_ex_open", None) is None:
            k = self.next_ex
            self.next_ex += 1
            self.ex_by_xid[ex_inputs(k)["xid"]] = k
            m._ex_open = [k, 2]
        k = m._ex_open[0]
        m._ex_open[1] -= 1
        if m._ex_open[1] == 0:
            m._ex_open = None
        return k

    def is_down(self, t_ms):
        return any(ms(a) <= t_ms < ms(b) for a, b in self.down)

    def send(self, frm, desc, pkt, t_ms):
        dst = self.other[frm]
        t = sec(t_ms)
        if pkt[0] == T_DATA and pkt[4:8] in self.sinks:
            # a packet on a session an attacker made: it goes to the attacker's address, which answers nothing
            self.trace.append(OrderedDict([("t", t), ("from", frm), ("to", self.sinks[pkt[4:8]]), ("what", desc),
                                           ("lost", False), ("packet", pkt)]))
            return
        lost = self.is_down(t_ms) or bool(self.lose and self.lose(t, frm, desc))
        e = OrderedDict([("t", t), ("from", frm), ("to", dst), ("what", desc), ("lost", lost), ("packet", pkt)])
        self.trace.append(e)
        if not lost:
            extra = self.delay(t, frm, desc) if self.delay else 0.0
            if extra:
                e["delayed"] = extra
            self.queue.append([t_ms + self.latency + ms(extra), self.seq, dst, desc, pkt, e])
            self.seq += 1

    def at(self, t, name, fn):
        self.hand.append((ms(t), name, fn))

    def _deliver_all(self, name, t_ms):
        m = self.m[name]
        progressed = False
        while True:
            ready = sorted([q for q in self.queue if q[2] == name and q[0] <= t_ms], key=lambda q: q[1])
            if not ready:
                return progressed
            q = ready[0]
            self.queue.remove(q)
            progressed = True
            try:
                out = m.receive(q[3], q[4], sec(t_ms))
            except Drop as d:
                q[5]["dropped at the receiver"] = "%s (%s)" % (d.step, d.reason)
                continue
            for desc, pkt in out:
                self.send(name, desc, pkt, t_ms)

    def run(self, until):
        """Run to `until` seconds. The clock is whole milliseconds; at one instant each
        machine in turn (A, V1's initiator, first: §10) takes its deliveries, then its
        hand actions, then its due timers, until nothing more happens at that instant."""
        until = ms(until)
        t = self.t
        while t <= until:
            self.t = t
            for _ in range(10000):
                progressed = False
                for name in ("A", "B"):
                    m = self.m[name]
                    progressed |= self._deliver_all(name, t)
                    for h in [h for h in self.hand if h[0] <= t and h[1] == name]:
                        self.hand.remove(h)
                        for desc, pkt in h[2](sec(t)):
                            self.send(name, desc, pkt, t)
                        progressed = True
                    d = m.next_deadline()
                    if d is not None and ms(d) <= t:
                        out = m.due(sec(t))
                        for desc, pkt in out:
                            self.send(name, desc, pkt, t)
                        progressed = True
                        nd = m.next_deadline()
                        assert nd is None or ms(nd) > t or out, "a timer did not move: %r at %r" % (nd, t)
                if not progressed:
                    break
            else:
                raise AssertionError("no quiescence at t=%r" % t)
            cands = [q[0] for q in self.queue] + [h[0] for h in self.hand]
            for m in self.m.values():
                d = m.next_deadline()
                if d is not None:
                    cands.append(ms(d))
            cands = [c for c in cands if c > t]
            if not cands:
                break
            t = min(cands)
        self.t = until


# ------------------------------------------------------------------ the run V1, V8, V2 on the clock

def start_v1(sim, lose=None):
    """V1 at t = 0 by hand: A initiates; B answers; on the restricted session B (R) sends PK1
    at once (§8.5); the exchange (V8) runs; A (O, the session's initiator) commits on PK3 and
    starts V2 at once (§8.5)."""
    sim.at(0.0, "A", lambda t: sim.A.start_hs(t, "by hand (V1)"))
    if lose:
        sim.lose = lose


def frames_of(trace, names=("PK1", "PK2", "PK3", "PK_ACK")):
    return [e["packet"] for e in trace if e["what"] in names]


def check_v8_bytes(sim, n=4):
    """The run's first n pair-key packets are V8's, byte for byte."""
    x = V.pair_exchange(2)
    v8 = [f["packet"] for f in x["frames"]][:n]
    got = frames_of(sim.trace)[:n]
    assert got == v8[:len(got)], "the clocked run's pair-key packets differ from V8's"
    return len(got)


def summary(sim):
    return OrderedDict([
        ("trace", sim.trace),
        ("timer firings, A", [("t=%g" % t, w) for t, w in sim.A.fired]),
        ("timer firings, B", [("t=%g" % t, w) for t, w in sim.B.fired]),
        ("A events", sim.A.events), ("B events", sim.B.events),
        ("keys at the end", OrderedDict([("A (O)", keys_view(sim.A)), ("B (R)", keys_view(sim.B))])),
        ("sessions at the end", OrderedDict([("A", sessions_view(sim.A)), ("B", sessions_view(sim.B))])),
    ])


def check_v2_bytes(sim):
    """The clocked run's handshake 2 is V2, byte for byte (INIT, RESP, CONF, ACK)."""
    x = V.chain_run(2)
    v2 = x["v2"]
    want = [v2["INIT"]["bytes"], v2["RESP"]["bytes"], v2["CONF"], v2["ACK"]]
    i = [k for k, e in enumerate(sim.trace) if e["what"] == "INIT (handshake 2)"][0]
    got = [e["packet"] for e in sim.trace[i:i + 4]]
    assert got == want, "the clocked run's handshake 2 differs from V2"


END = {"V9": 11.0, "V12": 10.0, "V16": 715.0, "V17": 106.0, "N45": 1.0}


def v9():
    sim = Sim()
    start_v1(sim, lose=lambda t, frm, d: d == "PK3")
    sim.at(0.3, "B", lambda t: sim.B.start_hs(t, "by hand (V9)"))
    sim.run(END["V9"])
    check_v8_bytes(sim, n=3)                  # PK1, PK2 and the lost PK3
    A, B = sim.A, sim.B
    assert A.store.current == B.store.current and A.store.pending is None
    assert not any(w.startswith("pair-key resend") for _t, w in A.fired), "O resent PK2: the CONF should have committed first"
    i = [e["what"] for e in sim.trace].index("INIT (handshake 2)")
    assert sim.trace[i]["from"] == "B" and sim.trace[i]["t"] == 0.3
    out = OrderedDict([("id", "V9"), ("what", "V1 and V8 at t = 0 with PK3 lost (V2 therefore doesn't start: O hasn't committed); "
                       "at t = 0.3 s R (B) starts the second handshake by hand, before O's first resend of PK2 (due at 0.5 s): "
                       "it names the key O holds as pending, O uses it, and the CONF commits it. Run to t = %g s" % END["V9"])])
    out.update(summary(sim))
    return out


def v12():
    out = OrderedDict([("id", "V12, N35, N41"), ("what", "simultaneous initiation from the state V1 and V8 leave. A's handshake is the one "
                       "§8.5 has it start at once on committing (handshake 2); B's is handshake 3, started by hand at the same instant. "
                       "(i) crossing: every packet of the run takes 10 ms, so the INITs, RESPs, CONFs and ACKs cross; "
                       "(ii) A first: no delay; B starts by hand at the instant A's handshake completes. Then each side sends §10's IP packet "
                       "on its current session at 1.5, 2, 5 and 9 s. Run to t = %g s" % END["V12"])])
    for order in ("crossing", "A first"):
        sim = Sim(latency=0.01 if order == "crossing" else 0.0)
        start_v1(sim)
        A, B = sim.A, sim.B
        orig = A.start_hs

        def hooked(now, reason, dead_sess=None, _orig=orig):
            r = _orig(now, reason, dead_sess)
            if reason == "§8.5":
                if order == "crossing":
                    sim.at(now, "B", lambda t: B.start_hs(t, "by hand (V12)"))
                else:
                    A._v12_wait = True
            return r
        A.start_hs = hooked
        orig_est = A._established

        def est_hook(sess, used, now, _orig=orig_est):
            r = _orig(sess, used, now)
            if getattr(A, "_v12_wait", False) and sess.kind == "normal" and getattr(sess, "role", None) == "i":
                A._v12_wait = False
                sim.at(now, "B", lambda t: B.start_hs(t, "by hand (V12)"))
            return r
        A._established = est_hook
        for t in (1.5, 2.0, 5.0, 9.0):
            sim.at(t, "A", lambda tt: A._seal(A.current, F.ip_packet, tt, "IP packet"))
            sim.at(t, "B", lambda tt: B._seal(B.current, F.ip_packet, tt, "IP packet"))
        sim.run(END["V12"])
        check_v8_bytes(sim)
        if order == "A first":
            check_v2_bytes(sim)
        idx2, idx3 = hs_inputs(2), hs_inputs(3)
        sa_ab, sa_ba = A.sessions[idx2["index_i"]], A.sessions[idx3["index_r"]]
        sb_ab, sb_ba = B.sessions[idx2["index_r"]], B.sessions[idx3["index_i"]]
        assert all(s.kind == "normal" for s in (sa_ab, sa_ba, sb_ab, sb_ba))
        if order == "crossing":
            assert A.current is sa_ab and B.current is sb_ba
        else:
            assert A.current is sa_ba and B.current is sb_ba
        drops = [e for e in sim.trace if "dropped at the receiver" in e and e["what"] == "IP packet"]
        assert not drops, drops
        r = OrderedDict([("A current", A.current.local_index), ("B current", B.current.local_index),
                         ("same session", A.current.th == B.current.th)])
        r.update(summary(sim))
        out[order] = r
    return out


def v16():
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    state = {}

    def refresh(t):
        return B.ask_refresh(t)

    def lose(t, frm, d):
        if d == "PK3" and t == 10.0 and "pk3" not in state:
            state["pk3"] = t
            sim.down.append((t, 700.0))          # the path is down from that lost PK3 until 700 s
            return True
        return False
    sim.lose = lose
    sim.at(10.0, "B", refresh)
    sim.at(700.0, "B", lambda t: B.start_hs(t, "by hand (V16)") if B.hs is None else [])
    sim.run(END["V16"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    k8 = V.pair_exchange(2)["refresher"].store.current[1]
    first_after = [e for e in sim.trace if e["t"] >= 700.0 and e["what"].startswith("INIT")][0]
    after = [e["what"] for e in sim.trace if e["t"] >= 700.0]
    assert A.store.current == B.store.current and A.store.current[1] != k8
    assert A.store.previous[1] == k8, "O's previous must be V8's key"
    assert B.store.previous is not None and B.store.previous[1] not in (k8, A.store.current[1]), "R's previous must be exchange 2's key"
    assert "PK_REQ" in after and after.count("PK1") >= 1
    # K5P draft 79 (§8.4): O's PK2 is sent again on a session DEAD_AFTER has judged dead while nothing newer exists
    dead = [t for t, w in A.fired if w.startswith("DEAD_AFTER on")]
    assert dead and [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == "PK2" and dead[0] < e["t"] < 700.0], dead
    out = OrderedDict([("id", "V16"), ("what", "after V1, V8 and V2 (t = 0): at 10 s R is asked for a refresh by hand (exchange 2 on V2's session); "
                       "PK1 and PK2 arrive, PK3 is lost, and the path is down from that loss until 700 s. Every packet sent meanwhile is "
                       "here, marked lost. At 700 s R is made to start a handshake by hand (if none of its own is under way). The first "
                       "handshake after the outage is normal; R resends the kept PK3; O answers PK_REQ; exchange 3 commits. Run to t = %g s" % END["V16"]),
                       ("first INIT after the outage", OrderedDict([("t", first_after["t"]), ("from", first_after["from"]), ("what", first_after["what"])])),
                       ("pair_key_id: V8, exchange 2 (R's previous), exchange 3 (both current)",
                        [k8, B.store.previous[1], A.store.current[1]])])
    out.update(summary(sim))
    return out


def v16b():
    """V16b: the exchange's two state machines alone, no sessions, no timers."""
    x = V.chain_run(2)
    I, R = x["I"], x["R"]
    ref, oth = x["refresher"], x["other"]          # after V8: both Idle, last committed xid 19…
    assert x["ref_name"] == "R"                    # the V1 responder is R
    v2 = x["si2"] if x["ref_name"] == "I" else x["sr2"]
    o_sess = x["si2"] if x["ref_name"] == "R" else x["sr2"]
    ref.ctx._s = [v2]
    oth.ctx._s = [o_sess]
    ref.ctx.rand = F.FixedRand({"xid": ex_inputs(2)["xid"], "pair_m_R": ex_inputs(2)["m_R"]})
    oth.ctx.rand = F.FixedRand({"pair_m_O": ex_inputs(2)["m_O"]})
    (_s, c1, pk1), = ref.trigger(10.0)             # exchange 2 on V2's session
    (_s, c2, pk2), = oth.on_frame(o_sess, PKM.PK1, pk1, 10.0)[0]
    (_s, c3, pk3), = ref.on_frame(v2, PKM.PK2, pk2, 10.0)[0]
    assert ref.state == "Done"
    # O gives its pending key up (as at 640 s in V16): Idle, last committed xid still 19…
    oth.tick(10.0 + 630.0)
    assert oth.state == "Idle" and oth.last_committed_xid == F.xid
    first, v1 = oth.on_frame(o_sess, PKM.PK3, pk3, 700.0)
    second, v2_ = oth.on_frame(o_sess, PKM.PK3, pk3, 700.0)
    assert first[0][1] == PKM.PK_REQ and second == []
    ref.ctx.rand = F.FixedRand({"xid": ex_inputs(3)["xid"], "pair_m_R": ex_inputs(3)["m_R"]})
    (_s, c4, new_pk1), = ref.on_frame(v2, PKM.PK_REQ, b"", 700.0)[0]
    assert new_pk1[:8] == ex_inputs(3)["xid"]
    return OrderedDict([
        ("id", "V16b"), ("what", "the exchange's state machines alone: O in Idle (its last committed xid is V8's, 19…) is given exchange 2's PK3 "
                                "on a normal session and answers PK_REQ, and nothing to a second such PK3; R in Done, 690 s after exchange 2 began, "
                                "is given that PK_REQ and sends exchange 3's PK1"),
        ("PK3 given to O (body: xid ‖ tag_R)", pk3), ("O's answer", "PK_REQ (empty body)"), ("O's answer to the second PK3", "nothing"),
        ("R's answer to PK_REQ: PK1 (body: xid ‖ ct_R)", new_pk1), ("new xid", new_pk1[:8])])


def v17():
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    sim.at(1.0, "B", lambda t: B.ask_refresh(t))
    named = []
    for j in range(10):
        def go(t):
            out = B.start_hs(t, "by hand (V17)")
            if out:
                named.append((t, B.hs.k, B.hs.pair_key_id))
            return out
        sim.at(5.0 + 10 * j, "B", go)
    sim.run(END["V17"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    k8 = V.pair_exchange(2)["refresher"].store.current[1]
    k2 = B.store.current[1]
    assert k2 != k8 and len(named) == 10 and [n[1] for n in named] == list(range(3, 13))
    assert all(n[2] == k2 for n in named), "every INIT names exchange 2's key"
    assert A.store.previous is None and B.store.previous is None, "V8's key erased after the first handshake with the new one"
    pk_after = [e["what"] for e in sim.trace if e["t"] > 1.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_REQ", "PK_ACK")]
    assert pk_after == [], pk_after
    out = OrderedDict([("id", "V17"), ("what", "after V1, V8 and V2 (t = 0): at 1 s R is asked for a refresh by hand; exchange 2 runs on V2's session "
                       "and completes with PK3 and PK_ACK. Then R starts a handshake by hand at 5 s and every 10 s after (handshakes 3 to 12). "
                       "Every INIT names exchange 2's key; the first to complete makes both sides erase V8's key; no further exchange runs. Run to t = %g s" % END["V17"]),
                       ("INITs (t, handshake, names)", named), ("V8's key", k8), ("exchange 2's key", k2)])
    out.update(summary(sim))
    return out


def _first_contact(case):
    """N45 and N46: a simultaneous first contact. Both machines start a restricted
    handshake by hand at t = 0 (A: handshake 1, B: handshake 2); every packet takes
    10 ms, so the two handshakes cross (the clock rule needs a latency for
    that). B is R."""
    sim = Sim(latency=0.01)
    A, B = sim.A, sim.B
    assert B.role == "R" and A.role == "O"
    if case in ("N46 committed", "N46 erased"):
        # A's ACK of B's handshake 2 is held 20 ms more, so B's own restricted session
        # becomes Established at B (0.06 s) after B committed on A's (0.05 s).
        held = []

        def delay(t, frm, desc):
            if frm == "A" and desc == "ACK" and not held:
                held.append(t)
                return 0.02
            return 0.0
        sim.delay = delay
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (%s)" % case.split()[0]))
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (%s)" % case.split()[0]))
    snaps = OrderedDict()

    def snap(label):
        def fn(t):
            snaps[label] = OrderedDict([("A", sessions_view(A)), ("B", sessions_view(B)),
                                        ("keys", OrderedDict([("A (O)", keys_view(A)), ("B (R)", keys_view(B))]))])
            return []
        return fn
    if case == "N45":
        sim.at(0.04, "B", snap("t=0.04 s, after the ACKs: each end holds both restricted sessions"))
    if case == "N46 erased":
        def erase(t):
            sa = B.slot["restricted-r"]
            assert sa is not None and B.pk.committed_on is sa and B.pk.state == "Done"
            sa.erased = True
            B.pk_session_erased(sa)
            B.log("t=%g" % t, "restricted session %s erased by hand (as a restart of O or its REJECT_AFTER would)"
                  % sa.local_index.hex())
            return []
        sim.at(0.05, "B", erase)
    sim.run(END["N45"])
    h1, h2, h3 = hs_inputs(1), hs_inputs(2), hs_inputs(3)
    sa_b, sb_b = B.sessions[h1["index_r"]], B.sessions[h2["index_i"]]
    sa_a, sb_a = A.sessions[h1["index_i"]], A.sessions[h2["index_r"]]
    assert all(s.kind == "restricted" for s in (sa_a, sb_a, sa_b, sb_b))
    est = lambda s: s.established_at
    assert est(sa_b) < est(sb_b), "at R, A's handshake 1 is Established first"
    pk1 = [e for e in sim.trace if e["what"] == "PK1"]
    begun = sim.next_ex - 1
    # K5P draft 79 (§8.4): with only restricted sessions, what an arriving frame causes (PK_ACK) goes on the session that
    # frame came in, so every pair-key frame of an exchange stays in the session it began in, though the two ends hold
    # the two restricted sessions in opposite order
    on = lambda h: {h["index_r"], h["index_i"]}
    pkf = [(e["t"], e["what"], bytes(e["packet"][4:8])) for e in sim.trace if e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    where = ["h1" if i in on(h1) else "h2" if i in on(h2) else "normal" for _t, _w, i in pkf]
    if case == "N46 erased":
        # the first exchange in handshake 1's session, the second in handshake 2's; then R's kept PK3, sent again when
        # the normal handshake that used the previous key completes, and its PK_ACK, on that normal session
        assert where == ["h1"] * 4 + ["h2"] * 4 + ["normal"] * 2, (where, pkf)
    else:
        assert pkf and where == ["h1"] * len(pkf), (where, pkf)
    assert "PK_ACK" in [w for _t, w, _i in pkf], pkf
    # the normal handshake that follows, and the erasures it causes at each end
    assert A.current is not None and B.current is not None and A.current.kind == B.current.kind == "normal"
    assert A.current.th == B.current.th
    for m in (A, B):
        assert all(m.slot[k] is None or m.slot[k].erased for k in ("restricted-i", "restricted-r"))
    assert A.store.current == B.store.current and A.store.pending is None
    if case == "N45":
        v = snaps["t=0.04 s, after the ACKs: each end holds both restricted sessions"]
        assert v["B"]["restricted slot, initiated by the peer"] == h1["index_r"]
        assert v["B"]["restricted slot, initiated here"] == h2["index_i"]
        assert v["A"]["restricted slot, initiated here"] == h1["index_i"]
        assert v["A"]["restricted slot, initiated by the peer"] == h2["index_r"]
        assert begun == 1 and len(pk1) == 1 and pk1[0]["t"] == 0.03
    elif case == "N46 committed":
        assert est(sb_b) == 0.06 and begun == 1 and len(pk1) == 1
    else:
        assert est(sb_b) == 0.06 and begun == 2 and [e["t"] for e in pk1] == [0.03, 0.06]
    r = OrderedDict([("exchanges begun", begun),
                     ("restricted sessions Established (t at A, t at B)",
                      OrderedDict([("handshake 1 (A initiated)", [est(sa_a), est(sa_b)]),
                                   ("handshake 2 (B initiated)", [est(sb_a), est(sb_b)])])),
                     ("pair key at the end", A.store.current[1])])
    r.update(snaps)
    r.update(summary(sim))
    return r


def n45_n46():
    out = OrderedDict([("id", "N45, N46"), ("what",
        "a simultaneous first contact: A and B each send a restricted INIT at t = 0 (A handshake 1, B handshake 2); "
        "every packet takes 10 ms, so the handshakes cross. B is R. "
        "N45: both complete; each end holds both restricted sessions, one in each slot (§5); B (R) starts one exchange, "
        "on A's handshake 1, the restricted session Established first at B (0.03 s); B's own session, Established at B at "
        "0.04 s while the exchange is in AwaitPK2, starts nothing; A (O) commits on PK3 and, as handshake 1's initiator, "
        "starts handshake 3 at once (§8.5), which is normal; when its session is Established at an end, both restricted "
        "sessions are erased there. "
        "N46 (committed): A's ACK of handshake 2 is held 20 ms more, so B commits (Done, PK3 sent, 0.05 s) before its own "
        "restricted session is Established at B (0.06 s): the exchange is under way (§8.4), and no second exchange starts. "
        "N46 (erased): the same, and B's session of handshake 1 is erased by hand at 0.05 s, after B committed on it, "
        "as a restart of O or its REJECT_AFTER would erase it: when B's own restricted session is Established at 0.06 s "
        "nothing is under way, and a second exchange starts in it. Each run to t = %g s" % END["N45"])])
    for case in ("N45", "N46 committed", "N46 erased"):
        out[case] = _first_contact(case)
    return out


SETS = [("v09-pk3-lost", v9), ("v12-simultaneous", v12), ("v16-stale-pk3", v16), ("v16b-stale-pk3-machines", v16b),
        ("v17-pk-ack", v17), ("n45-n46-first-contact", n45_n46)]
