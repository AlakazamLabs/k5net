"""Two whole machines, stepped by hand (§5, §8.4, §8.5): the negatives that
need both ends (N10, N11, N34 (b) and (c)). V9, V12, V16,
V16b, V17, N45 and N46 run on the clock of §10 instead (clock.py), and so do N34 (d),
N34b, N47, N48 and N59, which need DEAD_AFTER and the back-off (deadsession.py), and since
draft 52 N34 (a), N42, N43 and N44 (clockneg.py). Each machine is a responder, at most one
outstanding initiator handshake, its sessions with the peer (current,
previous, and the restricted and control-only slots of §5) and its pair-key
machine (R or O by peer_id, §8.2). Packets are delivered by hand, in an
order each scenario states.
"""

from collections import OrderedDict

from . import vectors as V
from . import stated as ST
from . import fixtures as F
from . import handgiven as HG
from . import pairkey as PKM
from . import suites as SU
from .handshake import Identity, Initiator, initiator_index
from .responder import Responder, PairKeyStore
from .control import split, parse as parse_frame, Reassembler
from .wire import Drop, Z8, rep, is_v4, T_INIT, T_RESP, T_CONF, T_DATA

SUITE = 2
REJECT_AFTER = 180.0
KEEP_PREVIOUS_IDLE = 10.0
CTYPE_NAMES = {1: "PK1", 2: "PK2", 3: "PK3", 4: "PK_REQ", 5: "PK_ACK", 6: "PK_PING"}


# ------------------------------------------------------------------ inputs (§10)

def hs_inputs(k):
    """Handshake k between the two machines. 1: §10 set 1; 2: §10's second
    handshake; 3 and up: §10's pattern (draft 19)."""
    if k == 1:
        return dict(e_i=F.e_i, kem_seed=F.kem_seed_ephemeral, index_i=F.index_i,
                    e_r=F.e_r, m=F.m_handshake, index_r=F.index_r)
    if k == 2:
        return dict(e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, index_i=F.index_i_2,
                    e_r=F.e_r_2, m=F.m_handshake_2, index_r=F.index_r_2)
    return dict(e_i=rep(0x50 + k, 32), kem_seed=rep(0x70 + k, 64), index_i=bytes([0x90 + k]) * 4,
                e_r=rep(0x60 + k, 32), m=rep(0x80 + k, 32), index_r=bytes([0xA0 + k]) * 4)


def ex_inputs(k):
    """Pair-key exchange k. 1: §10 (xid 19…, m 0B… and 0C…); 2 and up: §10 (draft 19)."""
    if k == 1:
        return dict(xid=F.xid, m_R=F.m_pair_R, m_O=F.m_pair_O)
    return dict(xid=rep(0xB0 + k, 8), m_R=rep(0xC0 + k, 32), m_O=rep(0xD0 + k, 32))


# ------------------------------------------------------------------ a machine

PREVIOUS_MAX = 4        # §5 (draft 43): the newest previous sessions kept with one peer


def tag_key(src):
    """§8.6 (draft 47): the address wrong pair-key tags are counted against is the source at the lowest level of
    the source budget (§4.6): an IPv4 address, or the /64 of an IPv6 one; the port is no part of it. A relayed
    name (first byte FF) is read as any IPv6 address, so its /64 is its pair (relay §5)."""
    addr, _port = src
    return (addr if is_v4(addr) else addr[:8], None)
# k5p-control-v1.md §7 and §8.1: what a hub takes from a suspended member on the door (inbound): a suspension
# notice, a veto or a signer objection, a request for what is on hold, a part asked for (GET_PART, kind 0), and (K5P
# draft 109, control draft 146) the member's candidate list, CAND (paths §7.1)
DOOR_IN = {0x15: "SUSPENSION", 0x1A: "OBJECTION", 0x25: "GET_HELD", 0x27: "GET_PART", 0x30: "CAND"}
# ... and what the member behind the door takes from the hub: the notice in force against it, HEAD, the answer to
# GET_HELD (OBJECTION, ENTRY or ENTRY_BIG, then HEAD), the ENTRY_PART each GET_PART asks for (kind 1), and (K5P draft
# 109) the CAND_ACK for its list. Each of the two paths' frames goes one way: a CAND from the hub and a CAND_ACK from the
# member are outside the door at both ends
DOOR_FROM_HUB = {0x15: "SUSPENSION", 0x10: "HEAD", 0x1A: "OBJECTION", 0x12: "ENTRY", 0x26: "ENTRY_BIG", 0x27: "ENTRY_PART",
                 0x2B: "HELD_END",        # job 78: §8.1's 0x2B row: the GET_HELD answer ends at the door too
                 0x31: "CAND_ACK"}


def door_in_takes(ctype, body):
    """Control §7, §8.1's 0x27 row: what a hub takes on the door of a suspended member: SUSPENSION, OBJECTION, GET_HELD,
    GET_PART (an ask, kind 0) and CAND (K5P draft 109) only."""
    return ctype in DOOR_IN and not (ctype == 0x27 and body[:1] != b"\x00")


def door_member_sends(ctype, body):
    """K5P draft 72 (§2), control draft 100 (§7, "Back through the door"): the member's own end of the door is limited
    the same way, mirrored: it sends what the hub's end takes, and also GET_ENTRIES."""
    return door_in_takes(ctype, body) or ctype == GET_ENTRIES


GET_ENTRIES, HEAD = 0x11, 0x10


def head_body(head, epoch=1):
    """Control §8.1's 0x10 row: epoch[8], head[32], reroot[32], est[8], top[8], frozen[1] (the K5P machine reads none of
    it; a stand-in naming `head`)."""
    return epoch.to_bytes(8, "little") + head + bytes(32) + bytes(8) + bytes(8) + b"\0"


def door_from_hub_takes(ctype, body):
    """And what the suspended member takes from the hub on it: SUSPENSION, HEAD, OBJECTION, ENTRY, ENTRY_BIG, ENTRY_PART
    (a part, kind 1), HELD_END and CAND_ACK (K5P draft 109) only."""
    return ctype in DOOR_FROM_HUB and not (ctype == 0x27 and body[:1] != b"\x01")


TUN_HOLD_MAX, TUN_HOLD_SECONDS = 32, 2.0      # §8.5: at most 32 packets, at most 2 s
# K5P drafts 105 and 106 (§8.4): a machine behind the peer on the roster; switches for tests/test_k105.py's mutations only
BEHIND_O = True         # O too drops the pair-key frames of a session it is behind in (False: only R)
BEHIND_NOW = True       # the test reads this machine's roster epoch now (False: as it was when the session was made)
BEHIND_BY_BIT = True    # at the responder, the biscuit's bit 3 decides (False: the epoch kept for the peer alone)
PK_FRAMES = (PKM.PK1, PKM.PK2, PKM.PK3, PKM.PK_ACK, PKM.PK_REQ)


class Machine:
    def __init__(self, name, me, peer, roster, *, addr, bk=None, rk=None):
        self.name, self.me, self.peer, self.addr = name, me, peer, addr
        self.store = PairKeyStore()
        self.role = "R" if me.peer_id < peer.peer_id else "O"
        self._r = F.FixedRand({"bk": bk or F.bk, "rk": rk or F.rk})
        self.resp = Responder(me=me, network_id=F.network_id, roster=roster, rand=self._rand,
                              roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_max=2,
                              pair_keys={peer.peer_id: self.store}, suites=SU.DEFAULT)
        self.resp.also_in_use = self._index_held
        # K5P draft 88 (§4.1): the list of the record this machine holds for its peer; None: a joiner that holds no
        # record of its hub (§4.9). Its own list is its responder's (`suites`, below)
        self.peer_suites = SU.DEFAULT
        ctx = V.Ctx(me, peer, None, self._rand)
        ctx.sessions = self.live
        ctx.behind = self.behind_on
        self.pk = (PKM.Refresher if self.role == "R" else PKM.Other)(ctx, self.store)
        self.behind_pk_drops = 0    # K5P draft 105 (§8.4): pair-key frames dropped in a session this machine is behind in
        self.hs = None
        self.hs_log = []
        self.sessions = {}          # local index -> Session
        self.current = None
        self.previous = []
        # §5 (draft 34): two restricted slots, by who initiated ("i": this machine, "r": the peer),
        # and one control-only slot.
        self.slot = {"restricted-i": None, "restricted-r": None, "control-only": None}
        self.reasm = {}
        self.msg_no = {}
        self.events = []
        self.hold_pk = False
        self.delivered = []         # (session index, kind, plaintext) of what authenticated here
        self.alarms = []
        self.wrong_tags = {}        # §8.6: handshake source address -> times of wrong tags
        self.ignore_until = {}      # §8.6: address -> end of its 60 s
        self.had_counting = False   # §8.4 (draft 50): a normal or control-only session with the peer counted

    def _rand(self, label, n):
        return self._r(label, n)

    def set_inputs(self, hs=None, ex=None):
        t = {"bk": F.bk, "rk": F.rk}
        if hs:
            t.update(index_r=hs["index_r"], e_r=hs["e_r"], kem_m=hs["m"])
        if ex:
            t.update(xid=ex["xid"], pair_m_R=ex["m_R"], pair_m_O=ex["m_O"])
        self._r = F.FixedRand(t)

    def live(self):
        return [s for s in self.sessions.values() if not s.erased]

    def note_shown(self, sess, hs):
        """K5P draft 105 (§8.4): at the initiator, the roster epoch the RESP's payload 2 showed in this session's handshake."""
        p2 = getattr(hs, "payload2", None)
        sess.shown_epoch = int.from_bytes(p2[:8], "little") if p2 else None

    def behind_on(self, sess):
        """K5P drafts 105 and 106 (§8.4): this machine takes no part in a pair-key exchange in `sess` while it is behind the
        peer there. The test is the session's own, read at the moment: at the initiator, this machine's roster epoch now
        below the one the RESP showed in that session's handshake; at the responder, a session whose biscuit had bit 3
        (§4.4) and this machine's epoch now below the one that peer's latest INIT showed."""
        if sess is None:
            return False
        own = self.resp.roster_epoch if BEHIND_NOW else getattr(sess, "own_epoch_at_est", self.resp.roster_epoch)
        if getattr(sess, "role", None) == "i":
            shown = getattr(sess, "shown_epoch", None)
            return shown is not None and own < shown
        want = self.resp.peer_init_epochs.get(self.peer.peer_id)
        if BEHIND_BY_BIT and not getattr(sess, "behind_bit", False):
            return False
        return want is not None and own < want

    def note_resp_src(self, hs, src):
        """K5P draft 104 (§8.6 L619): the address a session this machine began counts against is the RESP's source.
        Noted at the RESP that made it (a RESP given with no source came from the peer's address)."""
        hs.resp_src = src if src is not None else self.peer_addr

    def began_src(self, hs):
        """K5P draft 104 (§8.6 L619): the address for a session this machine began: its RESP's source."""
        return getattr(hs, "resp_src", None) or self.peer_addr

    def source_broken(self, what):
        """§4 (K5P draft 66): counted, with an alarm in the status that the source of randomness is broken."""
        self.alarms.append(("randomness source broken", what))

    def _index_held(self, idx):
        """§4 (K5P draft 65): an index this machine holds beyond its responder's own sessions: a session it made as
        initiator (one still waiting for its ACK included), or its own handshake in progress."""
        s = self.sessions.get(idx)
        return (s is not None and not s.erased) or (self.hs is not None and self.hs.sender_index == idx)

    def indexes_in_use(self):
        """§4 (K5P draft 65, "unused locally"), for a new INIT's sender_index: every live session's index, the
        responder's and this machine's own."""
        used = {i for i, x in self.sessions.items() if not x.erased}
        used |= {i for i, x in self.resp.sessions.items() if not x.erased}
        if self.hs is not None:
            used.add(self.hs.sender_index)
        return used

    def log(self, *ev):
        self.events.append(" ".join(str(e) for e in ev))

    # -- which suite (§4.1, K5P draft 88)

    @property
    def suites(self):
        """The suites of this machine's own record (control §3.3); its responder answers an INIT in any of them."""
        return self.resp.suites

    @suites.setter
    def suites(self, lst):
        self.resp.suites = tuple(sorted(set(lst)))

    def offered_suite(self):
        """§4.1 (draft 88): the one suite this machine offers its peer, from the two lists and nothing else; None when they
        list none in common. §4.9: a joiner that holds no record of its hub offers suite 2."""
        if getattr(self, "join_code", None) and self.peer_suites is None:
            return SU.JOINER
        return SU.offer(self.suites, self.peer_suites)

    def no_suite_line(self):
        return ("the peer %s: this machine lists %s and its record of the peer %s; the two list no suite in common (§4.1)"
                % (self.peer.peer_id.hex()[:16], SU.text(self.suites), SU.text(self.peer_suites)))

    # -- starting a handshake (§9.1)

    def initiate(self, k, now):
        suite = self.offered_suite()
        if suite is None:
            # §4.1 (draft 88): no INIT, no cookie request, no handshake, until one of the two records changes
            self.log("t=%g" % now, "no handshake: " + self.no_suite_line())
            return []
        inp = hs_inputs(k)
        named = self.pk.named_key()
        pkid, pk = (named[1], named[0]) if named else (Z8, None)
        idx = initiator_index([inp["index_i"]] + list(getattr(self, "index_draws", [])), self.indexes_in_use())   # §4
        if idx is None:                     # §4 (K5P draft 66): 33 draws all in use; the source is broken
            self.source_broken("33 INIT sender_index draws all in use")
            self.log("t=%g" % now, "no handshake: 33 sender_index draws all in use (§4); counted, alarm")
            return []
        self.hs = Initiator(suite=suite, network_id=F.network_id, me=self.me, S_r=self.peer.S,
                            e_i=inp["e_i"], kem_seed=inp["kem_seed"], sender_index=idx,
                            roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2,
                            pair_key_id=pkid, pair_key=pk, dest="peer")
        self.hs.k = k
        self.log("t=%g" % now, "INIT (handshake %d), names %s" % (k, pkid.hex()))
        return [("INIT", self.hs.init_packet())]

    # -- receiving

    def principal_of(self, sess):
        """The peer a session is with: the responder's sessions carry it; this machine's own handshakes are toward
        its one peer."""
        p = getattr(sess, "principal", None)
        return p[1] if isinstance(p, tuple) else self.peer.peer_id

    def receive(self, desc, pkt, now, src=None, relayed=False, expect=None):
        """`relayed`: the inner packet of a relay envelope, under the name relay §5 gives it as `src`; `expect`:
        the peer that path set names (relay §4 step 4, draft 9), told with every packet from an envelope."""
        src = src or self.peer_addr
        t = pkt[0]
        if t == T_INIT:
            self.resp.init_epoch = None
            out = self.resp.handle_init(pkt, src, now, relayed=relayed, expect=expect)
            if any(p[:1] == bytes([T_RESP]) for p, _ in out) and self.resp.init_epoch is not None:
                self.peer_epoch = self.resp.init_epoch      # K5P draft 98 (§2): the peer's last handshake payload
            self.log("t=%g" % now, "got INIT; answered with RESP; own handshake",
                     self.hs.state if self.hs else "none", "unchanged")
            return [("RESP", p) for p, _ in out]
        if t == T_RESP:
            if self.hs is None:
                raise Drop("4.3/2", "no handshake in AwaitResp")
            sess, conf = self.hs.process_resp(pkt, expect=expect)
            self.note_resp_src(self.hs, src)
            sess.keys_at = now          # K5P draft 84 (§5): the initiator derived the session's keys here: its age counts
            self.log("t=%g" % now, "got RESP; sent CONF; AwaitAck")
            if getattr(self.hs, "roster_news", None) is not None:
                ep, head = self.hs.roster_news
                self.control_told = getattr(self, "control_told", []) + [(ep, head)]
                self.log("t=%g" % now, "the peer's RESP shows roster epoch %d, head %s: the control plane is told (§4.3 "
                                       "step 9); the handshake goes on" % (ep, head.hex()))
            return [("CONF", conf)]
        if t == T_CONF:
            before = set(self.resp.sessions)
            out = self.resp.handle_conf(pkt, src, now, relayed=relayed, expect=expect)
            new = set(self.resp.sessions) - before
            res = [("ACK" if not new else "ACK", p) for p, _ in out]
            if not new:
                self.log("t=%g" % now, "got a repeated CONF; ACK again; no state change")
                return res
            sess = self.resp.sessions[new.pop()]
            sess.src = src                  # the address its handshake came from (§8.6)
            self.sessions[sess.local_index] = sess
            self.log("t=%g" % now, "got CONF; created a %s session %s" % (sess.kind, sess.local_index.hex()))
            # §5: abandon own handshake only from AwaitResp, on a normal session, if own peer_id is greater
            if self.hs is not None and self.hs.state == "AwaitResp" and sess.kind == "normal" \
                    and self.me.peer_id > self.peer.peer_id:
                self.log("t=%g" % now, "abandoned own handshake (AwaitResp, peer_id greater)")
                self.hs = None
            frames = []
            if self.role == "O" and self.store.pending is not None and sess.pair_key_id == self.store.pending[1]:
                frames += self.pk.conf_named_pending(sess, now)
                self.log("t=%g" % now, "the CONF's biscuit names the pending key: committed")
            frames += self._established(sess, sess.pair_key_id, now)
            self.overtaken(sess, now)               # K5P draft 91 (§9.1): read once the session is Established
            return res + self._send(frames, now)
        if t == T_DATA:
            idx = pkt[4:8]
            if expect is not None:
                # relay §4 step 4 (draft 9): before it is opened: no replay window or key phase moves, and no frame
                # in it (a pair-key frame among them) is acted on
                sess = self.sessions.get(idx) or (self.hs.session if self.hs is not None and idx == self.hs.sender_index
                                                  and getattr(self.hs, "session", None) is not None else None)
                if sess is not None and self.principal_of(sess) != expect:
                    self.relay_drops = getattr(self, "relay_drops", 0) + 1
                    raise Drop("relay 4/4", "a transport packet under a session with another peer than the path set names")
            if self.hs is not None and self.hs.state == "AwaitAck" and idx == self.hs.sender_index:
                kind, pt = self.hs.on_session_packet(pkt, now)
                sess = self.hs.session
                sess.src = self.began_src(self.hs)   # K5P draft 104 (§8.6): where the RESP came from
                self.note_shown(sess, self.hs)
                sess.init_named = self.hs.pair_key_id   # what this machine's INIT named (§8.4, draft 38)
                self.sessions[idx] = sess
                used = Z8 if sess.kind == "restricted" else self.hs.pair_key_id
                self.log("t=%g" % now, "got ACK; own %s session %s Established" % (sess.kind, idx.hex()))
                self.hs_log.append(self.hs)
                self.hs = None
                return self._send(self._established(sess, used, now), now) + self._deliver(sess, kind, pt, now)
            sess = self.sessions.get(idx)
            if sess is None or sess.erased:
                raise Drop("4.5/no-session", "no session for this index")
            kind, pt = sess.open(pkt, now)
            sess.last_rx = now
            sess.dead_from = None
            return self._deliver(sess, kind, pt, now)
        raise Drop("4/type", "type")

    def _deliver(self, sess, kind, pt, now):
        self.delivered.append((sess.local_index, kind, pt))
        if kind != "control":
            return []
        try:
            f = parse_frame(pt)
        except Drop as d:
            if d.step == "8.1/ctype":
                # §8.1 (job 81): an unknown ctype is dropped and counted
                self.unknown_ctype_drops = getattr(self, "unknown_ctype_drops", 0) + 1
                self.log("t=%g" % now, "dropped a control frame of unknown ctype 0x%02x on the %s session %s (counted: %d)"
                         % (pt[4], sess.kind, sess.local_index.hex(), self.unknown_ctype_drops))
            raise
        r = self.reasm.setdefault(sess.local_index, Reassembler()).add(f, now)
        if r is None:
            return []
        ctype, body = r
        if ctype == PKM.PK_PING:
            # §8.2, §8.5 (draft 51): the receiver does nothing with it, on any session and in any state; nothing counted
            self.log("t=%g" % now, "got PK_PING on the %s session %s: nothing done" % (sess.kind, sess.local_index.hex()))
            return []
        addr = tag_key(getattr(sess, "src", self.peer_addr))
        hub_side = self._door(sess) and not door_in_takes(ctype, body)
        member_side = self._member_door(sess) and not door_from_hub_takes(ctype, body)
        if hub_side or member_side:
            # K5P §2 (draft 45); control §7, §8.1's 0x27 row: the door takes only the frames §7 names, GET_PART from the
            # member and ENTRY_PART from the hub; anything else is dropped and counted, at either end
            self.door_drops = getattr(self, "door_drops", 0) + 1
            self.log("t=%g" % now, "dropped control frame 0x%02x on the door %s: not a frame the door takes (counted: %d)"
                     % (ctype, sess.local_index.hex(), self.door_drops))
            return []
        if ctype in CTYPE_NAMES and now < self.ignore_until.get(addr, -1.0):
            # §8.6 (draft 21): dropped before any other rule of §8.4, at R and O alike
            self.log("t=%g" % now, "ignored %s: its address is ignored until t=%g" % (CTYPE_NAMES[ctype], self.ignore_until[addr]))
            return []
        if ctype not in CTYPE_NAMES:
            self.log("t=%g" % now, "got control frame 0x%02x on %s" % (ctype, sess.local_index.hex()))
            return []
        if PKM.old_key(sess):
            # §8.4 (draft 42): no pair-key frame in a session made with a previous static key: counted, no state
            # change, no decapsulation, no §8.6 alarm; the session stays. K5P draft 101: nor in one answered under a
            # submitted key, until the apply
            self.old_key_pk_drops = getattr(self, "old_key_pk_drops", 0) + 1
            why = ("was made with a previous static key" if getattr(sess, "old_key_until", None) is not None
                   else "was answered under a key this machine submitted (draft 101)")
            self.log("t=%g" % now, "dropped %s: the %s session %s %s (counted: %d)"
                     % (CTYPE_NAMES[ctype], sess.kind, sess.local_index.hex(), why, self.old_key_pk_drops))
            return []
        if ctype in PK_FRAMES and self.behind_on(sess) and (BEHIND_O or self.role == "R"):
            # K5P draft 105 (§8.4), after draft 101's rule above: a session this machine is behind the peer in: every
            # pair-key frame dropped, counted, no state change, no decapsulation, no §8.6 alarm
            self.behind_pk_drops += 1
            self.log("t=%g" % now, "dropped %s: this machine is behind the peer on the roster in the %s session %s "
                                   "(draft 105; counted: %d)" % (CTYPE_NAMES[ctype], sess.kind, sess.local_index.hex(),
                                                                 self.behind_pk_drops))
            return []
        frames, verdict = self.pk.on_frame(sess, ctype, body, now)
        self.log("t=%g" % now, "got %s on the %s session %s%s" % (CTYPE_NAMES[ctype], sess.kind, sess.local_index.hex(),
                                                                   "" if verdict is None else ": " + verdict))
        if verdict == "wrong-tag":          # §8.6
            sess.erased = True              # §8.6: "erase the exchange state and the session it arrived in"
            self.log("t=%g" % now, "erased the %s session %s: a wrong pair-key tag (§8.6)" % (sess.kind, sess.local_index.hex()))
            self.alarms.append(("wrong pair-key tag", sess.local_index))
            self.count_wrong_tag(addr, now)
            if self.current is sess:
                self.current = None
        return self._send(frames, now)

    def count_wrong_tag(self, addr, now):
        """§8.6: count a wrong tag against `addr` (tag_key of the session's handshake source); the fourth within
        60 s starts 60 s, from that fourth, in which pair-key frames from that address are ignored."""
        times = [x for x in self.wrong_tags.get(addr, []) if now - x < 60.0] + [now]
        self.wrong_tags[addr] = times
        if len(times) >= 4:
            self.ignore_until[addr] = now + 60.0
            self.log("t=%g" % now, "fourth wrong tag within 60 s: pair-key frames from this address ignored until t=%g" % (now + 60.0))

    def _established(self, sess, used, now):
        sess.established_at = now
        sess.own_epoch_at_est = self.resp.roster_epoch      # read only by a mutation of the draft 105 test (BEHIND_NOW)
        # K5P draft 76 (§5): "Established last" is the order in which this machine established them, one per step
        self.est_count = getattr(self, "est_count", 0) + 1
        sess.est_order = self.est_count
        sess.last_rx = now
        e = self.resp.roster.entries.get(self.peer.peer_id)
        if e is not None and e.kind == "hub":
            sess.peer_is_hub = True        # §6: no IP on a session with a hub, at the member's end too, whoever started it
        if sess.kind == "normal":
            if self.current is not None and self.current is not sess:
                self._make_previous(self.current, now)
            self.current = sess
            self.erase_restricted(now)
        elif sess.kind == "join":
            # K5P draft 64 (§4.9, §5): the newest join session is current; the one it replaces is previous
            # (KEEP_PREVIOUS, never renewed); a join session takes no restricted slot
            old = getattr(self, "join_current", None)
            if old is not None and old is not sess and not old.erased:
                self._make_previous(old, now)
                self.log("t=%g" % now, "the join session %s is previous: %s replaces it (§4.9)"
                         % (old.local_index.hex(), sess.local_index.hex()))
            self.join_current = sess
        elif sess.kind in ("restricted", "control-only"):
            key = "restricted-" + sess.role if sess.kind == "restricted" else sess.kind
            old = self.slot[key]
            if old is not None and old is not sess and not old.erased:
                old.erased = True               # §5: a newer one replaces an older one in its own slot only
                self.pk_session_erased(old)
            self.slot[key] = sess
        ping = self._pk_ping(now) if sess.kind == "restricted" else []
        if self.hold_pk:
            self.held = (sess, used)
            return ping
        out = ping + self.pk.handshake_completed(sess, used, now)
        self.had_counting = self.had_counting or self.counts_any()
        return out

    def _make_previous(self, old, now):
        old.prev_at = now
        self.previous.append(old)
        # §5 (draft 43): a stated limit: the 4 newest previous sessions with one peer; when a fifth becomes
        # previous the oldest is erased at once, whatever still arrives on it
        while len([x for x in self.previous if not x.erased]) > PREVIOUS_MAX:
            gone = next(x for x in self.previous if not x.erased)
            gone.erased = True
            self.previous.remove(gone)
            self.log("t=%g" % now, "erased the previous session %s: a fifth became previous (§5's limit of 4)"
                     % gone.local_index.hex())

    def control_session(self):
        """K5P draft 76, §5 "Which session carries a control frame" (not the pair-key frames, §8.4): between a joiner and
        a hub's invite the newest join session; else whichever of the current normal session and the control-only session
        became Established last; with neither, the restricted session Established first. A restricted session never
        carries one while a normal or a control-only session exists, however new it is (the security rule). "Last" and
        "first" are this machine's establishment order (est_order), not the clock: there is never a tie."""
        j = self.join_session()
        if j is not None:
            return j
        both = [s for s in (self.current, self.slot["control-only"]) if s is not None and not s.erased]
        if both:
            return max(both, key=lambda s: s.est_order)
        rs = [s for s in (self.slot["restricted-i"], self.slot["restricted-r"]) if s is not None and not s.erased]
        return min(rs, key=lambda s: s.est_order) if rs else None

    def overtaken(self, sess, now):
        """K5P draft 91 (§9.1): a normal session with the peer has become Established here (whoever initiated it) while
        this machine's own handshake is in AwaitResp. If that handshake's INIT names no pair key, or a key other than
        the one this machine would name now (§8.4 "A handshake names its key"), the handshake is erased, whichever
        peer_id is the greater. No give-up: no back-off starts and no count of give-ups moves. A handshake in AwaitAck
        is finished as before. Read once the CONF's step is done: after its biscuit has committed a pending key (O) and
        after what the session's becoming Established does to the keys (§8.4: R in Done names its previous key until a
        handshake completes with the new one), so 'that instant' is the end of that step."""
        hs = self.hs
        if hs is None or hs.state != "AwaitResp" or sess.kind != "normal":
            return False
        named = self.pk.named_key()
        would = named[1] if named else Z8
        if hs.pair_key_id != Z8 and hs.pair_key_id == would:
            return False
        self.log("t=%g" % now, "erased own handshake%s (AwaitResp): the normal session %s is Established and its INIT "
                 "names %s, where this machine would name %s (§9.1, K5P draft 91); no give-up, no back-off"
                 % (" %d" % hs.k if getattr(hs, "k", None) is not None else "", sess.local_index.hex(),
                    "no pair key" if hs.pair_key_id == Z8 else hs.pair_key_id.hex(),
                    "none" if would == Z8 else would.hex()))
        self.hs = None
        return True

    def ask_refresh(self, now):
        """R asked by hand to refresh the pair key: the pair-key machine's own first frame goes out (§8.3). The frame is
        the machine's, not a frame given by hand."""
        return self._send(self.pk.trigger(now), now)

    def send_control(self, frames, now):
        """Control frames (ctype, body) to the peer, on the session §5 names."""
        s = self.control_session()
        if s is None:
            self.log("t=%g" % now, "no session to carry %s: not sent" % ", ".join("0x%02x" % c for c, _b in frames))
            return []
        return self._send([(s, c, b) for c, b in frames], now)

    def hub_learns_suspended(self, now):
        """K5P draft 77, §4.9: a suspension of this hub itself is in force at it: every join session it holds is erased
        (current and previous, on a live invite or an ended one), with nothing sent on them first; while it is in force
        no join handshake is answered (Responder.joins_refused). Its invites are kept, with their bindings."""
        self.resp.suspended_here = True
        for x in sorted(self.live(), key=lambda x: x.local_index):
            if x.kind == "join":
                x.erased = True
                self.log("t=%g" % now, "erased the join session %s: a suspension of this hub is in force here (§4.9)"
                         % x.local_index.hex())
        self.join_current = None
        return []

    def hub_suspension_ended_here(self, now):
        """K5P draft 77, §4.9: the suspension is no longer in force at the hub: a join handshake on a live invite is
        answered as before (from the bound S_i only, if bound); nothing is owed and the hub starts nothing."""
        self.resp.suspended_here = False
        self.log("t=%g" % now, "the suspension of this hub is no longer in force here: joins are answered again (§4.9)")
        return []

    def join_session(self):
        """K5P draft 64 (§4.9): the join session frames go on: the newest, if it is live."""
        s = getattr(self, "join_current", None)
        return s if s is not None and not s.erased else None

    def join_done_delivered(self):
        """§4.9 (draft 64): a J_DONE has been delivered to this joiner, on any of its join sessions."""
        return any(x.kind == "join" and getattr(x, "role", None) == "i" and x.join_done for x in self.sessions.values())

    def counts_any(self):
        return any(PKM.counts(s) for s in self.live())

    def _pk_ping(self, now):
        """§8.5 (draft 50, 51): a restricted session with the peer became Established here; if the current session
        counts, one PK_PING on it at once, unless a packet sent on it since one last authenticated there is unanswered."""
        cur = self.current
        if cur is None or cur.erased or not PKM.counts(cur):
            return []
        if getattr(cur, "dead_from", None) is not None:
            self.log("t=%g" % now, "no PK_PING: a packet sent on the current session %s at t=%g is unanswered (§8.5)"
                     % (cur.local_index.hex(), cur.dead_from))
            return []
        self.log("t=%g" % now, "a restricted session became Established beside the current session %s, which counts: "
                               "PK_PING on it (§8.5)" % cur.local_index.hex())
        return [(cur, PKM.PK_PING, b"")]

    def sync_counting(self, now):
        """§8.4 (draft 50): the moment R's last normal or control-only session with O stops counting (erased, or
        dead) is the trigger's second form when a restricted session is Established. Returns the packets sent."""
        had, self.had_counting = self.had_counting, self.counts_any()
        if not had or self.had_counting or self.role != "R":
            return []
        frames = self.pk.counting_lost(now)
        if frames:
            self.log("t=%g" % now, "the last normal or control-only session stopped counting while a restricted session "
                                   "is Established: a trigger (§8.4)")
        return self._send(frames, now)

    def peer_suspended(self, now, removed=False):
        """K5P §2 (draft 45), §9 (L640): this machine learns that its peer is suspended (or removed). Every session
        with it is erased at once; at a hub, for a suspension (not a removal), only the pair key is kept, so the
        member's next handshake gets the door; anywhere else the pair keys are erased too."""
        e = self.resp.roster.entries[self.peer.peer_id]
        e.status = "removed" if removed else "suspended"
        for x in sorted(self.live(), key=lambda x: x.local_index):
            x.erased = True
            self.log("t=%g" % now, "erased the %s session %s: the peer is %s (§2)"
                     % (x.kind, x.local_index.hex(), e.status))
        self.current, self.previous = None, []
        for k in self.slot:
            self.slot[k] = None
        self._erase_handshake(now, "admit(peer) is no")
        if removed or not self.resp.is_hub:
            self.store.current = self.store.previous = self.store.pending = None
            self.log("t=%g" % now, "erased the pair keys (§9: a roster update that removes or suspends a peer)")
        else:
            self.log("t=%g" % now, "kept the pair key (§2: at a hub, only the pair key is kept)")
        return []

    def removed_from_roster(self, now, why="an entry removes it"):
        """Control §6.3 rule 6 and §2.4 (draft 139): in the step that removes this machine from the roster it holds, it
        erases every session, its handshake, its pair keys and its hint with the peer, a hub as any other; from then it
        admits no one, starts no handshake but a join's and answers none."""
        self.resp.roster.self_listed = False
        self.self_removed = True
        self.log("t=%g" % now, "it is removed from the roster it holds (%s): it admits no one, a hub included "
                               "(control §6.3 rule 6, draft 139)" % why)
        if self.erases_on_own_removal():
            for x in sorted(self.live(), key=lambda x: x.local_index):
                x.erased = True
                self.log("t=%g" % now, "erased the %s session %s: this machine is removed (§2.4)" % (x.kind, x.local_index.hex()))
            self.current, self.previous = None, []
            for k in self.slot:
                self.slot[k] = None
            self._erase_handshake(now, "this machine is removed")
            self.store.current = self.store.previous = self.store.pending = None
            self.hint = None
            self.log("t=%g" % now, "erased its pair keys and its hint with the peer (§2.4)")
        return []

    def erases_on_own_removal(self):
        """Control §2.4 (draft 139): the step that removes this machine erases what it holds with every peer."""
        return True

    def listed_again(self, now):
        """Control §9.2 step 7 (draft 139): a machine that joined again holds a roster that lists it (a new peer_id)."""
        self.resp.roster.self_listed = True
        self.self_removed = False
        self.log("t=%g" % now, "it holds a roster that lists it again (its join, §9.2 step 7): it admits as any member")
        return []

    def peer_taken_out(self, now, frames):
        """Control §2.4 (draft 140), K5P §2 (draft 102): this machine accepts an entry that takes the peer's peer_id out
        of the roster (a removal, or a replacement of its device key): in that step, after the save, it sends that entry
        and one HEAD after it (`frames`) on every session it holds with the peer, a hub's door with a suspended member
        too, and then erases them as for a removed peer."""
        out = []
        if self.sends_before_erase():
            for x in sorted(self.live(), key=lambda x: x.local_index):
                if not x.erased and x.kind != "join":
                    out += self._send([(x, c, b) for c, b in frames], now)
        return out + self.peer_suspended(now, removed=True)

    def sends_before_erase(self):
        """Control draft 140, K5P draft 102: the entry and a HEAD go to the machine it takes out, before the erase."""
        return True

    def _door(self, sess):
        """A control-only session at a hub with a member that is suspended, not removed (K5P §2's door)."""
        e = self.resp.roster.entries.get(self.peer.peer_id)
        return sess.kind == "control-only" and self.resp.is_hub and e is not None and e.status == "suspended"

    def peer_is_a_hub(self):
        e = self.resp.roster.entries.get(self.peer.peer_id)
        return e is not None and e.kind == "hub"

    def suspended_from_member(self):
        """K5P draft 75 (§2): while the suspension is in force at this machine, it starts and answers no handshake with
        a member that is not a hub."""
        return getattr(self, "self_suspended", False) and not self.peer_is_a_hub()

    def learns_suspended(self, now):
        """This member learns that it is suspended (the notice in force against it, which the hub sends on the
        door, control §7): from then its session with a hub is the door, seen from the member's end. K5P draft 75
        (§2, §9.3): with a member that is not a hub it erases every session and its pair key at that moment."""
        self.self_suspended = True
        if self.peer_is_a_hub():
            self.log("t=%g" % now, "learned that it is suspended: its session with the hub is the door (control §7)")
            return []
        self.erase_for_suspension(now)
        return []

    def erase_for_suspension(self, now):
        for x in sorted(self.live(), key=lambda x: x.local_index):
            x.erased = True
            self.log("t=%g" % now, "erased the %s session %s: a suspension is in force at this machine and the peer is "
                                   "not a hub (§2, draft 75)" % (x.kind, x.local_index.hex()))
        self.current, self.previous = None, []
        for k in self.slot:
            self.slot[k] = None
        self._erase_handshake(now, "a suspension is in force at this machine")
        self.erase_pair_keys_for_suspension(now)

    def erase_pair_keys_for_suspension(self, now):
        self.store.current = self.store.previous = self.store.pending = None
        self.log("t=%g" % now, "erased the pair keys with a member that is not a hub (§2, draft 75)")

    def _member_door(self, sess):
        e = self.resp.roster.entries.get(self.peer.peer_id)
        return getattr(self, "self_suspended", False) and e is not None and e.kind == "hub" and not sess.erased

    def erase_restricted(self, now):
        """§8.5, §9.3 (draft 34): every restricted session with the peer is erased at this
        end when a normal session with it becomes Established here."""
        for key in ("restricted-i", "restricted-r"):
            r = self.slot[key]
            if r is not None and not r.erased:
                r.erased = True
                self.log("t=%g" % now, "restricted session %s erased (a normal session is Established)" % r.local_index.hex())
                self.pk_session_erased(r)

    def pk_session_erased(self, sess):
        """§8.4: R in AwaitPK2 whose session is erased abandons; the trigger stays pending."""
        f = getattr(self.pk, "session_erased", None)
        if f is not None:
            f(sess)

    def release(self, now):
        sess, used = self.held
        self.hold_pk = False
        return self._send(self.pk.handshake_completed(sess, used, now), now)

    def _send(self, frames, now):
        out = []
        for sess, ctype, body in frames:
            n = self.msg_no.get(sess.local_index, 0)
            self.msg_no[sess.local_index] = n + 1
            if getattr(sess, "dead_from", None) is None:
                sess.dead_from = now            # a non-empty packet (§5); cleared when one authenticates
            out.append((CTYPE_NAMES.get(ctype, "0x%02x" % ctype), sess.seal(split(ctype, n, body)[0], lane=0, now=now)))
            self.log("t=%g" % now, "sent %s on the %s session %s" % (CTYPE_NAMES.get(ctype), sess.kind, sess.local_index.hex()))
        return out

    def _erase_handshake(self, now, why):
        """§9.1 (job 81): the control plane says admit(peer) is no: the handshake is erased."""
        if self.hs is not None:
            self.log("t=%g" % now, "erased the handshake %s (%s, §9.1)" % (self.hs.sender_index.hex(), why))
            self.hs.abandon(why)
            self.hs = None

    def admit_changed(self, answer, now):
        """§9.3 (job 81): admit(peer) became control-only on every path: each normal session with the peer is treated as
        restricted until it is yes again. K5P draft 69 (§2, §5): when it is yes again, a control-only session made so by
        the lease is a normal session from that moment."""
        for x in self.live():
            if x.kind == "normal":
                x.admit_limited = answer == "control-only"
        self.log("t=%g" % now, "admit(peer) is %s: normal sessions %s" % (
            answer, "treated as restricted (§9.3)" if answer == "control-only" else "as they are"))
        s = self.slot["control-only"]
        if answer == "yes" and s is not None and not s.erased and getattr(s, "by_lease", False):
            return self.promote(s, now)
        return []

    def promote(self, s, now):
        """K5P draft 69, §5 "A control-only session whose lease returns": a normal session from now, counted Established
        when its handshake completed. §5's rule says which is current: it is, unless a normal session that became
        Established after it exists; the one it replaces is previous from now (KEEP_PREVIOUS from now). The control-only
        slot is empty. Nothing is sent and no handshake started by the change; for §8.5 and §8.4 the moment is a normal
        session becoming Established."""
        s.kind = "normal"
        self.slot["control-only"] = None
        cur = self.current if self.current is not None and not self.current.erased else None
        if cur is None or cur.established_at <= s.established_at:
            if cur is not None:
                self._make_previous(cur, now)
            self.current = s
            where = "current"
        else:
            self._make_previous(s, now)
            where = "previous (a newer normal session is current)"
        self.log("t=%g" % now, "the control-only session %s is normal (its lease returned, draft 69): %s"
                 % (s.local_index.hex(), where))
        self.erase_restricted(now)
        self.promoted_at = getattr(self, "promoted_at", []) + [(now, s.local_index)]
        return []                    # nothing is sent because of the change (§8.4's triggers on it: not exercised here)

    def suspension_ended(self, now):
        """K5P draft 69, §2: at a hub, the suspension of a member ends here: its door session is erased (never made
        normal); the member's next handshake makes a normal session."""
        e = self.resp.roster.entries[self.peer.peer_id]
        e.status = "ok"
        for x in sorted(self.live(), key=lambda x: x.local_index):
            if x.kind == "control-only" and not getattr(x, "by_lease", True):
                self.erase_door(x, now)
        return []

    def erase_door(self, x, now):
        x.erased = True
        if self.slot["control-only"] is x:
            self.slot["control-only"] = None
        if self.current is x:
            self.current = None
        self.log("t=%g" % now, "erased the door session %s: the suspension ended (§2, draft 69)" % x.local_index.hex())

    def usable_for_data(self):
        c = self.current
        return c is not None and not c.erased and not c.limited()

    def hub_ip_refused(self, s, now):
        """§6 (K5P draft 75, as K5net ruled): a machine sends no IP on any session with a hub, ever, at either end;
        it is refused at the sender and counted (one that arrives is dropped and counted, 6/hub)."""
        if s is None or s.erased or not s.no_ip_with_hub():
            return False
        self.hub_ip_refusals = getattr(self, "hub_ip_refusals", 0) + 1
        self.log("t=%g" % now, "IP packet not sent on %s: a session with a hub carries no IP (§6; counted: %d)"
                 % (s.local_index.hex(), self.hub_ip_refusals))
        return True

    def send_data(self, pt, now):
        """§8.5 (job 81): a packet from the TUN for a peer with no usable normal session is never sent on a restricted
        (or limited) session; it is held, at most 32 packets for at most 2 s, and sent when a normal session is
        Established (flush_held). §6: none on a session with a hub."""
        if self.hub_ip_refused(self.current, now):
            return []
        if not self.usable_for_data():
            held = [h for h in getattr(self, "tun_held", []) if now - h[0] < TUN_HOLD_SECONDS]
            dropped = len(getattr(self, "tun_held", [])) - len(held)
            held.append((now, pt))
            while len(held) > TUN_HOLD_MAX:
                held.pop(0)
                dropped += 1
            self.tun_held = held
            self.log("t=%g" % now, "a packet from the TUN held: no normal session (%d held%s)" % (
                len(held), ", %d dropped" % dropped if dropped else ""))
            return []
        if pt and getattr(self.current, "dead_from", None) is None:
            self.current.dead_from = now
        return [("data", self.current.seal(pt, lane=0, now=now))]

    def flush_held(self, now):
        """The held packets still within their 2 s, sent on the normal session."""
        held = [h for h in getattr(self, "tun_held", []) if now - h[0] < TUN_HOLD_SECONDS]
        self.tun_held = []
        if not held or not self.usable_for_data():
            self.tun_held = held
            return []
        self.log("t=%g" % now, "%d held packet(s) sent on the normal session %s" % (len(held), self.current.local_index.hex()))
        out = []
        for _t, pt in held:
            out += self.send_data(pt, now)
        return out

    def tick(self, now):
        for s in self.live():
            age0 = getattr(s, "keys_at", None)          # K5P draft 84 (§5): the age counts from the keys
            age0 = getattr(s, "established_at", now) if age0 is None else age0
            if now - age0 >= REJECT_AFTER:
                s.erased = True
        for s in list(self.previous):
            # §5 (draft 20): 10 s from the later of the last authenticated packet and becoming previous
            if s.erased or now - max(s.last_rx, getattr(s, "prev_at", s.last_rx)) >= KEEP_PREVIOUS_IDLE:
                s.erased = True
                self.previous.remove(s)
        if self.current is not None and self.current.erased:
            self.current = None
        out = self.sync_counting(now)
        return out + self._send(self.pk.tick(now), now)


class Net:
    """Delivers packets between two machines in FIFO order; `lose(sender, desc)`
    drops a packet; every delivery is recorded."""

    def __init__(self, a, b):
        self.m = {a.name: a, b.name: b}
        self.other = {a.name: b.name, b.name: a.name}
        self.trace = []

    def run(self, frm, pkts, now, lose=None, upto=None):
        q = [(frm, d, p) for d, p in pkts]
        while q:
            src, desc, pkt = q.pop(0)
            dst = self.other[src]
            lost = bool(lose and lose(src, desc))
            self.trace.append(OrderedDict([("t", now), ("from", src), ("to", dst), ("what", desc),
                                           ("lost", lost), ("packet", pkt)]))
            if lost:
                continue
            for d, p in self.m[dst].receive(desc, pkt, now):
                q.append((dst, d, p))


def pair(suite=SUITE):
    """Machine A holds §10's initiator identity, B the responder's."""
    I, R = V.identities()
    roster = V.roster_of(I, R)
    A = Machine("A", I, R, roster, addr=F.src)
    B = Machine("B", R, I, roster, addr=F.other_src)
    A.peer_addr, B.peer_addr = B.addr, A.addr
    return A, B, Net(A, B)


def v1_v8(lose_pk3=False):
    """V1 (with its per-phase packets) then V8 in V1's session, as §10's run.
    Optionally PK3 is lost (V9). Returns A, B, net."""
    A, B, net = pair()
    assert B.role == "R" and A.role == "O"
    B.set_inputs(hs_inputs(1), ex_inputs(1))
    A.set_inputs(hs_inputs(1), ex_inputs(1))
    B.hold_pk = True
    net.run("A", A.initiate(1, 0.0), 0.0)
    sa = A.sessions[F.index_i]
    sb = B.sessions[F.index_r]
    V.side_record(sa, sb)                       # a side record only (draft 19): the session is untouched
    net.run("B", B.release(0.2), 0.2, lose=(lambda s, d: d == "PK3") if lose_pk3 else None)
    return A, B, net


def _live_slot(m, key):
    s = m.slot[key]
    return s.local_index if s is not None and not s.erased else None


def sessions_view(m):
    return OrderedDict([("current", m.current.local_index if m.current else None),
                        ("previous", [s.local_index for s in m.previous if not s.erased]),
                        ("restricted slot, initiated here", _live_slot(m, "restricted-i")),
                        ("restricted slot, initiated by the peer", _live_slot(m, "restricted-r")),
                        ("control-only slot", _live_slot(m, "control-only")),
                        ("live", [(s.local_index, s.kind) for s in m.live()])])


def keys_view(m):
    st = m.store
    return OrderedDict([("role", m.role), ("state", m.pk.state),
                        ("current", st.current[1] if st.current else None),
                        ("previous", st.previous[1] if st.previous else None),
                        ("pending", st.pending[1] if st.pending else None)])


# ------------------------------------------------------------------ N10, N11

def n11_inputs(A, B, net, conf_b, ack_b):
    """Every input N11's handshake uses, and a check that they are enough: the INIT, RESP,
    CONF and ACK are rebuilt from these values alone, with no Machine, and must be equal."""
    k = 3
    inp = hs_inputs(k)
    assert Identity(s=B.me.s, kem_seed=F.kem_seed_static_r, ed_pub=B.me.ed_pub, mldsa_pub=B.me.mldsa_pub).ekS == B.me.ekS
    assert Identity(s=A.me.s, kem_seed=F.kem_seed_static_i, ed_pub=A.me.ed_pub, mldsa_pub=A.me.mldsa_pub).ekS == A.me.ekS
    pk, pkid = B.pk.named_key()
    assert A.store.find(pkid)[0] == "current"
    tr = lambda w: [e for e in net.trace if e["what"] == w][-1]
    init_e, resp_e = tr("INIT"), tr("RESP")
    t = init_e["t"]
    # the rebuild
    ini = Initiator(suite=SUITE, network_id=F.network_id, me=B.me, S_r=A.me.S,
                    e_i=inp["e_i"], kem_seed=inp["kem_seed"], sender_index=inp["index_i"],
                    roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2,
                    pair_key_id=pkid, pair_key=pk, dest="peer")
    store = PairKeyStore()
    store.current = (pk, pkid)
    resp = Responder(me=A.me, network_id=F.network_id, roster=V.roster_of(A.me, B.me),
                     rand=F.FixedRand({"bk": F.bk, "rk": F.rk, "index_r": inp["index_r"], "e_r": inp["e_r"], "kem_m": inp["m"]}),
                     roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_max=2,
                     pair_keys={B.me.peer_id: store})
    init = ini.init_packet()
    rp = resp.handle_init(init, B.addr, t)[0][0]
    _, conf = ini.process_resp(rp)
    ack = resp.handle_conf(conf, B.addr, t)[0][0]
    assert (init, rp, conf, ack) == (init_e["packet"], resp_e["packet"], conf_b, ack_b), "N11's inputs do not rebuild its packets"
    return OrderedDict([
        ("what", "the handshake whose CONF is replayed: handshake %d, B (the responder identity of §10 set 1, role R) initiates to "
                 "A (the initiator identity of §10 set 1, role O), after the V1 and V8 run; A answers as responder. "
                 "These values alone rebuild its INIT, RESP, CONF and ACK (checked)" % k),
        ("suite", SUITE), ("network_id", F.network_id), ("roster_epoch", F.roster_epoch), ("roster_head", F.roster_head),
        ("lanes offered (B) and lanes_max (A)", 2),
        ("B: static X25519 s", B.me.s), ("B: S", B.me.S), ("B: static ML-KEM seed d||z", F.kem_seed_static_r),
        ("B: ed25519_pub", B.me.ed_pub), ("B: mldsa_pub", "%d bytes, as in §10 set 1" % len(B.me.mldsa_pub)), ("B: peer_id", B.me.peer_id),
        ("A: static X25519 s", A.me.s), ("A: S", A.me.S), ("A: static ML-KEM seed d||z", F.kem_seed_static_i),
        ("A: ed25519_pub", A.me.ed_pub), ("A: mldsa_pub", "%d bytes, as in §10 set 1" % len(A.me.mldsa_pub)), ("A: peer_id", A.me.peer_id),
        ("roster", "A and B, both members, as in §10 set 1"),
        ("B (initiator): e_i", inp["e_i"]), ("B: ephemeral ML-KEM seed", inp["kem_seed"]), ("B: sender_index", inp["index_i"]),
        ("B: pair_key_id named (V8's key)", pkid), ("pair_key (V8's, current at both)", pk),
        ("A (responder): e_r", inp["e_r"]), ("A: encapsulation randomness m", inp["m"]), ("A: index_r", inp["index_r"]),
        ("A: bk", F.bk), ("A: rk", F.rk), ("A: biscuit_no", 1),
        ("A: pair keys held for B", "current = V8's key; no previous, no pending"),
        ("not under load; no cookie held, mac2 zeros", True),
        ("B's address", B.addr), ("A's address", A.addr),
        ("t: INIT, RESP, CONF, ACK", t), ("t: the replayed CONF", 3.0),
        ("A's own handshake", "handshake 2 (§10's second handshake: e_i, ephemeral KEM seed and index of that set), A to B, "
                              "started by hand at t = 2 s: after B's CONF created the normal session at t = %g s, and before the replay at t = 3 s. "
                              "So LK1's abandonment rule never meets it: no CONF that creates a session arrives while it is in AwaitResp" % t),
        ("INIT", init), ("RESP", rp)])

def n10_n11():
    out = OrderedDict([("id", "N10, N11")])
    # N10: A (greater peer_id) is in AwaitResp to B when B's INIT arrives.
    A, B, net = v1_v8()
    A.set_inputs(hs_inputs(3))
    B.set_inputs(hs_inputs(2))
    ia = A.initiate(2, 1.0)
    assert A.me.peer_id > B.me.peer_id
    ib = B.initiate(3, 1.0)
    rb = A.receive("INIT", ib[0][1], 1.0)
    assert rb[0][0] == "RESP" and A.hs is not None and A.hs.state == "AwaitResp"
    ra = B.receive("INIT", ia[0][1], 1.0)
    conf = A.receive("RESP", ra[0][1], 1.0)
    assert conf[0][0] == "CONF"
    out["N10"] = OrderedDict([("input", "an INIT from B while A's handshake to B is in AwaitResp; A's peer_id is greater"),
                              ("required", "RESP sent; own handshake unchanged; own RESP still accepted afterwards"),
                              ("observed", "RESP sent; A's handshake stayed in AwaitResp; A's own RESP then accepted (CONF sent)")])
    # N11: a replayed CONF equal to the live session's, while A has a handshake outstanding.
    A, B, net = v1_v8()
    A.set_inputs(hs_inputs(3))
    net.run("B", B.initiate(3, 1.0), 1.0)           # B -> A: a session whose CONF A has seen
    conf_b = [e["packet"] for e in net.trace if e["what"] == "CONF"][-1]
    ack_b = [e["packet"] for e in net.trace if e["what"] == "ACK"][-1]   # A's ACK when the session was created
    ia = A.initiate(2, 2.0)                          # A now has a handshake outstanding (AwaitResp), started after the CONF of 1 s
    before = sessions_view(A)
    ctr = lambda: [(s.local_index, [(t.phase, t.counter) for t in s.tx]) for s in A.live()]
    ctr_before = ctr()
    r = A.receive("CONF", conf_b, 3.0)
    assert ctr() == ctr_before                       # no counter moved
    assert r[0][0] == "ACK" and A.hs is not None and A.hs.state == "AwaitResp" and sessions_view(A) == before
    assert r[0][1] == ack_b                          # draft 29: the same bytes; nothing sealed
    out["N11"] = OrderedDict([("input", "a replay of B's CONF of the live session, while A's own handshake to B is in AwaitResp"),
                              ("required", "the same ACK as when the session was created, byte for byte; nothing sealed; no state change; "
                                           "own outstanding handshake not abandoned"),
                              ("observed", "ACK sent, byte for byte the ACK A sent when the session was created (counter 0); nothing sealed; "
                                           "sessions unchanged (counters included); A's handshake, started at t = 2 s, still in AwaitResp"),
                              ("CONF", conf_b), ("ACK at creation", ack_b), ("ACK sent for the replay", r[0][1])])
    out["N11"]["fixed inputs"] = n11_inputs(A, B, net, conf_b, ack_b)
    return out


# ------------------------------------------------------------------ N34 (b) and (c) (attackers holding one X25519 key)

class Impostor:
    """Holds a victim's X25519 static key and nothing else (not its pair key,
    not its ML-KEM key): it can complete only a restricted handshake."""

    def __init__(self, victim, target):
        fake = Identity(s=victim.s, kem_seed=ST.state(ST.IMPOSTOR_SEED, rep(0x3E, 64)), ed_pub=victim.ed_pub, mldsa_pub=victim.mldsa_pub)
        self.me, self.target = fake, target

    def handshake(self, net_target, k, now, src=None, ex=None):
        inp = hs_inputs(k)
        net_target.set_inputs(hs_inputs(k), ex)
        ini = Initiator(suite=SUITE, network_id=F.network_id, me=self.me, S_r=self.target.S, e_i=inp["e_i"],
                        kem_seed=inp["kem_seed"], sender_index=inp["index_i"], roster_epoch=7,
                        roster_head=F.roster_head, lanes_offered=2)
        (_, resp), = net_target.receive("INIT", ini.init_packet(), now, src=src)
        sess, conf = ini.process_resp(resp)
        out = net_target.receive("CONF", conf, now, src=src)
        ini.on_session_packet(out[0][1], now)
        return sess, out[1:]


N34B_BODY = b"pass stand-in"


def n34bc():
    """N34 (b) and (c), stepped (§10). N34 (a), N42, N43 and N44 are clocked since draft 52 (clockneg.py)."""
    out = OrderedDict([("id", "N34 (b), N34 (c)")])
    from .primitives import KEM_encaps
    # N34 (c): the impostor's PK1 is sent while a real exchange is between PK2 and PK3.
    A, B, net = v1_v8()
    A.set_inputs(hs_inputs(2)); B.set_inputs(hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    A.set_inputs(ex=ex_inputs(2)); B.set_inputs(ex=ex_inputs(2))
    (d1, real_pk1), = B.ask_refresh(100.0)
    (d2, real_pk2), = A.receive("PK1", real_pk1, 100.0)
    assert A.pk.state == "AwaitPK3"
    pending = A.store.pending
    imp = Impostor(B.me, A.me)
    sess, _f = imp.handshake(A, 3, 100.01)
    ct, _ss = KEM_encaps(A.me.ekS, ST.state("the impostor's encapsulation randomness for its PK1 (32 bytes)", rep(0x7F, 32)))
    imp_pk1 = rep(0x7E, 8) + ct
    assert A.receive("PK1", sess.seal(split(PKM.PK1, 0, imp_pk1)[0], lane=0), 100.01) == []
    assert A.store.pending == pending and A.pk.state == "AwaitPK3"
    (d3, real_pk3), = B.receive("PK2", real_pk2, 100.02)
    r = A.receive("PK3", real_pk3, 100.02)
    assert r[0][0] == "PK_ACK" and A.store.current == B.store.current == pending
    out["N34 (c)"] = OrderedDict([
        ("input", "a real refresh in a normal session: R (B) sent PK1, O (A) answered PK2 and is in AwaitPK3; then an impostor holding only B's X25519 key "
                  "opens a restricted session at A and sends a PK1 with a new xid before the real PK3 arrives"),
        (HG.KEY, [HG.given(100.01, "the impostor", PKM.PK1, imp_pk1, "its restricted session at A", msg_no=0,
                           built_from="xid 7e x 8, then ct_R = Encaps(A's ekS) with the encapsulation's 32 bytes 7f x 32")]),
        ("required", "O ignores that PK1 and keeps its pending key; the real PK3 commits it"),
        ("observed", "A ignored the impostor's PK1; its pending key and state were unchanged; the real PK3 committed it (PK_ACK sent)")])
    # N34 (b): only a control-only session exists; a control frame (PASS stand-in) still arrives on it.
    A, B, net = v1_v8()
    roster = A.resp.roster
    roster.entries[A.me.peer_id].admit_answer = "control-only"
    roster.entries[B.me.peer_id].admit_answer = "control-only"
    A.set_inputs(hs_inputs(2)); B.set_inputs(hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    co = B.slot["control-only"]
    assert co is not None
    imp = Impostor(A.me, B.me)
    for j in range(3):
        imp.handshake(B, 3 + j, 10.0 + 10 * j)
    sa = A.sessions[hs_inputs(2)["index_i"]]
    pkt = sa.seal(split(0x10, 9, N34B_BODY)[0], lane=0)
    B.receive("frame 0x10", pkt, 40.0)
    assert not co.erased and B.slot["control-only"] is co and B.delivered[-1][1] == "control"
    out["N34 (b)"] = OrderedDict([
        ("input", "only a control-only session A-B (the lease has run out); an impostor holding A's X25519 key opens restricted sessions at B every 10 s; A sends a control frame (ctype 0x10, a PASS stand-in)"),
        (HG.KEY, [HG.given(40.0, "A", 0x10, N34B_BODY, "its control-only session with B", msg_no=9,
                           frame=split(0x10, 9, N34B_BODY)[0])]),
        ("required", "the control-only session is untouched and the frame arrives on it"),
        ("observed", "the control-only slot kept its session; the frame was delivered")])
    return out


def n34b():
    """A machine that lost its pair keys (B, the refresher, reimaged) handshakes restricted while A (O)
    still holds a normal session made with B's old process."""
    A, B, net = v1_v8()
    A.set_inputs(hs_inputs(2)); B.set_inputs(hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    stale = A.current
    assert stale.kind == "normal"
    # B is reimaged: a new process with the same roster identity, no pair keys, no sessions.
    B2 = Machine("B", B.me, A.me, B.resp.roster, addr=B.addr)
    B2.peer_addr = A.addr
    net = Net(A, B2)
    A.set_inputs(hs_inputs(3)); B2.set_inputs(hs_inputs(3), ex_inputs(2))
    n0 = len(net.trace)
    net.run("B", B2.initiate(3, 10.0), 10.0)
    first = [e["what"] for e in net.trace[n0:]]
    assert first == ["INIT", "RESP", "CONF", "ACK", "PK1"] and A.pk.ignored == 1 and A.pk.state == "Idle"
    # R's PK1 is resent (T: 0.5 s doubling to 8 s) and ignored each time; R abandons at 30 s and erases the restricted session.
    resent = 0
    for t in (10.5, 11.5, 13.5, 17.5, 25.5, 33.5, 40.0):
        A.tick(t)
        for d, p in B2.tick(t):
            resent += 1
            assert A.receive(d, p, t) == []
    assert B2.pk.state == "Idle" and B2.pk.trigger_pending and A.pk.ignored == 1 + resent
    # A's stale normal session reaches REJECT_AFTER (created at 1 s) and is erased.
    A.tick(181.0); B2.tick(181.0)
    assert stale.erased and not any(s.kind == "normal" for s in A.live())
    A.set_inputs(hs_inputs(4), ex_inputs(3)); B2.set_inputs(hs_inputs(4), ex_inputs(3))
    n1 = len(net.trace)
    net.run("B", B2.initiate(4, 190.0), 190.0)
    assert [e["what"] for e in net.trace[n1:]] == ["INIT", "RESP", "CONF", "ACK", "PK1", "PK2", "PK3", "PK_ACK"]
    assert A.store.current == B2.store.current and A.pk.state == "Idle" and B2.pk.state == "Idle"
    return OrderedDict([
        ("id", "N34b (b)"),
        ("input", "after V1 and V8 and a normal session A-B made at 1 s (handshake 2), B (R) is reimaged and loses its pair keys; "
                  "at 10 s it handshakes restricted (handshake 3) and starts exchange 2; at 190 s, after A's stale normal session has passed REJECT_AFTER, "
                  "it handshakes again (handshake 4) and starts exchange 3"),
        ("required", "(b) O sends nothing: O ignores its PK1 until that session is erased, at most 180 s after it was created; the next exchange after that commits. Nothing else is disturbed"),
        ("draft 36", "A sends nothing on its stale session here, so it never dies (§8.4's stated limit); N34b (a), where A sends, is in n34d-n34b-n47-n49-dead-session"),
        ("observed", "A ignored B's PK1 and its %d resends; B abandoned exchange 2 at 30 s; A's stale session was erased at 181 s; exchange 3 at 190 s committed" % resent),
        ("trace", net.trace), ("A events", A.events), ("B events", B2.events),
        ("keys at the end", OrderedDict([("A (O)", keys_view(A)), ("B (R)", keys_view(B2))]))])


STEPPED = ("Stepped by hand, as §10 allows for these rows: each record states its instants, and no timer runs between them. "
           "So each is an ORDERED SUBSET of what a clocked run would send: the machine here runs no resend, keepalive or "
           "session timer except where the record steps one, and no §8.5 handshake after a commit; a record that ends at a "
           "commit ends there. The clocked negatives (§10, draft 52: "
           "N34 (a), N34 (d), N34b, N42 to N44, N47 to N50, N58, N59) are in n34a-n42-n43-n44-clocked, "
           "n34d-n34b-n47-n49-dead-session, n50-long-cut, n58-cookie-after-restart and n59-dead-current-session")

SETS = [("n-scenarios", lambda: OrderedDict([("how these are run", STEPPED), ("N10, N11", n10_n11()),
                                             ("N34 (b), N34 (c)", n34bc()),
                                             ("N34 (a), N42, N43, N44", "moved, on the clock (§10, draft 52): n34a-n42-n43-n44-clocked"),
                                             ("N34b (b)", "moved, on the clock (§10 lists N34b among the clocked negatives): "
                                                          "n34d-n34b-n47-n49-dead-session")]))]
