"""The transport packet (§6) and a session's send and receive state."""

from .primitives import HKDF, AEAD_seal
from .keyupdate import LaneSender, LaneReceiver, lane_secret0, nonce_for
from .wire import T_DATA, le32, le64, rd32, rd64, Drop

HDR = 16
TAG = 16
CTRL_MARKER = b"\x00K5C"

CLASS_IP, CLASS_STREAM, CLASS_LATENCY, CLASS_RESERVED = 0, 1, 2, 3
FLAG_PROBE = 0x04

FAIL_LIMIT = {1: 1 << 52, 2: 1 << 36}   # §7 integrity limit by suite


def session_secrets(ck, th):
    """§4.5: (c_i2r, c_r2i, exporter) = HKDF(salt = ck, ikm = th, out = 96)."""
    okm = HKDF(ck, th, 96)
    return okm[:32], okm[32:64], okm[64:]


def pad16(pt):
    """§6: plaintext padded with zeros to a multiple of 16 bytes."""
    return pt + b"\x00" * ((16 - len(pt) % 16) % 16)


def header(flags, lane, phase, receiver_index, counter):
    return bytes([T_DATA, flags, lane, phase & 0xFF]) + receiver_index + le64(counter)


def classify(flags, lane, pt):
    if flags & FLAG_PROBE:
        return "probe"
    if pt == b"":
        return "empty"
    # §8.1 (draft 20): the marker makes a control frame only in a class 0 packet on lane 0.
    if pt[:4] == CTRL_MARKER and (flags & 3) == CLASS_IP and lane == 0:
        return "control"
    return "ip"


# K5P §4.9's list (ctype values from the control spec §8.1, §9.2 and the paths spec §7.1)
J_HELLO, J_NONCE, J_REVEAL, J_DONE, J_REFUSED = 0x20, 0x21, 0x22, 0x23, 0x24
CAND, CAND_ACK = 0x30, 0x31
JOIN_UP = (J_HELLO, J_REVEAL)
JOIN_DOWN = (J_NONCE, J_DONE, J_REFUSED)
JOIN_EITHER = (CAND, CAND_ACK)
# after J_DONE (K5P draft 61): GET_ENTRIES from the joiner; ENTRY, ENTRY_BIG and HEARTBEAT from the hub; GET_PART/ENTRY_PART
# either way (ask and part share one ctype)
JOIN_UP_AFTER = (0x11,)
JOIN_DOWN_AFTER = (0x12, 0x26, 0x13)
JOIN_EITHER_AFTER = (0x27,)


class Session:
    """One session, at one end. `role` is 'i' (this end initiated) or 'r'.

    kind: 'normal', 'restricted', 'control-only' or 'join' (§6, §8.5).
    """

    def __init__(self, *, suite, role, ck, th, lanes, local_index, remote_index,
                 kind="normal", peer_is_hub=False, principal=None, biscuit_no=None, tap=True):
        """K5P draft 63 (§4.5, §7): c_i2r, c_r2i and the exporter are used to derive every lane's ls[0] of both
        directions here, at once, and are then erased; each lane keeps what §7 lets it keep. `tap`: the vector
        printers' copies of c_i2r, c_r2i, the exporter and the lanes' ls[0] (`self.tap`), which no part of the machine
        reads; the properties below give them to the printers."""
        self.suite = suite
        self.role = role
        self.th = th
        c_i2r, c_r2i, exporter = session_secrets(ck, th)
        self.lanes = lanes
        self.local_index = local_index
        self.remote_index = remote_index
        self.kind = kind
        self.peer_is_hub = peer_is_hub
        self.principal = principal
        self.biscuit_no = biscuit_no
        self.failures = 0
        self.erased = False
        self.counted_drops = []
        send_c, recv_c = (c_i2r, c_r2i) if role == "i" else (c_r2i, c_i2r)
        send_ls0 = [lane_secret0(send_c, L) for L in range(lanes)]
        recv_ls0 = [lane_secret0(recv_c, L) for L in range(lanes)]
        # Counter 0 of lane 0 in the initiator's direction is CONF's (§4.5).
        self.tx = [LaneSender(suite, send_ls0[L], first_counter=1 if (role == "i" and L == 0) else 0)
                   for L in range(lanes)]
        self.rx = [LaneReceiver(suite, recv_ls0[L]) for L in range(lanes)]
        self.tap = ({"c_i2r": c_i2r, "c_r2i": c_r2i, "exporter": exporter, "send_ls0": send_ls0, "recv_ls0": recv_ls0}
                    if tap else None)
        del c_i2r, c_r2i, exporter, send_c, recv_c, send_ls0, recv_ls0      # draft 63: erased; none kept by the machine
        if role == "r":
            self.rx[0].mark_used(0)
        self.ack_times = []
        self.join_done = False     # a join session: the hub has sent J_DONE (the hub on sending it, the joiner on taking it)
        self.hub_end = False       # job 81: this end is a hub (§6: no IP on a session with a hub, in both directions)
        self.admit_limited = False  # job 81: admit became control-only on every path (§9.3): treated as restricted

    def forget_ls0(self):
        """The vector tap off: no printer's copy is kept either."""
        self.tap = None

    def _tapped(self, name):
        return None if self.tap is None else self.tap[name]

    # the vector printers' copies (draft 63: the machine itself holds none of these once the session is made)
    c_i2r = property(lambda self: self._tapped("c_i2r"))
    c_r2i = property(lambda self: self._tapped("c_r2i"))
    exporter = property(lambda self: self._tapped("exporter"))
    send_ls0 = property(lambda self: self._tapped("send_ls0"))
    recv_ls0 = property(lambda self: self._tapped("recv_ls0"))

    def join_ctype_ok(self, ctype, from_joiner):
        """K5P §4.9 (draft 61): what a join session carries, each in its direction. From the joiner: J_HELLO, J_REVEAL;
        after J_DONE, GET_ENTRIES. From the hub: J_NONCE, J_DONE, J_REFUSED; after J_DONE, ENTRY, ENTRY_BIG, HEARTBEAT.
        Either way: CAND, CAND_ACK; after J_DONE, GET_PART/ENTRY_PART. "After J_DONE" is this end's own: the hub from
        sending one on this session, the joiner from taking one."""
        allowed = set(JOIN_UP if from_joiner else JOIN_DOWN) | set(JOIN_EITHER)
        if self.join_done:
            allowed |= set(JOIN_UP_AFTER if from_joiner else JOIN_DOWN_AFTER) | set(JOIN_EITHER_AFTER)
        return ctype in allowed

    def join_may_send(self, ctype):
        """§4.9: a frame the session does not carry is refused at the sender too (not sent, counted). The joiner is always
        the initiator: the hub never initiates on a join session."""
        return self.join_ctype_ok(ctype, from_joiner=self.role == "i")

    # -- sending --

    def seal(self, plaintext, *, lane=0, flags=0, now=0.0, policy=True):
        """With policy=False the sender's §4.9 check is skipped: a record uses it to force a refused frame onto the wire."""
        if self.erased:
            raise Drop("9.3", "session erased")
        if self.kind == "join" and classify(flags, lane, plaintext) == "control":
            if policy and not self.join_may_send(plaintext[4]):
                self.counted_drops.append(("4.9/ctype-send", plaintext[4]))
                raise Drop("4.9/ctype", "ctype 0x%02X is not sent on a join session %s" % (
                    plaintext[4], "after J_DONE" if self.join_done else "before J_DONE"))
            if self.role == "r" and plaintext[4] == J_DONE:
                self.join_done = True
        if not 0 <= lane < self.lanes:
            raise ValueError("lane out of range")
        phase, counter, key, iv = self.tx[lane].take(now)
        hdr = header(flags, lane, phase, self.remote_index, counter)
        return hdr + AEAD_seal(self.suite, key, nonce_for(iv, counter), hdr, pad16(plaintext))

    # -- receiving --

    def class_refused(self, cls):
        """§6: v1 drops class 1 and class 3 before decryption."""
        return cls in (CLASS_STREAM, CLASS_RESERVED)

    def limited(self):
        """§6, §9.3: a restricted, control-only or join session, or a normal one whose admit became control-only on
        every path (job 81): class 0 on lane 0, empty, a frame or a probe, only."""
        return self.kind in ("restricted", "control-only", "join") or self.admit_limited

    def no_ip_with_hub(self):
        """§6: a session with a hub carries no IP, in both directions: at the member's end and at the hub's."""
        return self.peer_is_hub or self.hub_end

    def _fail(self):
        self.failures += 1
        if self.failures >= FAIL_LIMIT[self.suite]:
            self.erased = True

    def open(self, pkt, now=0.0, policy=True):
        """§6 receive. Returns (kind, plaintext) where kind is 'empty',
        'control', 'probe' or 'ip'; raises Drop otherwise. With
        policy=False the after-authentication rules are not applied (vectors
        use it to show what a limited session authenticates and then drops)."""
        if self.erased:
            raise Drop("9.3", "session erased")
        if len(pkt) < HDR + TAG or pkt[0] != T_DATA:
            raise Drop("6/len", "short or wrong type")
        flags, lane, phase = pkt[1], pkt[2], pkt[3]
        cls = flags & 3
        if flags & ~0x07:
            raise Drop("6/reserved", "reserved flag bits")
        if self.class_refused(cls):
            raise Drop("6/class", "class 1 or 3")
        if lane >= self.lanes:
            raise Drop("6/lane", "lane out of range")
        if pkt[4:8] != self.local_index:
            raise Drop("6/index", "not this session")
        counter = rd64(pkt, 8)
        pt = self.rx[lane].open(phase, counter, pkt[:HDR], pkt[HDR:], now, on_fail=self._fail)
        what = classify(flags, lane, pt)
        if not policy:
            return what, pt
        # Policy after authentication (§6): dropped and counted.
        limited = self.limited()
        if limited:
            if not (cls == CLASS_IP and lane == 0 and what in ("empty", "control", "probe")):
                self.counted_drops.append(("6/limited", cls, lane, what))
                raise Drop("6/limited", "not allowed on a %s session" % self.kind)
        if self.kind == "join" and what == "control" and not self.join_ctype_ok(pt[4], from_joiner=self.role == "r"):
            self.counted_drops.append(("4.9/ctype", pt[4]))
            raise Drop("4.9/ctype", "ctype 0x%02X is not carried on a join session %s" % (
                pt[4], "after J_DONE" if self.join_done else "before J_DONE"))
        if self.kind == "join" and what == "control" and self.role == "i" and pt[4] == J_DONE:
            self.join_done = True
        if self.no_ip_with_hub() and (cls == CLASS_LATENCY or (cls == CLASS_IP and what == "ip")):
            self.counted_drops.append(("6/hub", cls, lane, what))
            raise Drop("6/hub", "no IP on a session with a hub")
        return what, pt
