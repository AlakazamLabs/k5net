"""The handshake (§3, §4.1-§4.5, §4.7, §4.9): the symmetric state, INIT,
RESP and CONF, the biscuit, cookies, and the initiator's side.

The responder's side, with its budgets and filters, is in responder.py.
"""

import copy

from .primitives import (HASH, HKDF, MAC, hkdf_extract, hkdf_expand, ct_eq, DH, DHAbort,
                         x25519_public, AEAD_seal, AEAD_open, XAEAD_seal, XAEAD_open,
                         KEM_keygen, KEM_encaps, KEM_decaps, SUITE_NAMES, mlkem)
from .keyupdate import lane_secret0, key_iv, nonce_for
from .transport import Session, session_secrets
from .wire import (u8, le32, le64, rd64, Z8, Z16, Z32, Drop, VERSION,
                   T_INIT, T_RESP, T_COOKIE, T_CONF, T_COOKIE_REQ)

INIT_LEN = 1400
RESP_LEN = 1372
CONF_LEN = 184
COOKIE_LEN = 64
COOKIE_REQ_LEN = 64
BISCUIT_LEN = 152
P1_LEN = 64
P2_LEN = 24


# ---------------------------------------------------------------- §2

def peer_id(ed_pub, mldsa_pub):
    """§2: HASH("k5p id" ‖ device_ed25519_pub[32] ‖ device_mldsa_pub[1952])[0..16]."""
    assert len(ed_pub) == 32 and len(mldsa_pub) == 1952
    return HASH(b"k5p id" + ed_pub + mldsa_pub)[:16]


class Identity:
    """A machine's roster identity and static keys (§2)."""

    def __init__(self, *, s, kem_seed, ed_pub, mldsa_pub):
        self.s = s
        self.S = x25519_public(s)
        self.ekS, self.dkS = KEM_keygen(kem_seed)
        self.ed_pub = ed_pub
        self.mldsa_pub = mldsa_pub
        self.peer_id = peer_id(ed_pub, mldsa_pub)


# ---------------------------------------------------------------- §3

def protocol_name(suite):
    return b"K5P_IKhfs_psk2_25519+MLKEM768_" + SUITE_NAMES[suite] + b"_SHA256/2"


class SymState:
    """§3. `trace`, if a list, records (step, h, ck) after every mix step."""

    def __init__(self, suite, trace=None):
        self.suite = suite
        self.ck = None
        self.h = None
        self.k = None
        self.n = 0
        self.trace = trace

    def _t(self, step, **extra):
        if self.trace is not None:
            e = {"step": step, "h": self.h.hex(), "ck": self.ck.hex()}
            e.update({k: v.hex() if isinstance(v, bytes) else v for k, v in extra.items()})
            self.trace.append(e)

    @classmethod
    def initialise(cls, suite, network_id, S_r, trace=None):
        st = cls(suite, trace)
        st.h = HASH(protocol_name(suite))
        st.ck = st.h
        st._t("init: h = ck = HASH(name)", name=protocol_name(suite))
        st.mix_hash(b"k5p1" + u8(VERSION) + u8(suite) + network_id, "prologue")
        st.mix_hash(S_r, "S_r")
        return st

    def copy(self, trace=None):
        c = copy.copy(self)
        c.trace = trace
        return c

    def mix_hash(self, x, label="MixHash"):
        self.h = HASH(self.h + x)
        self._t("MixHash(%s)" % label)

    def mix_key(self, x, label="MixKey"):
        okm = HKDF(self.ck, x, 64)
        self.ck, self.k = okm[:32], okm[32:]
        self.n = 0
        self._t("MixKey(%s)" % label, k=self.k)

    def mix_key_and_hash(self, x, label="psk"):
        okm = HKDF(self.ck, x, 96)
        self.ck, t, self.k = okm[:32], okm[32:64], okm[64:]
        self.h = HASH(self.h + t)
        self.n = 0
        self._t("MixKeyAndHash(%s)" % label, k=self.k, t=t)

    def _nonce(self):
        return b"\x00\x00\x00\x00" + le64(self.n)

    def encrypt_and_hash(self, p, label="field"):
        c = AEAD_seal(self.suite, self.k, self._nonce(), self.h, p)
        self.n += 1
        self.mix_hash(c, "sealed " + label)
        return c

    def decrypt_and_hash(self, c, label="field"):
        p = AEAD_open(self.suite, self.k, self._nonce(), self.h, c)
        if p is None:
            return None
        self.n += 1
        self.mix_hash(c, "sealed " + label)
        return p


def mac1_key(S_r):
    return HASH(b"k5p mac1" + S_r)


def cookie_seal_key(S_r):
    return HASH(b"k5p cookie" + S_r)


def resp_mac_key(ck):
    """§4.1 step 8 / §4.2: rmk = HKDF-Expand(ck after INIT, "k5p resp mac", 32)."""
    return hkdf_expand(ck, b"k5p resp mac", 32)


def resp_frag_key(rmk):
    """§4.8: HKDF-Expand(rmk, "k5p resp frag", 32)."""
    return hkdf_expand(rmk, b"k5p resp frag", 32)


def cookie_value(rk, addr16, port):
    """§4.6: cookie[16] = MAC(rk, addr[16] ‖ port[2]).
    The port is two little-endian bytes."""
    return MAC(rk, addr16 + port.to_bytes(2, "little"))


# ---------------------------------------------------------------- payloads

def payload1(*, roster_epoch, roster_head, pair_key_id=Z8, lanes_offered, join=False, invite_id=Z8):
    p = le64(roster_epoch) + roster_head + pair_key_id + u8(lanes_offered) + u8(1 if join else 0) + invite_id + b"\x00" * 30
    assert len(p) == P1_LEN
    return p


def parse_payload1(p):
    return {
        "roster_epoch": rd64(p, 0), "roster_head": p[8:16], "pair_key_id": p[16:24],
        "lanes_offered": p[24], "flags": p[25], "invite_id": p[26:34], "reserved": p[34:64],
    }


def payload2(*, roster_epoch, roster_head, lanes_agreed):
    p = le64(roster_epoch) + roster_head + u8(lanes_agreed) + b"\x00" * 7
    assert len(p) == P2_LEN
    return p


# ---------------------------------------------------------------- §4.4 biscuit

def bk_suite(bk, suite):
    """§4.4: bk_suite = HKDF-Expand(bk, "k5p bk" ‖ suite[1], 32)."""
    return hkdf_expand(bk, b"k5p bk" + u8(suite), 32)


def biscuit_plaintext(*, kind, restricted, suite, lanes, index_i, principal, pair_key_id, S_i, ck, h, old_key=False,
                      submitted=False, behind=False):
    """§4.4: flags bit 0 restricted; bit 1 (draft 42) the INIT was addressed to this machine's previous static key; bit 2
    (K5P draft 101) to a static key it had submitted and not yet applied; bit 3 (K5P draft 106) the INIT's payload 1
    showed a roster_epoch above this machine's own when the RESP was made."""
    pt = (u8(kind) + u8((1 if restricted else 0) | (2 if old_key else 0) | (4 if submitted else 0) | (8 if behind else 0))
          + u8(suite) + u8(lanes)
          + index_i
          + principal + pair_key_id + S_i + ck + h)
    assert len(pt) == 128
    return pt


def parse_biscuit_plaintext(pt):
    return {
        "kind": pt[0], "flags": pt[1], "suite": pt[2], "lanes": pt[3], "index_i": pt[4:8],
        "principal": pt[8:24], "pair_key_id": pt[24:32], "S_i": pt[32:64], "ck": pt[64:96], "h": pt[96:128],
    }


def seal_biscuit(bk, suite, biscuit_no, pt):
    """§4.4: biscuit_no[8] ‖ AEAD(bk_suite, 0x00000000 ‖ biscuit_no, "k5p biscuit", pt)."""
    no = le64(biscuit_no)
    return no + AEAD_seal(suite, bk_suite(bk, suite), b"\x00\x00\x00\x00" + no, b"k5p biscuit", pt)


def open_biscuit(bk, suite, biscuit):
    no = biscuit[:8]
    return AEAD_open(suite, bk_suite(bk, suite), b"\x00\x00\x00\x00" + no, b"k5p biscuit", biscuit[8:])


# ---------------------------------------------------------------- §4.9 join

def join_keys(network_id, code):
    """§4.9: invite_id and join_psk from the 20-character code."""
    c = normalise_code(code)
    invite_id = HASH(b"k5p invite id" + network_id + c)[:8]
    join_psk = hkdf_expand(hkdf_extract(network_id, c), b"k5p join psk" + invite_id, 32)
    return invite_id, join_psk


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def normalise_code(code):
    """§4.9: upper case; I and L read as 1, O as 0; hyphens and spaces removed."""
    s = code.upper().replace("-", "").replace(" ", "")
    s = s.replace("I", "1").replace("L", "1").replace("O", "0")
    if len(s) != 20 or any(ch not in CROCKFORD for ch in s):
        raise ValueError("join code must be 20 Crockford base32 characters")
    return s.encode("ascii")


# ---------------------------------------------------------------- §4.6 cookie reply, §4.7 request

def cookie_reply(receiver_index, nonce24, S_r, aad_mac1, cookie):
    pkt = bytes([T_COOKIE, 0, 0, 0]) + receiver_index + nonce24 + XAEAD_seal(cookie_seal_key(S_r), nonce24, aad_mac1, cookie)
    assert len(pkt) == COOKIE_LEN
    return pkt


def open_cookie_reply(pkt, S_r, aad_mac1):
    if len(pkt) != COOKIE_LEN or pkt[0] != T_COOKIE or pkt[1:4] != b"\x00\x00\x00":
        return None
    return XAEAD_open(cookie_seal_key(S_r), pkt[8:32], aad_mac1, pkt[32:64])


def cookie_request(sender_index, S_r):
    body = bytes([T_COOKIE_REQ, VERSION, 0, 0]) + sender_index + b"\x00" * 40
    return body + MAC(mac1_key(S_r), body)


# ---------------------------------------------------------------- CONF

def conf_packet(suite, receiver_index, biscuit, key, iv):
    """§4.5: header, receiver_index, counter 0, biscuit, then the tag of an
    empty plaintext under lane 0's initiator key, counter 0, aad = bytes 0..168."""
    body = bytes([T_CONF, suite, 0, 0]) + receiver_index + le64(0) + biscuit
    tag = AEAD_seal(suite, key, nonce_for(iv, 0), body, b"")
    assert len(tag) == 16
    return body + tag


# ---------------------------------------------------------------- initiator

INDEX_FURTHER_DRAWS = 32      # §4 (K5P draft 66): after 32 further draws all in use, the machine stops


def initiator_index(draws, in_use):
    """§4.1 (job 81): an INIT's sender_index MUST be unused locally: the first draw that no live session or handshake of
    this machine holds, among the first draw and at most 32 further (draft 66). None when all 33 are in use: the machine
    stops (its source of randomness is broken). A table that runs out before that is an error of the harness, never a
    reuse."""
    for n, idx in enumerate(draws):
        if n > INDEX_FURTHER_DRAWS:
            return None
        if idx not in in_use:
            return idx
    if len(draws) > INDEX_FURTHER_DRAWS:
        return None
    raise RuntimeError("no unused sender_index among %d draws, and the table has no more" % len(draws))


class Initiator:
    """One handshake, initiator side (§4.1, §4.3, §4.5).

    `psk_for` gives the psk to mix: called with the restricted flag; see §4.3 step 6.

    `tap` (job 81): the vector printers read copies of secrets after a step (`ss`, `final_state`, and the lane-0 secrets
    of the session). With the tap off the handshake keeps only what §4.3 and §4.5 leave it: at RESP it erases e_i and
    dk_i, the state saved after INIT (ck and k), rmk, ss and the final state, once the session keys are derived.
    """

    tap = True

    def __init__(self, *, suite, network_id, me, S_r, e_i, kem_seed, sender_index,
                 roster_epoch, roster_head, lanes_offered, pair_key_id=Z8, pair_key=None,
                 join_code=None, trace=None, dest=None, craft=None, toward=None):
        # `craft` lets negative vectors build validly sealed but malformed INITs:
        # keys 'ek_i', 'payload1', 'invite_id'. Never used for positive vectors.
        craft = craft or {}
        self.suite = suite
        self.network_id = network_id
        self.me = me
        self.S_r = S_r
        self.e_i = e_i
        self.E_i = x25519_public(e_i)
        self.sender_index = sender_index
        self.lanes_offered = lanes_offered
        self.pair_key_id = pair_key_id
        self.pair_key = pair_key
        self.join = join_code is not None
        self.trace = trace
        if self.join:
            self.invite_id, self.join_psk = join_keys(network_id, join_code)
            self.invite_id = craft.get("invite_id", self.invite_id)
            assert pair_key_id == Z8
        else:
            self.invite_id, self.join_psk = Z8, None
        self.ek_i, self.dk_i = KEM_keygen(kem_seed)
        self.ek_i = craft.get("ek_i", self.ek_i)
        self.dest = dest
        self.toward = toward            # the peer_id this handshake is toward (relay §4 step 4, draft 9)

        st = SymState.initialise(suite, network_id, S_r, trace)
        hdr = bytes([T_INIT, VERSION, suite, 0]) + sender_index
        st.mix_hash(hdr, "INIT bytes 0..8")
        st.mix_hash(self.E_i, "E_i")
        st.mix_key(self.E_i, "E_i")
        st.mix_key(DH(e_i, S_r), "DH(e_i, S_r)")
        self.sealed_ek = st.encrypt_and_hash(self.ek_i, "ek_i")
        self.sealed_S = st.encrypt_and_hash(me.S, "S_i")
        st.mix_key(DH(me.s, S_r), "DH(s_i, S_r)")
        self.payload1 = payload1(roster_epoch=roster_epoch, roster_head=roster_head,
                                 pair_key_id=pair_key_id, lanes_offered=lanes_offered,
                                 join=self.join, invite_id=self.invite_id)
        self.payload1 = craft.get("payload1", self.payload1)
        self.sealed_p1 = st.encrypt_and_hash(self.payload1, "payload1")
        body = hdr + self.E_i + self.sealed_ek + self.sealed_S + self.sealed_p1
        assert len(body) == 1368
        self.mac1 = MAC(mac1_key(S_r), body)
        self.body = body + self.mac1
        self.rmk = resp_mac_key(st.ck)
        self.state_after_init = st.copy()
        self.state = "AwaitResp"
        self.cookie = None
        self.creq_mac1 = None
        self.session = None
        # job 81 (§2): a handshake begun with a previous static key (this machine's, or the peer's S_r) carries that
        # key's end on this machine's clock; not complete then, it is abandoned and no CONF is sent
        self.old_key_until = None

    def abandon(self, why):
        """§5, §2: the handshake is abandoned: no more sends; its state is erased; a later RESP finds no handshake in
        AwaitResp (§4.3 step 2)."""
        self.state = "Abandoned"
        self.abandoned_why = why
        self.e_i = self.dk_i = None
        self.state_after_init = None
        self.rmk = None
        self.conf = None

    def key_end(self, now):
        """§2: at or after the end of the previous key it was begun with, a handshake not complete is abandoned."""
        if self.old_key_until is not None and now is not None and now >= self.old_key_until \
                and self.state in ("AwaitResp", "AwaitAck"):
            self.abandon("the previous static key it was begun with has ended (§2)")
            return True
        return False

    def init_packet(self, cookie=None):
        """§4.1: mac2 = MAC(cookie, bytes 0..1384) if a cookie is held, else zeros."""
        mac2 = MAC(cookie, self.body) if cookie is not None else Z16
        return self.body + mac2

    def timer_send(self, event, small_path):
        """§9.1 (draft 18): what the initiator sends at `event` ('start', '1s'
        or '3s') in AwaitResp. Returns [(description, packet)]. On a path
        marked small nothing of 1400 bytes is ever sent."""
        held = self.cookie is not None
        if not small_path:
            out = [("INIT", self.init_packet(self.cookie))]
            if event == "1s" and not held:
                out.append(("cookie request", self.cookie_request()))
            return out
        if not held:
            return [("cookie request", self.cookie_request())]
        if event == "3s":
            total = 4
        elif event == "1s" and getattr(self, "frag_total", None):
            total = self.frag_total
        else:
            total = 2
        return self.send_fragments(total)

    def send_fragments(self, total):
        """The whole INIT (with mac2) cut into `total` fragments, with the
        next transmission number (§4.8: 0 for the first sending as fragments)."""
        from .fragments import cut
        tx = getattr(self, "tx_no", 0)
        self.tx_no = tx + 1
        self.frag_total = total
        frags = cut(self.init_packet(self.cookie), T_INIT, self.sender_index, le32(tx), total, self.cookie)
        return [("INIT fragment %d/%d, transmission %d" % (i, total, tx), f) for i, f in enumerate(frags)]

    def cookie_request(self):
        pkt = cookie_request(self.sender_index, self.S_r)
        self.creq_mac1 = pkt[48:64]
        return pkt

    def _relay_check(self, expect, what):
        """Relay §4 step 4 (draft 9), at the initiator: a RESP or a cookie reply from an envelope answers a
        handshake toward the peer that path set names, or it is dropped and counted."""
        if expect is not None and self.toward != expect:
            raise Drop("relay 4/4", "a %s answering a handshake toward another peer than the path set names" % what)

    def on_cookie_reply(self, pkt, expect=None):
        """§4.6: returns ('init', cookie) or ('request', cookie); raises Drop."""
        if self.state != "AwaitResp" or len(pkt) != COOKIE_LEN or pkt[4:8] != self.sender_index:
            raise Drop("4.6/initiator", "not for a handshake in AwaitResp")
        self._relay_check(expect, "cookie reply")
        c = open_cookie_reply(pkt, self.S_r, self.mac1)
        if c is not None:
            self.cookie = c
            return "init", c
        if self.creq_mac1 is not None:
            c = open_cookie_reply(pkt, self.S_r, self.creq_mac1)
            if c is not None:
                self.cookie = c
                return "request", c
        raise Drop("4.6/initiator", "opens under neither mac1")

    def process_resp(self, pkt, trace=None, expect=None, now=None):
        """§4.3, every step in order. On success returns the session and the
        CONF; on failure raises Drop and the handshake stays in AwaitResp.
        `now` (job 81): a handshake begun with a previous key and not complete at that key's end is abandoned first
        (§2), so no CONF is sent."""
        if self.key_end(now):
            raise Drop("2/old-key", "begun with a previous static key whose 24 hours are over: abandoned, no CONF")
        # 1
        if len(pkt) != RESP_LEN:
            raise Drop("4.3/1", "length")
        if pkt[0] != T_RESP or pkt[1] != VERSION or pkt[2] != self.suite or pkt[3] & ~1:
            raise Drop("4.3/1", "header")
        if pkt[1356:1372] != Z16:
            raise Drop("4.3/1", "mac2 not zero")
        # 2
        if self.state != "AwaitResp" or pkt[8:12] != self.sender_index:
            raise Drop("4.3/2", "receiver_index")
        self._relay_check(expect, "RESP")         # before any key is computed
        # 3
        if not ct_eq(MAC(self.rmk, pkt[:1340]), pkt[1340:1356]):
            raise Drop("4.3/3", "mac1")
        restricted = bool(pkt[3] & 1)
        # 4
        if self.join_refuses_restricted(restricted):
            raise Drop("4.3/4", "restricted flag in a join")
        st = self.state_after_init.copy(trace)
        # 5
        st.mix_hash(pkt[0:12], "RESP bytes 0..12")
        E_r = pkt[12:44]
        st.mix_hash(E_r, "E_r")
        st.mix_key(E_r, "E_r")
        try:
            st.mix_key(DH(self.e_i, E_r), "DH(e_i, E_r)")
            st.mix_key(DH(self.me.s, E_r), "DH(s_i, E_r)")
        except DHAbort:
            raise Drop("4.3/5", "all-zero DH")
        ct = st.decrypt_and_hash(pkt[44:1148], "ct")
        if ct is None:
            raise Drop("4.3/5", "ct tag")
        ss = KEM_decaps(self.dk_i, ct)
        st.mix_key(ss, "ss")
        # 6
        psk = self.psk_for(restricted)
        st.mix_key_and_hash(psk, "psk")
        # 7
        p2 = st.decrypt_and_hash(pkt[1148:1188], "payload2")
        if p2 is None:
            raise Drop("4.3/7", "payload2 tag")
        lanes_agreed = p2[16]
        if not self.payload2_ok(p2):
            raise Drop("4.3/7", "lanes_agreed or reserved")
        # 8
        biscuit = pkt[1188:1340]
        st.mix_hash(biscuit, "biscuit")
        # 9
        self.ss, self.E_r, self.payload2 = (ss if self.tap else None), E_r, p2
        # §4.3 step 9 (job 82): another roster epoch or head is told to the control plane; the handshake is not failed
        self.roster_news = self.roster_differs(p2)
        self.restricted = restricted
        self.resp_sender_index = pkt[4:8]
        self.dk_i = None
        self.e_i = None
        if self.join:
            kind = "join"
        elif restricted:
            kind = "restricted"
        else:
            kind = "normal"
        sess = Session(suite=self.suite, role="i", ck=st.ck, th=st.h, lanes=lanes_agreed,
                       local_index=self.sender_index, remote_index=self.resp_sender_index, kind=kind, tap=self.tap)
        key0, iv0 = sess.tx[0].key, sess.tx[0].iv           # lane 0's phase-0 key, i2r (§4.5)
        self.conf = conf_packet(self.suite, self.resp_sender_index, biscuit, key0, iv0)
        if self.tap:
            self.final_state = st
        else:
            # §4.5: ck and the handshake k are erased once the keys are derived; §4.3 step 9: e_i and dk_i (above)
            self.final_state = None
            self.state_after_init = None
            self.rmk = None
            sess.forget_ls0()
        self.conf_dest = self.dest      # §4.3 step 9: where the INIT went, never the RESP's source
        self.session = sess
        self.state = "AwaitAck"
        return sess, self.conf

    # job 81: §4.3's checks, each a method of its own so a test can put a mutation in its place
    def join_refuses_restricted(self, restricted):
        """step 4: in a join, flags bit 0 MUST be 0."""
        return self.join and restricted

    def psk_for(self, restricted):
        """step 6: zeros if the flag is set; else join_psk in a join; else the pair key the INIT named; none: drop."""
        if restricted:
            return Z32
        if self.join:
            return self.join_psk
        if self.pair_key_id != Z8 and self.pair_key is not None:
            return self.pair_key
        raise Drop("4.3/6", "no psk named and the flag is clear")

    def roster_differs(self, p2):
        """step 9: the responder's roster epoch and head, when they differ from this machine's (payload 1's)."""
        if (p2[0:8], p2[8:16]) == (self.payload1[0:8], self.payload1[8:16]):
            return None
        return int.from_bytes(p2[0:8], "little"), p2[8:16]

    def payload2_ok(self, p2):
        """step 7: lanes_agreed in 1..lanes_offered; reserved zero."""
        return 1 <= p2[16] <= self.lanes_offered and p2[17:24] == b"\x00" * 7

    def on_session_packet(self, pkt, now=0.0):
        """AwaitAck: any packet that authenticates makes the session Established (§9.1)."""
        r = self.session.open(pkt, now)
        self.state = "Established"
        return r
