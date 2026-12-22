"""Lane secrets, keys and IVs (§4.5) and key update (§7), per lane and direction."""

from .primitives import hkdf_expand, AEAD_seal, AEAD_open
from .wire import u8, le64, Drop

MAX_PHASE = 250          # §7: a sender that would reach phase 250 starts a new handshake
PHASE_PACKETS = 1 << 22  # §7: 2^22 packets per phase
PHASE_SECONDS = 60
PREV_KEY_SECONDS = 3
PREV_KEY_PACKETS = 8192
WINDOW = 8192            # §6 replay window
FWD_DEPTH = 16           # §7 forward budget
FWD_RATE = 16


def lane_secret0(c_d, lane):
    """§4.5: ls[d][L][0] = HKDF-Expand(c_d, "k5p lane" ‖ L[1], 32)."""
    return hkdf_expand(c_d, b"k5p lane" + u8(lane), 32)


def key_iv(ls):
    """§4.5: key = HKDF-Expand(ls, "k5p key", 32); iv = HKDF-Expand(ls, "k5p iv", 12)."""
    return hkdf_expand(ls, b"k5p key", 32), hkdf_expand(ls, b"k5p iv", 12)


def next_ls(ls):
    """§7: ls[p+1] = HKDF-Expand(ls[p], "k5p ku", 32)."""
    return hkdf_expand(ls, b"k5p ku", 32)


def nonce_for(iv, counter):
    """§6: iv XOR (0x00000000 ‖ counter[8]); counter little-endian (§0)."""
    c = b"\x00\x00\x00\x00" + le64(counter)
    return bytes(a ^ b for a, b in zip(iv, c))


def phase_chain(ls0, n):
    """ls, key, iv for phases 0..n-1 (for vectors)."""
    out = []
    ls = ls0
    for p in range(n):
        k, iv = key_iv(ls)
        out.append((ls, k, iv))
        ls = next_ls(ls)
    return out


class LaneSender:
    """§7 sender: phase moves on 2^22 packets or 60 s, counter never reset."""

    def __init__(self, suite, ls0, first_counter=0):
        self.suite = suite
        self.phase = 0
        self.ls = ls0
        self.key, self.iv = key_iv(ls0)
        self.counter = first_counter
        self.sent_in_phase = 0
        self.phase_start = None

    def advance(self):
        """Move to phase p + 1 (§7)."""
        if self.phase + 1 >= MAX_PHASE:
            raise Drop("7/sender", "phase 250 reached: start a new handshake")
        self.ls = next_ls(self.ls)
        self.key, self.iv = key_iv(self.ls)
        self.phase += 1
        self.sent_in_phase = 0
        self.phase_start = None

    def due(self, now):
        if self.sent_in_phase >= PHASE_PACKETS:
            return True
        return self.phase_start is not None and now - self.phase_start >= PHASE_SECONDS

    def take(self, now=0.0):
        """Returns (phase, counter, key, iv) for the next packet."""
        if self.due(now):
            self.advance()
        if self.phase_start is None:
            self.phase_start = now
        c = self.counter
        self.counter += 1
        self.sent_in_phase += 1
        return self.phase, c, self.key, self.iv


class LaneReceiver:
    """§7 receiver: keys for p-1, p, p+1, a look-ahead of p+2..p+5, hi, the
    replay window (§6), and the forward budget."""

    def __init__(self, suite, ls0):
        self.suite = suite
        self.p = 0
        # K5P draft 63 (§7): of lane secrets a receiver holds ls[p + 1] (and the look-ahead's), never ls[q] for q at or
        # below its phase: ls[0] is erased as soon as ls[1] and the key of phase 0 are derived from it
        self.keys = {0: key_iv(ls0)}  # phase -> (key, iv)
        ls1 = next_ls(ls0)
        self.keys[1] = key_iv(ls1)
        self.ls = {1: ls1}
        self.prev = None              # phase number of the previous key, or None
        self.prev_deadline = None     # (time, packets under current)
        self.cur_first_time = None
        self.cur_count = 0
        self.hi = -1
        self.window = 0               # bit i set: counter hi - i was seen
        self.lookahead = None         # {phase: (key, iv)} for p+2..p+5
        self.fwd_tokens = float(FWD_DEPTH)
        self.fwd_last = None
        self.aead_attempts = 0        # for N26


    def _get_lookahead(self):
        if self.lookahead is None:
            la = {}
            ls = self.ls[self.p + 1]
            for ph in range(self.p + 2, self.p + 6):
                ls = next_ls(ls)
                la[ph] = (key_iv(ls), ls)
            self.lookahead = la
        return self.lookahead

    def _expire_prev(self, now):
        if self.prev is None:
            return
        if (self.cur_first_time is not None and now - self.cur_first_time >= PREV_KEY_SECONDS) \
                or self.cur_count >= PREV_KEY_PACKETS:
            self.keys.pop(self.prev, None)
            self.prev = None

    def _fwd_take(self, now):
        if self.fwd_last is not None:
            self.fwd_tokens = min(FWD_DEPTH, self.fwd_tokens + (now - self.fwd_last) * FWD_RATE)
        self.fwd_last = now
        if self.fwd_tokens >= 1:
            self.fwd_tokens -= 1
            return True
        return False

    def replay_ok(self, counter):
        if counter > self.hi:
            return True
        d = self.hi - counter
        if d >= WINDOW:
            return False
        return not (self.window >> d) & 1

    def _mark(self, counter):
        if counter > self.hi:
            shift = counter - self.hi
            self.window = ((self.window << shift) | 1) & ((1 << WINDOW) - 1) if self.hi >= 0 else 1
            self.hi = counter
        else:
            self.window |= 1 << (self.hi - counter)

    def mark_used(self, counter):
        """Counter 0 of lane 0, i2r, is taken by CONF (§4.5)."""
        self._mark(counter)

    def _set_current(self, ph, keyiv, ls, now):
        old = self.p
        prev_phase = ph - 1
        if prev_phase in self.keys:
            prev_key = self.keys[prev_phase]
        else:
            prev_key = self.lookahead[prev_phase][0]
        ls_next = next_ls(ls)                 # ls[ph + 1]; ls[ph] is not kept (draft 63)
        self.keys = {prev_phase: prev_key, ph: keyiv, ph + 1: key_iv(ls_next)}
        self.p = ph
        self.ls = {ph + 1: ls_next}
        self.prev = prev_phase
        self.cur_first_time = now
        self.cur_count = 1
        self.lookahead = None

    def open(self, phase_byte, counter, aad, sealed, now, on_fail=None):
        """Returns the plaintext or raises Drop. `on_fail` is called on a
        failed tag (the session's shared failure counter, §7)."""
        self._expire_prev(now)
        delta = (phase_byte - self.p) % 256
        if delta == 255:
            if self.prev is None:
                raise Drop("7/phase", "previous key erased")
            ph = self.p - 1
        elif delta in (0, 1):
            ph = self.p + delta
        elif 2 <= delta <= 5:
            ph = self.p + delta
            if counter <= self.hi:
                raise Drop("7/fwd-1", "forward phase with counter <= hi")
            if not self._fwd_take(now):
                raise Drop("7/fwd-2", "forward budget empty")
            (keyiv, ls) = self._get_lookahead()[ph]
            self.aead_attempts += 1
            pt = AEAD_open(self.suite, keyiv[0], nonce_for(keyiv[1], counter), aad, sealed)
            if pt is None:
                if on_fail:
                    on_fail()
                raise Drop("7/fwd-4", "tag")
            if not self.replay_ok(counter):
                raise Drop("6/replay", "replay")
            self._set_current(ph, keyiv, ls, now)
            self._mark(counter)
            return pt
        else:
            raise Drop("7/phase", "phase outside p-1..p+5")
        key, iv = self.keys[ph]
        self.aead_attempts += 1
        pt = AEAD_open(self.suite, key, nonce_for(iv, counter), aad, sealed)
        if pt is None:
            if on_fail:
                on_fail()
            raise Drop("6/tag", "tag")
        if not self.replay_ok(counter):
            raise Drop("6/replay", "replay")
        if ph == self.p + 1:
            self._set_current(ph, (key, iv), self.ls[ph], now)
        elif ph == self.p:
            if self.cur_first_time is None:
                self.cur_first_time = now
            self.cur_count += 1
        self._mark(counter)
        return pt


def seal(suite, key, iv, counter, aad, pt):
    return AEAD_seal(suite, key, nonce_for(iv, counter), aad, pt)
