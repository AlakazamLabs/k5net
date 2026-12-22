"""AES-256 (FIPS 197) and GCM (NIST SP 800-38D), 96-bit IV and 128-bit tag.

Test oracle only: table-based and not constant time.
"""

import hmac


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _gmul8(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    # FIPS 197 §5.1.1: multiplicative inverse in GF(2^8), then the affine map.
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gmul8(x, y) == 1:
                inv[x] = y
                break
    sbox = []
    for x in range(256):
        b = inv[x]
        s = b
        for i in range(1, 5):
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = _make_sbox()


def _expand_key(key: bytes):
    """FIPS 197 §5.2 for Nk = 8, Nr = 14."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    nk, nr = 8, 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _encrypt_block(rks, block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rks[0])]
    for rnd in range(1, 15):
        s = [SBOX[b] for b in s]
        # ShiftRows (§5.1.2): the state is column-major, byte r + 4c is row r,
        # column c, and s'[r, c] = s[r, (c + r) mod 4].
        s = [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]
        if rnd != 14:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                m += [
                    _gmul8(a[0], 2) ^ _gmul8(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gmul8(a[1], 2) ^ _gmul8(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gmul8(a[2], 2) ^ _gmul8(a[3], 3),
                    _gmul8(a[0], 3) ^ a[1] ^ a[2] ^ _gmul8(a[3], 2),
                ]
            s = m
        s = [b ^ k for b, k in zip(s, rks[rnd])]
    return bytes(s)


def aes256_encrypt_block(key: bytes, block: bytes) -> bytes:
    return _encrypt_block(_expand_key(key), block)


R_GCM = 0xE1 << 120


def _gf128_mul(x: int, y: int) -> int:
    """SP 800-38D §6.3, Algorithm 1 (bit 0 is the most significant bit)."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R_GCM if v & 1 else v >> 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        y = _gf128_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(x: bytes) -> bytes:
    return b"\x00" * ((16 - len(x) % 16) % 16)


def _gctr(rks, icb: bytes, data: bytes) -> bytes:
    out = bytearray()
    cb = icb
    for i in range(0, len(data), 16):
        ks = _encrypt_block(rks, cb)
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        ctr = (int.from_bytes(cb[12:], "big") + 1) & 0xFFFFFFFF  # inc32
        cb = cb[:12] + ctr.to_bytes(4, "big")
    return bytes(out)


def _tag(rks, h, j0, aad, ct):
    s = _ghash(h, aad + _pad16(aad) + ct + _pad16(ct)
               + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    return _gctr(rks, j0, s.to_bytes(16, "big"))


def aes256gcm_seal(key: bytes, iv: bytes, aad: bytes, pt: bytes) -> bytes:
    """SP 800-38D §7.1 with a 96-bit IV: returns ciphertext ‖ 16-byte tag."""
    if len(iv) != 12:
        raise ValueError("GCM IV must be 12 bytes here")
    rks = _expand_key(key)
    h = int.from_bytes(_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ct = _gctr(rks, j0[:12] + b"\x00\x00\x00\x02", pt)
    return ct + _tag(rks, h, j0, aad, ct)


def aes256gcm_open(key: bytes, iv: bytes, aad: bytes, sealed: bytes):
    """SP 800-38D §7.2. Returns the plaintext, or None if the tag fails."""
    if len(iv) != 12 or len(sealed) < 16:
        return None
    rks = _expand_key(key)
    h = int.from_bytes(_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ct, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(_tag(rks, h, j0, aad, ct), tag):
        return None
    return _gctr(rks, j0[:12] + b"\x00\x00\x00\x02", ct)
