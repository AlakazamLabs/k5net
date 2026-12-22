"""ECDSA over NIST P-256 (FIPS 186-5 §6.4), with RFC 6979 deterministic
nonces (HMAC-SHA-256), over a 32-byte digest given in place of H(m).

Control §1:
- a public key is the 33-byte compressed point (SEC 1 §2.3.3);
- a signature is r ‖ s, each 32 bytes big-endian, s in the lower half
  (s <= (n-1)/2); nothing else is accepted, DER included;
- the signer emits low s; the verifier refuses high s.
"""

import hashlib
import hmac

p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a = p - 3
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
HALF_N = (n - 1) // 2

G = (Gx, Gy)
INF = None


def _inv(x, m):
    return pow(x, m - 2, m)


def on_curve(P):
    if P is INF:
        return False
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + a * x + b)) % p == 0


def _add(P, Q):
    if P is INF:
        return Q
    if Q is INF:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return INF
        lam = (3 * x1 * x1 + a) * _inv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * _inv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def mul(k, P):
    R = INF
    while k > 0:
        if k & 1:
            R = _add(R, P)
        P = _add(P, P)
        k >>= 1
    return R


def compress(P):
    x, y = P
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def decompress(s):
    """SEC 1 §2.3.4 for the compressed form only. None unless the prefix is
    02 or 03, x < p, and x is on the curve."""
    if len(s) != 33 or s[0] not in (2, 3):
        return None
    x = int.from_bytes(s[1:], "big")
    if x >= p:
        return None
    rhs = (x * x * x + a * x + b) % p
    y = pow(rhs, (p + 1) // 4, p)
    if y * y % p != rhs:
        return None
    if (y & 1) != (s[0] & 1):
        y = p - y
    return (x, y)


def public_key(d):
    return compress(mul(d, G))


def _bits2int(h):
    # qlen = 256 = hlen: no truncation.
    return int.from_bytes(h, "big")


def rfc6979_k(d, h1):
    """RFC 6979 §3.2, HMAC-SHA-256, qlen = 256, h1 the 32-byte digest."""
    x = d.to_bytes(32, "big")
    h = (_bits2int(h1) % n).to_bytes(32, "big")   # bits2octets
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = _bits2int(V)
        if 1 <= k < n:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign_raw(d, digest):
    """(k, r, s) exactly as RFC 6979 gives them, s not normalised.
    If r or s is 0 the next k of §3.2 step h would be taken; with a 256-bit
    n that never happens in practice, and this raises instead."""
    if len(digest) != 32:
        raise ValueError("the digest is 32 bytes")
    if not 1 <= d < n:
        raise ValueError("private key out of range")
    k = rfc6979_k(d, digest)
    R = mul(k, G)
    r = R[0] % n
    e = _bits2int(digest)
    s = _inv(k, n) * (e + r * d) % n
    if r == 0 or s == 0:
        raise ArithmeticError("r or s is zero")
    return k, r, s


def sign(d, digest):
    """The 64-byte low-s signature of control §1."""
    _, r, s = sign_raw(d, digest)
    if s > HALF_N:
        s = n - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(pk, digest, sig):
    """True only for a 64-byte r ‖ s with 1 <= r < n and 1 <= s <= (n-1)/2
    that verifies under the compressed key pk."""
    if len(sig) != 64 or len(digest) != 32:
        return False
    Q = decompress(pk)
    if Q is None or not on_curve(Q):
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < n and 1 <= s <= HALF_N):
        return False
    e = _bits2int(digest)
    w = _inv(s, n)
    X = _add(mul(e * w % n, G), mul(r * w % n, Q))
    if X is INF:
        return False
    return X[0] % n == r
