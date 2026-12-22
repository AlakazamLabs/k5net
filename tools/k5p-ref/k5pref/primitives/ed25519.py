"""Ed25519 from RFC 8032 §5.1, with the strict verification of control §1.

Strict, as the control spec asks ("the check RFC 8032 section 5.1.7 gives,
with no cofactor"):
- a point encoding is refused unless it is canonical: y < p, and not x = 0
  with the sign bit set (RFC 8032 §5.1.3 steps 1 and 4);
- S is refused unless S < L (§5.1.7 step 1);
- a small-order point is refused, for A and for R (control §1; K5net confirmed
  both control CQ1);
- the equation checked is [S]B = R + [k]A, with no cofactor.
"""

import hashlib

p = 2 ** 255 - 19
d = (-121665 * pow(121666, p - 2, p)) % p
L = 2 ** 252 + 27742317777372353535851937790883648493
SQRT_M1 = pow(2, (p - 1) // 4, p)

# Extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z.
IDENT = (0, 1, 1, 0)


def _add(P, Q):
    # RFC 8032 §5.1.4, the formulas of "add-2008-hwcd-3".
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _double(P):
    return _add(P, P)


def _mul(s, P):
    Q = IDENT
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _double(P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _recover_x(y, sign):
    """RFC 8032 §5.1.3 steps 2 to 4. None if there is no such point."""
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_gy = 4 * pow(5, p - 2, p) % p
_gx = _recover_x(_gy, 0)
G = (_gx, _gy, 1, _gx * _gy % p)


def encode_point(P):
    zi = pow(P[2], p - 2, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decode_point(s):
    """Canonical decoding only: None for y >= p, for x = 0 with the sign
    bit set, and for a y with no x."""
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def is_small_order(P):
    """[8]P is the identity: the eight points of order 1, 2, 4 or 8."""
    return _eq(_mul(8, P), IDENT)


def _sha512_int(*parts):
    h = hashlib.sha512()
    for x in parts:
        h.update(x)
    return int.from_bytes(h.digest(), "little")


def _expand(sk):
    """RFC 8032 §5.1.5: the clamped scalar and the prefix."""
    if len(sk) != 32:
        raise ValueError("Ed25519 private key is 32 bytes")
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(sk):
    a, _ = _expand(sk)
    return encode_point(_mul(a, G))


def sign(sk, msg):
    """RFC 8032 §5.1.6."""
    a, prefix = _expand(sk)
    A = encode_point(_mul(a, G))
    r = _sha512_int(prefix, msg) % L
    R = encode_point(_mul(r, G))
    k = _sha512_int(R, A, msg) % L
    S = (r + k * a) % L
    return R + int.to_bytes(S, 32, "little")


def verify(pk, msg, sig):
    """Strict verification (module docstring). True or False, never raises
    on malformed input."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    A = decode_point(pk)
    R = decode_point(sig[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    if is_small_order(A) or is_small_order(R):
        return False
    k = _sha512_int(sig[:32], pk, msg) % L
    return _eq(_mul(S, G), _add(R, _mul(k, A)))
