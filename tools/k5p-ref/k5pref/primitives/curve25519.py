"""X25519, written from RFC 7748 section 5.

Test oracle only: plain Python integers, not constant time.
"""

P = 2**255 - 19
A24 = 121665


def _decode_u(u: bytes) -> int:
    if len(u) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    b = bytearray(u)
    b[31] &= 0x7F  # RFC 7748 §5: mask the most significant bit
    return int.from_bytes(b, "little")


def _decode_scalar(k: bytes) -> int:
    if len(k) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _cswap(swap, a, b):
    return (b, a) if swap else (a, b)


def x25519(k: bytes, u: bytes) -> bytes:
    """The X25519 function of RFC 7748 §5 (Montgomery ladder)."""
    kk = _decode_scalar(k)
    x1 = _decode_u(u) % P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (kk >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    out = x2 * pow(z2, P - 2, P) % P
    return out.to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def public_key(sk: bytes) -> bytes:
    return x25519(sk, BASE)
