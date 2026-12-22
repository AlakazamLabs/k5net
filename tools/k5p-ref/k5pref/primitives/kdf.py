"""HASH, HMAC, HKDF (RFC 5869) and MAC (keyed BLAKE2s, 16-byte output).

SHA-256, HMAC and BLAKE2s come from the Python standard library
(hashlib, hmac); HKDF is written here from RFC 5869 §2.
"""

import hashlib
import hmac as _hmac


def HASH(*parts: bytes) -> bytes:
    """SHA-256 of the concatenation of parts."""
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def HMAC(key: bytes, msg: bytes) -> bytes:
    return _hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 §2.2. An empty salt means HashLen zero bytes."""
    if not salt:
        salt = b"\x00" * 32
    return HMAC(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 §2.3."""
    if length > 255 * 32:
        raise ValueError("HKDF-Expand: length too large")
    if len(prk) < 32:
        raise ValueError("HKDF-Expand: PRK shorter than HashLen")
    okm = b""
    t = b""
    i = 1
    while len(okm) < length:
        t = HMAC(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def HKDF(salt: bytes, ikm: bytes, out: int) -> bytes:
    """Spec §1: HKDF(salt, ikm, out) = HKDF-Expand(HKDF-Extract(salt, ikm), info = "", out)."""
    return hkdf_expand(hkdf_extract(salt, ikm), b"", out)


def MAC(key: bytes, msg: bytes) -> bytes:
    """Spec §1: keyed BLAKE2s with a 16-byte output."""
    return hashlib.blake2s(msg, digest_size=16, key=key).digest()


def ct_eq(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)
