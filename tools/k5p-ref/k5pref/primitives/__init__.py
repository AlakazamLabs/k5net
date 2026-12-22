"""The primitives of spec §1, each written from its standard.

Nothing here may be used until tests/test_primitives.py passes.
"""

from .kdf import HASH, HMAC, HKDF, MAC, hkdf_extract, hkdf_expand, ct_eq
from .curve25519 import x25519, public_key as x25519_public
from . import mlkem
from .aesgcm import aes256gcm_seal, aes256gcm_open
from .chacha import (chacha20poly1305_seal, chacha20poly1305_open,
                     xchacha20poly1305_seal, xchacha20poly1305_open)

SUITE_AESGCM = 1
SUITE_CHACHA = 2
SUITE_NAMES = {SUITE_AESGCM: b"AESGCM", SUITE_CHACHA: b"ChaChaPoly"}


class DHAbort(Exception):
    """§1: an all-zero X25519 output aborts the handshake."""


def DH(sk: bytes, pk: bytes) -> bytes:
    out = x25519(sk, pk)
    if out == b"\x00" * 32:
        raise DHAbort("all-zero X25519 output")
    return out


def AEAD_seal(suite: int, key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    if suite == SUITE_AESGCM:
        return aes256gcm_seal(key, nonce, aad, pt)
    if suite == SUITE_CHACHA:
        return chacha20poly1305_seal(key, nonce, aad, pt)
    raise ValueError("unknown suite %r" % suite)


def AEAD_open(suite: int, key: bytes, nonce: bytes, aad: bytes, sealed: bytes):
    """Returns the plaintext, or None if the tag fails."""
    if suite == SUITE_AESGCM:
        return aes256gcm_open(key, nonce, aad, sealed)
    if suite == SUITE_CHACHA:
        return chacha20poly1305_open(key, nonce, aad, sealed)
    raise ValueError("unknown suite %r" % suite)


def XAEAD_seal(key, nonce24, aad, pt):
    return xchacha20poly1305_seal(key, nonce24, aad, pt)


def XAEAD_open(key, nonce24, aad, sealed):
    return xchacha20poly1305_open(key, nonce24, aad, sealed)


def KEM_keygen(seed64: bytes):
    """ML-KEM-768 KeyGen from the 64-byte seed d ‖ z (spec §10 fixes d ‖ z)."""
    return mlkem.keygen_internal(seed64[:32], seed64[32:])


def KEM_encaps(ek: bytes, m: bytes):
    """Returns (ct, ss), as spec §1 orders them. Raises on a bad ek."""
    ss, ct = mlkem.encaps(ek, m)
    return ct, ss


def KEM_decaps(dk: bytes, ct: bytes) -> bytes:
    return mlkem.decaps(dk, ct)
