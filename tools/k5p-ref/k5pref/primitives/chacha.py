"""ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD (RFC 8439), and
HChaCha20 and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03).

Test oracle only: not constant time.
"""

import hmac
import struct

MASK = 0xFFFFFFFF
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl(v, c):
    return ((v << c) & MASK) | (v >> (32 - c))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 7)


def _rounds(s):
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """RFC 8439 §2.3: 32-byte key, 32-bit counter, 12-byte nonce."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20_block: bad key or nonce length")
    state = list(CONSTANTS) + list(struct.unpack("<8I", key)) + [counter & MASK] + list(struct.unpack("<3I", nonce))
    w = state[:]
    _rounds(w)
    return struct.pack("<16I", *[(w[i] + state[i]) & MASK for i in range(16)])


def chacha20_encrypt(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    """RFC 8439 §2.4."""
    out = bytearray()
    for j in range(0, len(data), 64):
        ks = chacha20_block(key, counter + j // 64, nonce)
        blk = data[j:j + 64]
        out += bytes(x ^ y for x, y in zip(blk, ks))
    return bytes(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """draft-irtf-cfrg-xchacha §2.2."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("hchacha20: bad key or nonce length")
    s = list(CONSTANTS) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    _rounds(s)
    return struct.pack("<8I", s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15])


P1305 = (1 << 130) - 5


def poly1305_mac(msg: bytes, key: bytes) -> bytes:
    """RFC 8439 §2.5."""
    if len(key) != 32:
        raise ValueError("poly1305: key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(blk, "little")) * r % P1305
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    return b"\x00" * ((16 - len(x) % 16) % 16)


def _aead_tag(otk: bytes, aad: bytes, ct: bytes) -> bytes:
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305_mac(mac_data, otk)


def chacha20poly1305_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    """RFC 8439 §2.8: returns ciphertext ‖ tag."""
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_encrypt(key, 1, nonce, pt)
    return ct + _aead_tag(otk, aad, ct)


def chacha20poly1305_open(key: bytes, nonce: bytes, aad: bytes, sealed: bytes):
    """Returns the plaintext, or None if the tag fails."""
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    if not hmac.compare_digest(_aead_tag(otk, aad, ct), tag):
        return None
    return chacha20_encrypt(key, 1, nonce, ct)


def _xsubkey(key: bytes, nonce24: bytes):
    if len(nonce24) != 24:
        raise ValueError("xchacha: nonce must be 24 bytes")
    return hchacha20(key, nonce24[:16]), b"\x00\x00\x00\x00" + nonce24[16:]


def xchacha20poly1305_seal(key: bytes, nonce24: bytes, aad: bytes, pt: bytes) -> bytes:
    """draft-irtf-cfrg-xchacha §2: returns ciphertext ‖ tag."""
    sk, n12 = _xsubkey(key, nonce24)
    return chacha20poly1305_seal(sk, n12, aad, pt)


def xchacha20poly1305_open(key: bytes, nonce24: bytes, aad: bytes, sealed: bytes):
    sk, n12 = _xsubkey(key, nonce24)
    return chacha20poly1305_open(sk, n12, aad, sealed)
