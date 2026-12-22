"""Small helpers shared by every module: integers, labels, drops.

Spec §0: integers are little-endian; labels are ASCII with no terminator.
"""

import struct
import sys as _sys

from . import stated as _stated


def u8(x):
    return bytes([x & 0xFF])


def le16(x):
    return struct.pack("<H", x)


def le32(x):
    return struct.pack("<I", x)


def le64(x):
    return struct.pack("<Q", x)


def rd16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def rd32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def rd64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def rep(byte, n):
    """§10 fixed inputs: 'hex, each byte repeated to length'. Each value is reported to k5pref.stated (a value a
    record makes by hand is stated in it)."""
    v = bytes([byte]) * n
    if n >= _stated.MIN_LEN:
        _stated.note(v, _sys._getframe(1))
    return v


Z8 = b"\x00" * 8
Z16 = b"\x00" * 16
Z32 = b"\x00" * 32

# §4 packet types
T_INIT, T_RESP, T_COOKIE, T_CONF, T_FRAG, T_DATA, T_COOKIE_REQ = 1, 2, 3, 4, 5, 6, 7
VERSION = 1


class Drop(Exception):
    """A drop (§0): no reply, no state change. `step` names the spec step
    that rejected the input, so negative vectors can say where."""

    def __init__(self, step, reason=""):
        super().__init__("%s: %s" % (step, reason))
        self.step = step
        self.reason = reason


def ipv4_mapped(a, b, c, d):
    """§4.6: IPv4 as ::ffff:a.b.c.d, 16 bytes."""
    return b"\x00" * 10 + b"\xff\xff" + bytes([a, b, c, d])


def parse_addr(text):
    """'198.18.0.1' or an IPv6 literal -> 16 bytes."""
    import ipaddress
    ip = ipaddress.ip_address(text)
    if ip.version == 4:
        return ipv4_mapped(*ip.packed)
    return ip.packed


def source_ok(src, relayed=False):
    """K5P §4 (draft 46): a datagram whose source address begins with the byte FF is dropped, unless it arrived in
    a relay envelope (then what is processed is the inner packet, under the name relay §5 gives it)."""
    if not relayed and src is not None and src[0][:1] == b"\xff":
        raise Drop("4/FF", "a source beginning FF outside a relay envelope")


def is_v4(addr16):
    return addr16[:12] == b"\x00" * 10 + b"\xff\xff"
