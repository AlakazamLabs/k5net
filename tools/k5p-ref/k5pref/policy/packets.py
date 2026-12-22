"""Whole IP packets for the policy vectors: IPv4 and IPv6 headers, extension headers, TCP, UDP and ICMP, with correct
checksums (the policy check reads none of them; a parser that does finds them right)."""

import ipaddress

TCP, UDP, ICMP4, ICMP6 = 6, 17, 1, 58
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def a(x):
    return ipaddress.ip_address(x).packed


def pseudo(src, dst, proto, length):
    if len(src) == 4:
        return src + dst + bytes([0, proto]) + length.to_bytes(2, "big")
    return src + dst + length.to_bytes(4, "big") + bytes([0, 0, 0, proto])


def tcp(src, dst, sport, dport, flags, data=b"", seq=1000, ack=0):
    h = sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + seq.to_bytes(4, "big") + ack.to_bytes(4, "big")
    h += bytes([5 << 4, flags]) + (64240).to_bytes(2, "big") + b"\0\0" + b"\0\0"
    seg = h + data
    c = csum(pseudo(a(src), a(dst), TCP, len(seg)) + seg)
    return seg[:16] + c.to_bytes(2, "big") + seg[18:]


def udp(src, dst, sport, dport, data=b""):
    ln = 8 + len(data)
    seg = sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + ln.to_bytes(2, "big") + b"\0\0" + data
    c = csum(pseudo(a(src), a(dst), UDP, ln) + seg) or 0xFFFF
    return seg[:6] + c.to_bytes(2, "big") + seg[8:]


def icmp4(typ, code, rest=b"\0\0\0\0", data=b""):
    m = bytes([typ, code]) + b"\0\0" + rest + data
    return m[:2] + csum(m).to_bytes(2, "big") + m[4:]


def icmp6(src, dst, typ, code, rest=b"\0\0\0\0", data=b""):
    m = bytes([typ, code]) + b"\0\0" + rest + data
    c = csum(pseudo(a(src), a(dst), ICMP6, len(m)) + m)
    return m[:2] + c.to_bytes(2, "big") + m[4:]


def echo4(typ, ident, seq, data=b"ping"):
    return icmp4(typ, 0, ident.to_bytes(2, "big") + seq.to_bytes(2, "big"), data)


def ipv4(src, dst, proto, payload, ident=0x1000, df=False, mf=False, offset=0, ttl=64, ihl=5, options=b"",
         total=None, version=4):
    tl = 20 + len(options) + len(payload) if total is None else total
    fo = (0x4000 if df else 0) | (0x2000 if mf else 0) | (offset // 8)
    h = bytes([(version << 4) | ihl, 0]) + tl.to_bytes(2, "big") + ident.to_bytes(2, "big") + fo.to_bytes(2, "big")
    h += bytes([ttl, proto]) + b"\0\0" + a(src) + a(dst) + options
    h = h[:10] + csum(h).to_bytes(2, "big") + h[12:]
    return h + payload


def ipv6(src, dst, nh, payload, hop=64, plen=None):
    pl = len(payload) if plen is None else plen
    return bytes([0x60, 0, 0, 0]) + pl.to_bytes(2, "big") + bytes([nh, hop]) + a(src) + a(dst) + payload


def ext(nh, length_units=0, fill=b""):
    """A hop-by-hop or destination-options header: next header, length in 8-byte units after the first 8; PadN."""
    body = fill.ljust(6 + 8 * length_units, b"\0")
    return bytes([nh, length_units]) + bytes([1, len(body) - 2]) + body[2:]


def routing(nh, segments_left):
    return bytes([nh, 2, 0, segments_left]) + b"\0" * 4 + a("2001:2:0:f::1")


def frag6(nh, offset, more, ident):
    assert offset % 8 == 0, "a fragment offset is a multiple of 8"
    return bytes([nh, 0]) + ((offset // 8) << 3 | (1 if more else 0)).to_bytes(2, "big") + ident.to_bytes(4, "big")


def fragments_v4(pkt, sizes):
    """Cut an IPv4 packet's payload into fragments of these payload sizes (each but the last a multiple of 8)."""
    hdr, payload = pkt[:20], pkt[20:]
    out, off = [], 0
    for i, n in enumerate(sizes):
        assert i == len(sizes) - 1 or n % 8 == 0, "each fragment but the last a multiple of 8"
        piece = payload[off:off + n]
        more = i < len(sizes) - 1
        src, dst = str(__import__("ipaddress").IPv4Address(hdr[12:16])), str(__import__("ipaddress").IPv4Address(hdr[16:20]))
        out.append(ipv4(src, dst, hdr[9], piece, ident=int.from_bytes(hdr[4:6], "big"), mf=more, offset=off))
        off += n
    assert off == len(payload)
    return out
