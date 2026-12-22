"""The join line (spec/k5p-control-v1.md §9.2, L668, control draft 80), read and written, and the spec-led vector
SL-CN156 (L900) that an implementation's parser is held to.

    k5n1:<code>@<hub address>:<port>/<hub S, base32>/<network_id, base32>

- the hub address: an IPv4 address in dotted form, or an IPv6 address in square brackets; a name is not an address; the
  port is 1 to 65535;
- (control draft 81) the address and the port have one spelling too: the port is decimal with no leading zero; IPv4 is
  dotted decimal with no leading zero in an octet, never an IPv4-mapped IPv6 address; IPv6 is RFC 5952's canonical form
  (lower case, no leading zero in a group, the longest run of zero groups as `::`); anything else is refused;
- each key (32 bytes) has one spelling: 52 characters of RFC 4648's base32 alphabet in lower case, no padding, the four
  spare bits of the last character zero; any other spelling is refused;
- the code is read as K5P §4.9 reads a typed code (either case, hyphens and spaces removed, I and L as 1, O as 0) and
  written as its 20 characters;
- another prefix, a part missing or a part more: not a join line. The joiner refuses it and sends nothing."""

import ipaddress
import json
import os
from collections import OrderedDict

from ..handshake import normalise_code
from . import objects as O

PREFIX = "k5n1:"
B32 = "abcdefghijklmnopqrstuvwxyz234567"


class Refused(Exception):
    """Not a join line: the joiner refuses it and sends nothing (no handshake starts)."""


def b32_encode(key):
    assert len(key) == 32
    n = int.from_bytes(key, "big") << 4                       # 256 bits and four spare zero bits: 52 characters
    return "".join(B32[(n >> (5 * (51 - i))) & 31] for i in range(52))


def b32_decode(s, what):
    """The one spelling of a 32-byte key (L668)."""
    if len(s) != 52:
        raise Refused("%s: %d characters, not 52" % (what, len(s)))
    if any(ch not in B32 for ch in s):
        raise Refused("%s: a character outside the lower-case base32 alphabet (upper case, padding or another)" % what)
    n = 0
    for ch in s:
        n = (n << 5) | B32.index(ch)
    if n & 0xF:
        raise Refused("%s: a spare bit of the last character is set" % what)
    return (n >> 4).to_bytes(32, "big")


def v4(host):
    """L668 (draft 81): dotted decimal, no leading zero in an octet (Python's ipaddress refuses one), and the text is the
    address's one spelling."""
    try:
        a = ipaddress.IPv4Address(host)
    except ValueError:
        if all(p.isdigit() for p in host.split(".")) and host.count(".") == 3:
            raise Refused("the hub address: an IPv4 octet with a leading zero")
        raise Refused("the hub address: not an IPv4 address in dotted form (a name is not an address)")
    if str(a) != host:
        raise Refused("the hub address: not the IPv4 address's one spelling")
    return a


def v6_mapped(a):
    """L668 (draft 81): an IPv4 address is never written as an IPv4-mapped IPv6 address."""
    if a.ipv4_mapped is not None:
        raise Refused("the hub address: an IPv4 address written as an IPv4-mapped IPv6 address")


def v6_canonical(inner, a):
    """L668 (draft 81): RFC 5952's canonical form. Python's ipaddress writes exactly it (lower case, no leading zero in a
    group, the longest run of two or more zero groups as '::', the first of equal runs, one zero group not compressed;
    tests/test_control81 checks each)."""
    if str(a) != inner:
        raise Refused("the hub address: an IPv6 address not in RFC 5952's form")


def address(host):
    """IPv4 in dotted form, or IPv6 in square brackets, each in its one spelling (L668). A name is refused."""
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        try:
            a = ipaddress.IPv6Address(inner)
        except ValueError:
            raise Refused("the hub address: not an IPv6 address inside the brackets")
        v6_mapped(a)
        v6_canonical(inner, a)
        return a
    if ":" in host:
        raise Refused("the hub address: an IPv6 address without square brackets")
    return v4(host)


def port_of(port):
    """L668: decimal, 1 to 65535; (draft 81) no leading zero."""
    if not port.isdigit() or not port.isascii():
        raise Refused("the port: not a decimal number")
    p = int(port)
    if not 1 <= p <= 65535:
        raise Refused("the port: %d, not 1 to 65535" % p)
    if port != str(p):
        raise Refused("the port: a leading zero")
    return p


def parse(line):
    """A join line read. Returns its parts; raises Refused."""
    if not line.startswith(PREFIX):
        raise Refused("another prefix")
    parts = line[len(PREFIX):].split("/")
    if len(parts) != 3:
        raise Refused("%s parts after the prefix, not 3 (code@address:port, hub S, network_id)" % len(parts))
    head, s_b32, nid_b32 = parts
    if head.count("@") != 1:
        raise Refused("no '@' between the code and the hub address" if "@" not in head else "more than one '@'")
    code, hostport = head.split("@")
    try:
        code = normalise_code(code).decode("ascii")
    except ValueError:
        raise Refused("the code: not 20 characters of the join code's alphabet once read as K5P §4.9 reads a typed code")
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0 or hostport[end + 1:end + 2] != ":":
            raise Refused("no port after the bracketed address")
        host, port = hostport[:end + 1], hostport[end + 2:]
    else:
        if ":" not in hostport:
            raise Refused("no port")
        host, port = hostport.rsplit(":", 1)
    addr = address(host)
    p = port_of(port)
    return OrderedDict([("code", code), ("hub address", str(addr)), ("ip version", addr.version), ("port", p),
                        ("hub S", b32_decode(s_b32, "the hub S")), ("network_id", b32_decode(nid_b32, "the network_id"))])


def write(code, addr, port, hub_s, network_id):
    """A join line written: the code as its 20 characters, IPv6 in brackets, each key in its one spelling."""
    a = ipaddress.ip_address(addr)
    host = "[%s]" % a if a.version == 6 else str(a)
    return "%s%s@%s:%d/%s/%s" % (PREFIX, normalise_code(code).decode("ascii"), host, port, b32_encode(hub_s),
                                 b32_encode(network_id))


def write_back(parts):
    return write(parts["code"], parts["hub address"], parts["port"], parts["hub S"], parts["network_id"])


def start_join(line):
    """The joiner given a line: the parts it will use, or a refusal and nothing sent (no handshake starts)."""
    try:
        return parse(line), []
    except Refused as e:
        return None, "refused (%s); nothing sent: no handshake starts" % e


# ---------------------------------------------------------------- SL-CN156

def _flip_last(s):
    """The same key with a spare bit of its last character set."""
    i = B32.index(s[-1])
    return s[:-1] + B32[i | 1]


def sl_cn156(g):
    from .join import World
    out = g.run()
    W = World(g, out)
    code = g.inputs["join"]["code"]
    assert O.join_values(W.nid, code)[0] == W.invite_id          # inv1's code: the line's code is the invite's
    hub = W.hub_record
    v4, v6 = ipaddress.IPv4Address(hub.addr4), ipaddress.IPv6Address(hub.addr6)
    honest = write(code, v4, hub.port4, hub.S, W.nid)
    s32, n32 = b32_encode(hub.S), b32_encode(W.nid)
    base = "@%s:%d/%s/%s" % (v4, hub.port4, s32, n32)
    lines = OrderedDict([
        ("the honest line (SL-CN16's world: inv1's code, the hub's record at e8)", ("read", honest)),
        ("another prefix (k5n2:)", ("refused", "k5n2:" + code + base)),
        ("a code of 19 characters", ("refused", PREFIX + code[:19] + base)),
        ("a code with a U", ("refused", PREFIX + code[:19] + "U" + base)),
        ("port 0", ("refused", "%s%s@%s:0/%s/%s" % (PREFIX, code, v4, s32, n32))),
        ("no port", ("refused", "%s%s@%s/%s/%s" % (PREFIX, code, v4, s32, n32))),
        ("a name where the address belongs", ("refused", "%s%s@hub.example:%d/%s/%s" % (PREFIX, code, hub.port4, s32, n32))),
        ("the hub S in upper-case base32", ("refused", "%s%s@%s:%d/%s/%s" % (PREFIX, code, v4, hub.port4, s32.upper(), n32))),
        ("the hub S of 51 characters", ("refused", "%s%s@%s:%d/%s/%s" % (PREFIX, code, v4, hub.port4, s32[:51], n32))),
        ("the hub S with a spare bit set in its last character",
         ("refused", "%s%s@%s:%d/%s/%s" % (PREFIX, code, v4, hub.port4, _flip_last(s32), n32))),
        ("a fourth part after the network_id", ("refused", honest + "/" + n32)),
        ("no '@'", ("refused", "%s%s%s:%d/%s/%s" % (PREFIX, code, v4, hub.port4, s32, n32))),
        ("a port with a leading zero (05000)", ("refused", "%s%s@%s:05000/%s/%s" % (PREFIX, code, v4, s32, n32))),
        ("an IPv4 octet with a leading zero (198.018.0.1)",
         ("refused", "%s%s@198.018.0.1:%d/%s/%s" % (PREFIX, code, hub.port4, s32, n32))),
        ("an IPv6 address in upper case",
         ("refused", "%s%s@[%s]:%d/%s/%s" % (PREFIX, code, str(v6).upper(), hub.port6, s32, n32))),
        ("an IPv6 address with its zero run written out",
         ("refused", "%s%s@[%s]:%d/%s/%s" % (PREFIX, code, ":".join("%x" % int(x, 16) for x in v6.exploded.split(":")),
                                            hub.port6, s32, n32))),
        ("an IPv4 address as [::ffff:198.18.0.1]",
         ("refused", "%s%s@[::ffff:198.18.0.1]:%d/%s/%s" % (PREFIX, code, hub.port6, s32, n32))),
        ("the code in lower case with hyphens", ("read", PREFIX + "-".join(code.lower()[i:i + 5] for i in range(0, 20, 5)) + base)),
        ("the code with O for 0", ("read", PREFIX + "O" + code[1:] + base)),
        ("an IPv6 hub address in square brackets", ("read", write(code, v6, hub.port6, hub.S, W.nid))),
        ("an IPv6 hub address without brackets", ("refused", "%s%s@%s:%d/%s/%s" % (PREFIX, code, v6, hub.port6, s32, n32))),
    ])
    steps = []
    for what, (expect, line) in lines.items():
        parts, sent = start_join(line)
        if expect == "refused":
            assert parts is None, (what, line)
            steps.append(OrderedDict([("line", what), ("join line", line), ("expect", "refused; nothing sent"),
                                      ("mine", sent)]))
            continue
        assert parts is not None and sent == [], (what, sent)
        back = write_back(parts)
        assert parse(back) == parts
        if what.startswith("the honest") or what.startswith("an IPv6"):
            assert back == line, (what, back, line)            # written back, byte for byte
        steps.append(OrderedDict([("line", what), ("join line", line), ("expect", "read"),
                                  ("mine", OrderedDict([("code", parts["code"]), ("hub address", parts["hub address"]),
                                                        ("port", parts["port"]), ("hub S", parts["hub S"].hex()),
                                                        ("network_id", parts["network_id"].hex())])),
                                  ("written back", back), ("written back is the line read", back == line)]))
    return OrderedDict([
        ("case", "SL-CN156"), ("rows", "CN156 (control drafts 80 and 81)"), ("spec", "9.2 (L668); K5P 4.9"),
        ("what", "what is not a join line, and what is read: every line CN156 lists, the honest line of SL-CN16's world, "
                 "and IPv6 lines with and without brackets"),
        ("from", "from the spec's text (L668, L900): no case file; the reference made it, and an implementation's parser is "
                 "held to it"),
        ("the line's parts", OrderedDict([("code", "inv1's code, inputs.json's join code (its invite_id is inv1's)"),
                                          ("hub", "the hub's record at e8 (inputs.json's hub, whose ports e5 set to "
                                                  "5001): %s port %d, and %s port %d" % (v4, hub.port4, v6, hub.port6)),
                                          ("hub S", hub.S.hex()), ("network_id", W.nid.hex())])),
        ("readings", ["a line written back from one read writes the code as its 20 characters, so a line read with its code "
                      "in lower case, with hyphens or with O for 0 is written back in the code's one form; the honest line "
                      "and the IPv6 line are written back byte for byte",
                      "an IPv6 address is written in RFC 5952's canonical form, its one spelling (control draft 81)"]),
        ("steps", steps)])


def main(out_dir):
    from .tier1 import Gen
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    rec = sl_cn156(Gen(os.path.join(here, "cases", "control")))
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "sl-cn156.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(s["line"], s["mine"] if isinstance(s["mine"], str) else "read") for s in rec["steps"]]
