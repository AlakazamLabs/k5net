"""Control draft 80, §9.2 L668: the join line read and written (k5pref.cplane.joinline): the hub address (IPv4 dotted,
IPv6 in square brackets, never a name; a port 1 to 65535), each key's one base32 spelling, the code as K5P §4.9 reads a
typed code, and the line's shape; SL-CN156 as committed; and the mutations."""

import ipaddress
import json
import os
import unittest

from k5pref.cplane import joinline as JL
from k5pref.cplane.tier1 import Gen

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SL = os.path.join(HERE, "vectors", "control", "spec-led", "sl-cn156.json")
CODE = "0123456789ABCDEFGHJK"
S, NID = bytes(range(32)), bytes(range(100, 132))


def line(host="198.19.0.1", port="5000", s=None, nid=None, code=CODE, prefix=JL.PREFIX):
    return "%s%s@%s:%s/%s/%s" % (prefix, code, host, port, s or JL.b32_encode(S), nid or JL.b32_encode(NID))


class TestSpelling(unittest.TestCase):
    def test_one_spelling(self):
        for k in (bytes(32), bytes([255]) * 32, S, NID):
            e = JL.b32_encode(k)
            self.assertEqual((len(e), e, JL.b32_decode(e, "k")), (52, e.lower(), k))

    def test_a_spare_bit_set_is_refused(self):
        e = JL.b32_encode(S)
        with self.assertRaises(JL.Refused):
            JL.parse(line(s=JL._flip_last(e)))

    def test_upper_case_is_refused(self):
        with self.assertRaises(JL.Refused):
            JL.parse(line(s=JL.b32_encode(S).upper()))


class TestAddress(unittest.TestCase):
    def test_ipv6_in_brackets_and_written_back(self):
        l = JL.write(CODE, ipaddress.IPv6Address("2001:2:0:ffff::1"), 5000, S, NID)
        self.assertIn("@[2001:2:0:ffff::1]:5000/", l)
        self.assertEqual(JL.write_back(JL.parse(l)), l)

    def test_ipv6_without_brackets_is_refused(self):
        with self.assertRaises(JL.Refused):
            JL.parse(line(host="2001:2:0:ffff::1"))

    def test_a_host_name_is_refused(self):
        with self.assertRaises(JL.Refused):
            JL.parse(line(host="hub.example"))

    def test_ports(self):
        for p in ("0", "65536", "", "5x"):
            with self.subTest(p), self.assertRaises(JL.Refused):
                JL.parse(line(port=p))
        self.assertEqual(JL.parse(line(port="65535"))["port"], 65535)


class TestRecord(unittest.TestCase):
    def test_committed(self):
        with open(SL) as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(JL.sl_cn156(Gen(os.path.join(HERE, "cases", "control"))))))

    def test_nothing_sent(self):
        parts, sent = JL.start_join(line(prefix="k5n2:"))
        self.assertIsNone(parts)
        self.assertTrue(sent.startswith("refused") and "nothing sent" in sent)


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, row):
        old = getattr(JL, attr)
        setattr(JL, attr, new)
        try:
            with self.assertRaises(AssertionError):
                row()
        finally:
            setattr(JL, attr, old)

    def _decode(self, check_spare=True, lower=False):
        def f(s, what):
            if lower:
                s = s.lower()
            if len(s) != 52 or any(ch not in JL.B32 for ch in s):
                raise JL.Refused(what)
            n = 0
            for ch in s:
                n = (n << 5) | JL.B32.index(ch)
            if check_spare and n & 0xF:
                raise JL.Refused(what)
            return (n >> 4).to_bytes(32, "big")
        return f

    def test_spare_bit_accepted(self):
        self._fails("b32_decode", self._decode(check_spare=False),
                    TestSpelling("test_a_spare_bit_set_is_refused").test_a_spare_bit_set_is_refused)

    def test_upper_case_accepted(self):
        self._fails("b32_decode", self._decode(lower=True), TestSpelling("test_upper_case_is_refused").test_upper_case_is_refused)

    def test_ipv6_without_brackets_accepted(self):
        orig = JL.address

        def bare(host):
            if ":" in host and not host.startswith("["):
                return ipaddress.IPv6Address(host)
            return orig(host)
        self._fails("address", bare, TestAddress("test_ipv6_without_brackets_is_refused").test_ipv6_without_brackets_is_refused)

    def test_host_name_accepted(self):
        orig = JL.address

        def names(host):
            try:
                return orig(host)
            except JL.Refused:
                return ipaddress.IPv4Address("198.19.0.1")      # as if the name were looked up
        self._fails("address", names, TestAddress("test_a_host_name_is_refused").test_a_host_name_is_refused)


if __name__ == "__main__":
    unittest.main()
