"""Control draft 81, §9.2 L668: the address and the port have one spelling (a port with no leading zero; IPv4 dotted
decimal with no leading zero, never IPv4-mapped; IPv6 in RFC 5952's canonical form); SL-CN156 remade; and the mutations
'a leading zero is accepted', 'a mapped address is accepted' and 'non-canonical IPv6 is accepted'."""

import ipaddress
import unittest

from k5pref.cplane import joinline as JL

CODE = "0123456789ABCDEFGHJK"
S, NID = bytes(range(32)), bytes(range(100, 132))


def line(host, port="5000"):
    return "%s%s@%s:%s/%s/%s" % (JL.PREFIX, CODE, host, port, JL.b32_encode(S), JL.b32_encode(NID))


def refusal(l):
    """The reason a line is refused, or None."""
    try:
        JL.parse(l)
    except JL.Refused as e:
        return str(e)
    return None


def refused(l):
    try:
        JL.parse(l)
    except JL.Refused:
        return True
    return False


class TestRFC5952(unittest.TestCase):
    """What v6_canonical leans on: Python's ipaddress writes RFC 5952's form (§4.1 to §4.3)."""

    def test_the_rules(self):
        for given, canonical in (("2001:DB8::1", "2001:db8::1"),                 # 4.3: lower case
                                 ("2001:0db8::0001", "2001:db8::1"),             # 4.1: no leading zero in a group
                                 ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),        # 4.2.1: the run as '::'
                                 ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),   # 4.2.2: one zero group stays
                                 ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),        # 4.2.3: the longest run
                                 ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1")):  # 4.2.3: the first of equal runs
            with self.subTest(given):
                self.assertEqual(str(ipaddress.IPv6Address(given)), canonical)


class TestOneSpelling(unittest.TestCase):
    def test_port_leading_zero(self):
        self.assertTrue(refused(line("198.19.0.1", "05000")))
        self.assertEqual(JL.parse(line("198.19.0.1", "5000"))["port"], 5000)

    def test_ipv4_leading_zero(self):
        self.assertTrue(refused(line("198.018.0.1")))

    def test_mapped(self):
        """Refused for being IPv4-mapped (L668), by that rule: on Python 3.12 ipaddress writes '::ffff:c612:1', so the
        canonical-form rule refuses the same line too, and a bare 'refused' would let a missing mapped rule pass."""
        r = refusal(line("[::ffff:198.18.0.1]"))
        self.assertIsNotNone(r)
        self.assertIn("IPv4-mapped", r)

    def test_non_canonical_ipv6(self):
        for h in ("[2001:2:0:FFFF::1]", "[2001:2:0:ffff:0:0:0:1]", "[2001:0002:0:ffff::1]"):
            with self.subTest(h):
                self.assertTrue(refused(line(h)))
        self.assertFalse(refused(line("[2001:2:0:ffff::1]")))

    def test_read_is_written(self):
        for h in ("198.19.0.1", "[2001:2:0:ffff::1]"):
            l = line(h)
            self.assertEqual(JL.write_back(JL.parse(l)), l)


class TestMutants(unittest.TestCase):
    def _fails(self, patches, *rows):
        old = {k: getattr(JL, k) for k in patches}
        for k, v in patches.items():
            setattr(JL, k, v)
        try:
            for row in rows:
                with self.assertRaises(AssertionError):
                    row()
        finally:
            for k, v in old.items():
                setattr(JL, k, v)

    def test_a_leading_zero_accepted(self):
        def lenient_port(port):
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                raise JL.Refused("port")
            return int(port)

        def lenient_v4(host):
            parts = host.split(".")
            if len(parts) != 4 or not all(p.isdigit() for p in parts):
                raise JL.Refused("not IPv4")
            return ipaddress.IPv4Address(".".join(str(int(p)) for p in parts))
        t = TestOneSpelling
        self._fails({"port_of": lenient_port, "v4": lenient_v4}, t("test_port_leading_zero").test_port_leading_zero,
                    t("test_ipv4_leading_zero").test_ipv4_leading_zero)

    def test_a_mapped_address_accepted(self):
        self._fails({"v6_mapped": lambda a: None}, TestOneSpelling("test_mapped").test_mapped)

    def test_non_canonical_ipv6_accepted(self):
        self._fails({"v6_canonical": lambda inner, a: None},
                    TestOneSpelling("test_non_canonical_ipv6").test_non_canonical_ipv6)


if __name__ == "__main__":
    unittest.main()
