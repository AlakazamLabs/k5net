"""Control draft 117: an approval key enrolled by its typed fingerprint (CN178, node-enrol-fingerprint), with mutations."""

import unittest

from k5pref.cplane import cn178 as C, enrol as EN


def fails(test, obj, attr, new, fn=lambda: C.check(C.run())):
    old = obj.__dict__[attr] if isinstance(obj, type) else getattr(obj, attr)
    setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(obj, attr, old)


class TestRecord(unittest.TestCase):
    def test_cn178(self):
        C.cn178()


class TestSpelling(unittest.TestCase):
    def test_known_spellings(self):
        self.assertEqual(EN.spell(bytes(16)), "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa")
        self.assertEqual(EN.spell(b"\xff" * 16), "7777-7777-7777-7777-7777-7777-74")     # 128 ones, two zero spare bits
        self.assertEqual(EN.spell(b"\x80" + bytes(15)), "qaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa")

    def test_round_trip(self):
        for i in range(64):
            fp = EN.HASH(bytes([i]))[:16]
            self.assertEqual(EN.read_typed(EN.spell(fp)), fp)
            self.assertEqual(EN.read_typed(EN.spell(fp).upper().replace("-", " ")), fp)

    def test_the_label(self):
        rec = bytes(34)
        self.assertEqual(EN.fingerprint(bytes(32), rec), EN.HASH(b"k5r enrol fp" + bytes(32) + rec)[:16])

    def test_every_bit_compared(self):
        K, _ = C.keys()
        fp = EN.fingerprint(EN.BIRTH, K)
        for bit in range(128):
            n = int.from_bytes(fp, "big") ^ (1 << bit)
            b = EN.Builder(EN.BIRTH, "entry 0")
            self.assertFalse(b.enrol(K, EN.spell(n.to_bytes(16, "big"))), bit)
            self.assertTrue(b.compared and b.listed == [])


class TestMutants(unittest.TestCase):
    def test_the_scanned_label(self):
        """The fingerprint made under the scanned secret's label: (g) is listed."""
        fails(self, EN, "LABEL", EN.SCANNED_LABEL)

    def test_network_id_ignored(self):
        orig = EN.fingerprint
        fails(self, EN, "fingerprint", lambda nid, rec: orig(EN.BIRTH, rec))

    def test_case_not_read(self):
        orig = EN.read_typed

        def strict(typed):
            if typed != typed.lower():
                raise EN.NotAFingerprint("upper case")
            return orig(typed)
        fails(self, EN, "read_typed", strict)

    def test_spare_bits_not_checked(self):
        def loose(typed):
            s = typed.lower().replace(" ", "").replace("-", "")
            if len(s) != 26 or any(ch not in EN.B32 for ch in s):
                raise EN.NotAFingerprint("no")
            n = 0
            for ch in s:
                n = (n << 5) | EN.B32.index(ch)
            return (n >> 2).to_bytes(16, "big")
        fails(self, EN, "read_typed", loose)

    def test_computed_shown_first(self):
        """B shows the fingerprint it computed before the person types theirs."""
        orig = EN.Builder.enrol

        def enrol(self, record, typed):
            self.show("the record's fingerprint: %s" % EN.spell(EN.fingerprint(self.network_id, record)))
            return orig(self, record, typed)
        fails(self, EN.Builder, "enrol", enrol)

    def test_refusal_shows_the_value(self):
        orig = EN.Builder.enrol

        def enrol(self, record, typed):
            ok = orig(self, record, typed)
            if not ok:
                self.screen[-1] += " (the record's is %s)" % EN.spell(EN.fingerprint(self.network_id, record))
            return ok
        fails(self, EN.Builder, "enrol", enrol)

    def test_listed_without_a_fingerprint(self):
        orig = EN.Builder.enrol

        def enrol(self, record, typed):
            if typed is None:
                self.listed.append(record)
                self.show("listed with no fingerprint")
                return True
            return orig(self, record, typed)
        fails(self, EN.Builder, "enrol", enrol)

    def test_a_prefix_compared(self):
        """Only the first 15 bytes compared: a change in the last bits goes through."""
        orig = EN.fingerprint
        fails(self, EN, "read_typed", (lambda o: lambda t: o(t)[:15] + orig(EN.BIRTH, C.keys()[0])[15:])(EN.read_typed),
              lambda: TestSpelling("test_every_bit_compared").test_every_bit_compared())


if __name__ == "__main__":
    unittest.main()
