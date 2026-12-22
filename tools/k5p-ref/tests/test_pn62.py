"""Paths draft 31: PN62 (the first measurement on a path Validated again; a relayed path's ceiling), with mutations:
each rule has one, and the row's check must refuse it."""

import unittest

from k5pref import pn62 as C


class FiveSecondsFromValidation(C.World):
    """Before draft 31: the first measurement 5 s after the path is Validated."""

    def meas_due_on_validation(self, p, t):
        return t + 5000


class TestPN62(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.pn62()["record"], "pn62-measured-at-once-and-the-ceiling")

    def test_measured_five_seconds_later(self):
        x = C.run(FiveSecondsFromValidation)
        after = [s[0] for s in x["requests on the path from 19.998 s (t, its state then, K5P bytes, why)"] if s[0] >= 20.0]
        self.assertEqual(after[0], 25.0)
        self.assertRaises(AssertionError, C.check, x)

    def test_no_ceiling(self):
        x = C.run(ceiling=None)
        self.assertTrue(any("1408" in l for l in x["§8's tries above it"]), x["§8's tries above it"])
        self.assertRaises(AssertionError, C.check, x)


if __name__ == "__main__":
    unittest.main()
