"""K5P draft 100: N99 (a non-empty packet on a newer session counts for a waiting previous session only 5 s or more
after that one became Established), with its mutation; and N50 and N98 (d), which the rule moves."""

import unittest

from k5pref import clock as CK
from k5pref import n99 as C


class TestN99(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.set_n99()["vectors"][0]["id"], "N99")

    def test_before_draft_100(self):
        old = CK.TMachine.newer_counts
        CK.TMachine.newer_counts = lambda self, p, now: True
        try:
            a, b = C.run_a(), C.run_b()
        finally:
            CK.TMachine.newer_counts = old
        self.assertRaises(AssertionError, C.check_a, a)
        self.assertRaises(AssertionError, C.check_b, b)
        self.assertEqual([e[0] for e in C.erased(b, "B")], [12.001])           # the row's 'before draft 100'
        self.assertTrue(C.erased(a, "A") and C.erased(a, "B"), a)

    def test_exactly_five_seconds(self):
        """'5 s or more': a packet exactly 5 s after the session became Established counts."""
        m = CK.TMachine.__new__(CK.TMachine)

        class P:
            established_at = 1.004
        self.assertTrue(m.newer_counts(P, 6.004))
        self.assertFalse(m.newer_counts(P, 6.003))


if __name__ == "__main__":
    unittest.main()
