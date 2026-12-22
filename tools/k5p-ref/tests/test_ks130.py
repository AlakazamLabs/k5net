"""Control draft 130 in KC's signer (the tier 2 KS runner, signer.Signer): a HEAD that named a head never delivered (a
"fail" hub's) does not count for the 150 seconds of a network submission; with a mutation, the rule before it."""

import os
import unittest

from k5pref.cplane import signer as S
from k5pref.cplane.tier1 import Gen

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# T2-KS-04's world and T2-KS-05's two hubs: h1 behind (names the signer's own head), hf fail (names heads it never
# delivers). Both send HEAD at 0 s; hf's named head fails at 10 s and the signer is caught up. hf names another at 100 s.
# y1 is submitted from the network at 160 s: the last HEAD that counts is h1's of 0 s, 160 s before.
CASE = {
    "id": "KS130",
    "definitions": ["HUB h1 behind", "HUB hf fail", "NHUBS 2", "SIGNER p0 1000 s1", "BODY y1 p0 ord -"],
    "events": ["START clean", "HEADFROM h1", "HEADFROM hf", "TICKS 100", "HEADFROM hf", "TICKS 60", "SUBMIT y1 net"],
}


def every_head_counts(self, kind):
    """The rule before draft 130: any HEAD from a hub sets the mark."""
    return True


class TestFailHead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = Gen(os.path.join(HERE, "cases", "control"))
        cls.g.run()

    def run_it(self):
        _W, _o, log, end, codes = S.run_case(self.g, CASE)
        return log, end, codes

    def test_fail_head_does_not_count(self):
        log, end, codes = self.run_it()
        self.assertTrue(end["caught up"], end)
        self.assertEqual([(n, c) for n, c, _w in codes], [("y1", 8)], codes)
        self.assertNotIn("> COSIGN y1", log)

    def test_mutation_every_head_counts(self):
        old = S.Signer.head_counts
        S.Signer.head_counts = every_head_counts
        try:
            log, _end, codes = self.run_it()
        finally:
            S.Signer.head_counts = old
        self.assertIn("> COSIGN y1", log)
        self.assertEqual(codes, [])

    def test_behind_head_still_counts(self):
        # the same with h1's HEAD at 100 s in place of hf's: 60 s before, so y1 is co-signed
        case = dict(CASE, events=["START clean", "HEADFROM h1", "HEADFROM hf", "TICKS 100", "HEADFROM h1", "TICKS 60",
                                  "SUBMIT y1 net"])
        _W, _o, log, _end, codes = S.run_case(self.g, case)
        self.assertIn("> COSIGN y1", log)
        self.assertEqual(codes, [])


if __name__ == "__main__":
    unittest.main()
