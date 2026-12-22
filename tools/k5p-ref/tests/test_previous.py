"""N56 (K5P draft 43): several previous sessions, and §5's limit of 4."""

import json
import os
import unittest

from k5pref import scenarios as S

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestPrevious(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "n56-previous-sessions.json")) as f:
            cls.v = json.load(f)["N56"]

    def test_limit(self):
        self.assertEqual(S.PREVIOUS_MAX, 4)

    def test_instants(self):
        ends = list(self.v["how each of A's sessions ended"].values())
        self.assertTrue(ends[0][0].startswith("t=10 erased the previous session"))
        for k in (1, 2, 3):
            self.assertTrue(ends[k][0].startswith("t=19 timer: KEEP_PREVIOUS ended"), ends[k])
        self.assertTrue(ends[4][0].startswith("t=20 timer: KEEP_PREVIOUS ended"), ends[4])
        self.assertEqual(ends[5], [])                               # session 6 is current
        late = [e for e in self.v["trace"] if e["t"] == 10.5]
        self.assertIn("4.5/no-session", late[0]["dropped at the receiver"])

    def test_four_packets_at_9_s_authenticate(self):
        at9 = [e for e in self.v["trace"] if e["t"] == 9.0]
        self.assertEqual(len(at9), 4)
        self.assertTrue(all("dropped at the receiver" not in e for e in at9))


if __name__ == "__main__":
    unittest.main()
