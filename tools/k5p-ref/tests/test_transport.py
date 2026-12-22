"""§8.1 (draft 20): the control marker makes a control frame only in a class 0
packet on lane 0; elsewhere it is an ordinary plaintext of that lane and class."""

import unittest

from k5pref import vectors as V
from k5pref import fixtures as F


class TestMarkerScope(unittest.TestCase):
    def test_marker_only_class0_lane0(self):
        x = V.chain_run(2)
        si, sr = x["si2"], x["sr2"]           # V2's normal session, two lanes
        pt = b"\x00K5C" + bytes(28)
        self.assertEqual(sr.open(si.seal(pt, lane=0))[0], "control")
        self.assertEqual(sr.open(si.seal(pt, lane=1))[0], "ip")
        self.assertEqual(sr.open(si.seal(pt, lane=0, flags=2))[0], "ip")


if __name__ == "__main__":
    unittest.main()
