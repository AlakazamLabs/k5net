"""Control draft 138: CN197 (the signer's binding limits across a device-key replacement), with the row's mutation."""

import unittest

from k5pref.cplane import cn197 as C
from k5pref.cplane.signer import Signer


class KeepsOldPeerId(Signer):
    """Before draft 138: the limits stay under the old peer_id."""

    def device_replaced(self, old, new):
        pass


class TestCN197(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn197()["record"], "node-binding-limits-follow-the-machine")

    def test_old_peer_id(self):
        a = C.run("a", KeepsOldPeerId)
        self.assertEqual([e[2] for e in a["events (t, what, the signer's answer, why, alarms so far)"] if e[0] == 1200],
                         ["co-signed"])                                       # the row's 'co-signed at 1,200 s'
        self.assertRaises(AssertionError, C.check, a, "a")
        b = C.run("b", KeepsOldPeerId)
        self.assertEqual([e[2] for e in b["events (t, what, the signer's answer, why, alarms so far)"] if e[0] == 3600],
                         ["SUBMIT_RESULT 7"])                                 # refused, as for another hub's binding
        self.assertRaises(AssertionError, C.check, b, "b")


if __name__ == "__main__":
    unittest.main()
