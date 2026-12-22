"""N57 (K5P draft 45): a session made before a suspension, at a hub."""

import json
import os
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestSuspended(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "n57-suspended-at-hub.json")) as f:
            cls.v = json.load(f)["N57"]

    def test_account(self):
        b = self.v["B events"]
        self.assertTrue(any(e.startswith("t=5 erased the normal session") for e in b))
        self.assertIn("t=5 kept the pair key (§2: at a hub, only the pair key is kept)", b)
        self.assertTrue(any(e.startswith("t=10 got CONF; created a control-only session") for e in b))
        self.assertTrue(any(e.startswith("t=10.1 dropped control frame 0x17 on the door") for e in b))

    def test_door(self):
        d = self.v["door at B"]
        self.assertEqual((d["kind"], d["frames dropped by type"], d["packets dropped and counted by the transport"]),
                         ("control-only", 1, 1))
        ip = [e for e in self.v["trace"] if e["t"] == 10.2]
        self.assertIn("6/limited", ip[0]["dropped at the receiver"])


    def test_door_frames(self):
        with open(os.path.join(HERE, "vectors", "n57-suspended-at-hub.json")) as f:
            v = json.load(f)["N57 (the door's frames)"]
        self.assertEqual([e.split()[0] + " " + e.split()[4] for e in v["dropped at B (the hub)"]],
                         ["t=10.2 0x27", "t=10.3 0x11"])       # ENTRY_PART (kind 1), GET_ENTRIES from the member
        self.assertEqual([e.split()[0] + " " + e.split()[4] for e in v["dropped at A (the member)"]],
                         ["t=10.4 0x27"])                       # GET_PART (kind 0) from the hub
        self.assertEqual(len(v["taken"]), 2)                    # GET_HELD at the hub, HEAD at the member


class TestN5bDoor(unittest.TestCase):
    """K5P draft 109: N5b on the clock: the door takes the member's CAND and drops its CAND_ACK; with mutations."""

    def test_record(self):
        from k5pref import suspended as S
        S.n5b_door()

    def _fails(self, new):
        from k5pref import scenarios as SC, suspended as S
        old = SC.door_in_takes
        SC.door_in_takes = new(old)
        try:
            self.assertRaises(AssertionError, S.n5b_door)
        finally:
            SC.door_in_takes = old

    def test_no_cand(self):
        self._fails(lambda orig: lambda ct, body: ct != 0x30 and orig(ct, body))

    def test_takes_cand_ack(self):
        self._fails(lambda orig: lambda ct, body: ct == 0x31 or orig(ct, body))


if __name__ == "__main__":
    unittest.main()
