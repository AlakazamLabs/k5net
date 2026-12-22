"""A static-key rotation's 24 hours (K5P §2; control §3.4): the verdicts of vectors/n-rotation-24h."""

import json
import os
import unittest

from k5pref import rotation24 as R
from k5pref.responder import Roster, RosterEntry
from k5pref import vectors as V

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestRotation24(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "n-rotation-24h.json")) as f:
            cls.v = json.load(f)

    def verdicts(self, part):
        return {c["id"]: (c["INIT verdict"].split(":")[0], (c.get("CONF verdict") or "-").split(":")[0])
                for c in self.v[part]["cases"]}

    def test_other_machine(self):
        self.assertEqual(self.verdicts("A: another machine rotated"),
                         {"A1": ("answered", "ACK"), "A2": ("dropped at 4.1/6 (S_i is not exactly one member's or hub's key)", "-"),
                          "A3": ("answered", "dropped at 4.5/4 (S_i is no longer the principal's key)"),
                          "A4": ("answered", "ACK"),
                          "A5": ("dropped at 4.1/6 (S_i is not exactly one member's or hub's key)", "-")})

    def test_own_rotation(self):
        self.assertEqual(self.verdicts("B: the responder's own S rotated"),
                         {"B1": ("answered", "ACK"), "B2": ("dropped at 4.1/2 (mac1)", "-"), "B3": ("answered", "ACK"),
                          "B4": ("answered", "dropped at 4.5/4 (this machine's previous static key's 24 hours are over)")})

    def test_current_record_wins(self):
        c = self.v["C: the current record wins"]
        self.assertIn(c["Y's peer_id"], c["cases"][0]["CONF verdict"])

    def test_draft_42_rows(self):
        v = self.v
        self.assertEqual(v["N51"]["old S_r at 86,399.999 s"]["biscuit flags"], "0x03")
        self.assertTrue(v["N51"]["old S_r at 86,400 s"]["INIT verdict"].startswith("dropped at 4.1/2"))
        self.assertTrue(v["N52"]["the late CONF"]["CONF verdict"].startswith("dropped at 4.5/4"))
        self.assertTrue(v["N53"]["to the oldest S_r"]["INIT verdict"].startswith("dropped at 4.1/2"))
        self.assertTrue(v["N53"]["S_i the other machine's oldest key"]["INIT verdict"].startswith("dropped at 4.1/6"))
        self.assertTrue(v["N54"]["applied, restarted: to the old S_r"]["INIT verdict"].startswith("dropped at 4.1/2"))
        n55 = v["N55"]
        self.assertEqual(n55["PK1s R sent on the old-key session (t)"], [10.0, 10.5, 11.5, 13.5, 17.5, 25.5, 33.5])
        self.assertEqual(n55["pair-key frames O dropped there"], 7)          # every resend, counted
        self.assertEqual(n55["O's alarms"], [])
        self.assertIn(["t=40", "pair-key timer: AwaitPK2 -> Idle"], n55["R's timer firings"])
        self.assertIn(["t=50", "§8.5: committed on a restricted session it initiated"], n55["R's timer firings"])
        self.assertIn("INIT (handshake 3)", [e["what"] for e in n55["trace"]])
        self.assertEqual(n55["sessions at O at the end, made with current keys"], ["normal"])
        self.assertEqual(n55["the pair key both hold at the end (id)"], "527f15cf0631840a")
        self.assertEqual(len(n55["trace"]), 25)
        self.assertEqual([k for _s, k in v["the rotated machine's initiating key"]["table (situation, key)"]],
                         ["old", "new", "old", "old", "new", "old", "new"])

    def test_v13_old_half_has_bit_1(self):
        with open(os.path.join(HERE, "vectors", "v13-rotation.json")) as f:
            v13 = json.load(f)
        for suite in ("suite 1", "suite 2"):
            old = v13[suite]["to the old S_r"]["RESP"]["biscuit plaintext"]
            new = v13[suite]["to the new S_r"]["RESP"]["biscuit plaintext"]
            self.assertEqual(int(old[2:4], 16) & 2, 2)
            self.assertEqual(int(new[2:4], 16) & 2, 0)

    def test_window_is_half_open(self):
        I, Rr = V.identities()
        ro = V.roster_of(I, Rr)
        ro.rotate(I.peer_id, Rr, 0.0)                # any new identity: only the old S's window is read
        self.assertTrue(ro.static_ok(I.peer_id, I.S, R.DAY - 0.001))
        self.assertFalse(ro.static_ok(I.peer_id, I.S, R.DAY))

    def test_every_sentence_quoted_is_in_the_spec(self):
        spec = open(os.path.join(HERE, "..", "..", "spec", "k5p-v1.md")).read() + \
               open(os.path.join(HERE, "..", "..", "spec", "k5p-control-v1.md")).read()
        flat = spec.replace("**", "")
        for k, sent in R.SENT.items():
            with self.subTest(k):
                self.assertIn(sent.replace("**", ""), flat)


if __name__ == "__main__":
    unittest.main()
