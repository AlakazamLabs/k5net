"""Control draft 55: the newest heartbeat is saved with top and handed on after a restart (§6.1); row CN136,
the site's power cut, as a three-machine record."""

import json
import os
import unittest

from k5pref.cplane import objects as O, sitecut, tier1, timecase

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")


class TestSavedHeartbeat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        g = tier1.Gen(CASES)
        g.run()
        cls.g, cls.W = g, timecase.build_world(g)

    def test_committed_record_matches(self):
        rec = sitecut.cn136()
        with open(os.path.join(HERE, "vectors", "control", "node", "cn136-site-cut.json")) as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(rec)))

    def test_restart_keeps_it_and_a_reroot_holds_none(self):
        log = []
        _l, objs, m = timecase.definitions(self.g, self.W, ["HB h1 s1 1500 0 on", "RR r1 2 2000 0 s2",
                                                          "MACHINE M s1 saved 1000 1000"], log)
        h1 = objs["h1"][1]
        self.assertIsNone(m.hand())
        m.give_heartbeat(h1, "h1")
        m.restart()
        self.assertEqual(m.hand(), h1)                  # saved with top: a restart keeps it
        m.give_reroot(objs["r1"][1], "r1")
        self.assertEqual(log[-1], "> APPLY M r1")
        self.assertIsNone(m.hand())                     # a top a re-root set holds none
        self.assertFalse(m.top_from_hb)

    def test_cn138_committed_record_matches(self):
        rec = sitecut.cn138()
        with open(os.path.join(HERE, "vectors", "control", "node", "cn138-lost-record.json")) as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(rec)))

    def test_draft_55_fails_cn138(self):
        """Mutant: est saved only every 60 s (draft 55): after the lost record top starts from the old saved est,
        1,000, and the recorded heartbeat of issued 5,000 is accepted. CN138 fails."""
        orig = timecase.TimeMachine.give_heartbeat

        def lagging(self, b, label, via=None):
            before = self.saved_est
            orig(self, b, label, via)
            self.saved_est = before
        timecase.TimeMachine.give_heartbeat = lagging
        try:
            with self.assertRaises(AssertionError):
                sitecut.cn138()
        finally:
            timecase.TimeMachine.give_heartbeat = orig

    def test_draft_54_fails_cn136(self):
        """Mutant: the heartbeat not saved (draft 54's text): the hubs hold none after the cut, and CN136 (a) fails."""
        orig = timecase.TimeMachine.restart

        def forgetful(self):
            orig(self)
            self.held_hb = None
        timecase.TimeMachine.restart = forgetful
        try:
            with self.assertRaises(AssertionError):
                sitecut.cn136()
        finally:
            timecase.TimeMachine.restart = orig


if __name__ == "__main__":
    unittest.main()
