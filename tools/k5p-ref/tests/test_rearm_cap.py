"""Control draft 54, §6.3 rule 7: a hub is counted for at most 4 different heartbeats of one issued; a fifth
forgets THAT hub's oldest (the one it was first counted for among those it still is), removing only that hub
from that heartbeat's count; a hub handing again one it is counted for changes nothing. A re-arm is decided at a
hand-over only."""

import os
import unittest

from k5pref.cplane import objects as O, tier1, timecase

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
HUBS5 = ["ha", "hb", "hc", "hd", "he"]       # five hubs: more than half is 3, so two hubs alone re-arm nothing


class TestRearmCap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        g = tier1.Gen(CASES)
        g.run()
        cls.g, cls.W = g, timecase.build_world(g)

    def machine(self, hubs):
        log = []
        _lease, _objs, m = timecase.definitions(self.g, self.W, ["MACHINE M s1 saved 1000 1000"], log)
        m.hubs = list(hubs)
        return m, log

    def hb(self, epoch):
        """A heartbeat with issued 1000 (= top) on the head; heartbeats of one issued differ here by epoch."""
        hyb, gen = self.W["keys"]["s1"]
        u = O.heartbeat_unsigned(self.W["nid"], gen, 1000, epoch, self.W["e1_id"])
        return u + hyb.sign(b"k5r heartbeat", u)

    def counted(self, m, b):
        return m.handed.get(bytes(b[:86]), set())

    def test_two_hub_trace(self):
        """hb hands e3; ha hands e0, e1, e2, e3, then a fifth: ha's e0 is forgotten (ha's first), not e3 (the
        machine's first); hb's count of e3 stays."""
        m, log = self.machine(HUBS5)
        e = [self.hb(k) for k in range(5)]          # e0 .. e3, and the fifth e4
        m.give_heartbeat(e[3], "e3", via="hb")
        for k in range(4):
            m.give_heartbeat(e[k], "e%d" % k, via="ha")
        self.assertEqual(m.hub_order["ha"], [bytes(e[k][:86]) for k in range(4)])
        self.assertEqual(self.counted(m, e[3]), {"ha", "hb"})
        m.give_heartbeat(e[4], "e4", via="ha")       # the fifth
        self.assertEqual(self.counted(m, e[0]), set())                 # ha's oldest forgotten
        self.assertEqual(self.counted(m, e[3]), {"ha", "hb"})          # e3 kept, hb's count untouched
        self.assertEqual(m.hub_order["ha"], [bytes(e[k][:86]) for k in (1, 2, 3, 4)])
        self.assertEqual(m.hub_order["hb"], [bytes(e[3][:86])])
        self.assertFalse(m.rearmed)
        self.assertNotIn("> REARM M e4", log)
        m.give_heartbeat(e[3], "e3", via="hc")       # a third hub for e3: 3 of 5
        self.assertTrue(m.rearmed)
        self.assertEqual((m.top, m.est, m.saved_est), (1000, 1060, 1060))
        self.assertEqual(log[-1], "> REARM M e3")

    def test_repeat_is_not_a_fifth(self):
        m, _log = self.machine(HUBS5)
        e = [self.hb(k) for k in range(5)]
        for k in range(4):
            m.give_heartbeat(e[k], "e%d" % k, via="ha")
        m.give_heartbeat(e[0], "e0", via="ha")       # already counted: changes nothing, is not a fifth
        self.assertEqual(m.hub_order["ha"], [bytes(e[k][:86]) for k in range(4)])
        self.assertEqual(self.counted(m, e[0]), {"ha"})

    def test_shorter_list_rearms_nothing_by_itself(self):
        """Decided at a hand-over only: ha's count, then the list shrinks to ha alone; nothing happens until the
        next hand-over, which is judged against that list."""
        m, _log = self.machine(["ha", "hb", "hc"])
        e0 = self.hb(0)
        m.give_heartbeat(e0, "e0", via="ha")
        m.hubs = ["ha"]
        self.assertFalse(m.rearmed)
        m.give_heartbeat(self.hb(1), "e1", via="ha")  # a hand-over: e0's count (ha, of 1) is more than half
        self.assertTrue(m.rearmed)


if __name__ == "__main__":
    unittest.main()
