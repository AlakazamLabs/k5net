"""K5P draft 58, §8.4 L539: a previous session is dead only if DEAD_AFTER fired on it while it was the current one and
nothing has authenticated since; otherwise it counts until KEEP_PREVIOUS erases it. The mark is kept across the change of
slot. On the clock (clock.TMachine._dead_after_applies), with the mutation 'a previous session is judged dead by 15 s of
silence'."""

import unittest

from k5pref import clock as CK
from k5pref import pairkey as PKM
from k5pref.clock import Sim, start_v1


def window():
    """V1, V8 and V2 at 0. B's packet on V2 at 0.5 s is lost (unanswered: DEAD_AFTER's 15 s would end at 15.5 s). At 8 s A
    starts a handshake by hand: a normal session, and V2 becomes previous at B at 8 s, so KEEP_PREVIOUS ends it at 18 s.
    Returns (sim, V2 at B) at 16 s."""
    sim = Sim()
    start_v1(sim)
    sim.run(0.4)
    B = sim.B
    v2 = B.current
    sim.lose = lambda t, frm, d: frm == "B" and d == "IP packet"
    sim.at(0.5, "B", lambda t: B._seal(B.current, CK.F.ip_packet, t, "IP packet"))
    sim.at(8.0, "A", lambda t: sim.A.start_hs(t, "by hand"))
    sim.run(16.0)
    return sim, v2


class TestPreviousNotMadeDead(unittest.TestCase):
    def test_counts_past_15s_until_keep_previous(self):
        sim, v2 = window()
        B = sim.B
        self.assertIn(v2, B.previous)
        self.assertFalse(v2.erased)
        self.assertFalse(getattr(v2, "dead_fired", False))
        self.assertTrue(PKM.counts(v2))
        sim.run(18.0)
        self.assertTrue(v2.erased)                                   # KEEP_PREVIOUS: 10 s after it became previous

    def test_the_mark_is_kept_across_the_change_of_slot(self):
        sim = Sim()
        start_v1(sim)
        sim.run(0.4)
        B = sim.B
        v2 = B.current
        sim.lose = lambda t, frm, d: (frm == "B" and d == "IP packet") or (t < 20.0 and d.startswith("INIT"))
        sim.at(0.5, "B", lambda t: B._seal(B.current, CK.F.ip_packet, t, "IP packet"))
        sim.at(20.0, "A", lambda t: sim.A.start_hs(t, "by hand"))
        sim.run(20.0)
        self.assertTrue(v2.dead_fired and v2 in B.previous)          # DEAD_AFTER at 15.5 s while current; previous at 20 s
        self.assertFalse(PKM.counts(v2))


class TestMutant(unittest.TestCase):
    def test_judged_dead_by_15s_of_silence(self):
        """Mutant (the build draft 58 corrects): DEAD_AFTER's condition judged on a previous session too."""
        old = CK.TMachine._dead_after_applies
        CK.TMachine._dead_after_applies = lambda self, s: s is self.current or s in self.previous
        try:
            with self.assertRaises(AssertionError):
                TestPreviousNotMadeDead("test_counts_past_15s_until_keep_previous").test_counts_past_15s_until_keep_previous()
        finally:
            CK.TMachine._dead_after_applies = old


if __name__ == "__main__":
    unittest.main()
