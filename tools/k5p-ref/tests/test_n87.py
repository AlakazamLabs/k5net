"""K5P draft 84: N87 (a session's age counts from its keys), and N85 under it, with mutations."""

import unittest

from k5pref import audit as AU, clock as CK, n85 as N85, n87 as N
from k5pref import scenarios as SC


class TestN87(unittest.TestCase):
    def test_record(self):
        N.n87()

    def test_n85_under_draft_84(self):
        N85.n85()

    def test_stepped_machine_ages_from_keys(self):
        """The stepped machine's tick erases a session 180 s after its keys, not after Established."""
        class S:
            pass
        m = SC.Machine.__new__(SC.Machine)
        s = S()
        s.keys_at, s.established_at, s.erased, s.last_rx = 0.2, 0.4, False, 0.4
        pk = S()
        pk.tick = lambda now: []
        m.live, m.previous, m.current, m.pk = (lambda: [s]), [], None, pk
        m.sync_counting = lambda now: []
        m._send = lambda frames, now: []
        m.tick(180.1)
        self.assertFalse(s.erased)
        m.tick(180.2)
        self.assertTrue(s.erased)


class TestMutants(unittest.TestCase):
    def test_age_from_established(self):
        """Before draft 84: the age counted from Established (REKEY_AFTER at 120.4 s, REJECT_AFTER at 180.4 s)."""
        CK.AGE_FROM_KEYS = False
        try:
            with self.assertRaises(AssertionError):
                N.n87()
            with self.assertRaises(AssertionError):
                N85.n85()
        finally:
            CK.AGE_FROM_KEYS = True


if __name__ == "__main__":
    unittest.main()
