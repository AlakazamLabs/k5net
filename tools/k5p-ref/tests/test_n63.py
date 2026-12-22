"""K5P draft 62's N63: the load rule counts the INITs step 4 lets on, judged at a new INIT without a valid mac2."""

import unittest

from k5pref import n63 as N
from k5pref.responder import Responder


class TestN63(unittest.TestCase):
    def test_record(self):
        N.n63()

    def test_counted_only_if_step_5_finds_it_good(self):
        """The mutant: K5P drafts before 62 ('passed step 5'); a junk flood never puts the responder under load."""
        old_c, old_p = Responder.count_for_load, Responder.passed_step5
        Responder.count_for_load = lambda self, now: None
        Responder.passed_step5 = lambda self, now: self.step5_times.append(now)
        try:
            with self.assertRaises(AssertionError):
                N.n63()
        finally:
            Responder.count_for_load, Responder.passed_step5 = old_c, old_p

    def test_judged_at_every_init(self):
        """The rule is judged at step 4 of each new INIT without a valid mac2, once each, and at nothing else here."""
        old = Responder.under_load
        calls = []

        def spy(self, now):
            calls.append(now)
            return old(self, now)
        Responder.under_load = spy
        try:
            N.n63()
        finally:
            Responder.under_load = old
        self.assertEqual(calls, [1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 4.1])


if __name__ == "__main__":
    unittest.main()
