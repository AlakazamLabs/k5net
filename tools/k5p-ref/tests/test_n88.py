"""K5P draft 85: N88 (a give-up after DEAD_AFTER's run is over), with mutations."""

import unittest

from k5pref import clock as CK, n85 as N85, n88 as N


class TestN88(unittest.TestCase):
    def test_record(self):
        N.n88()


class TestMutants(unittest.TestCase):
    def owed(self, fn):
        orig = CK.TMachine._owes_dead_attempt
        CK.TMachine._owes_dead_attempt = lambda self, s: self._still_dead(s)
        try:
            with self.assertRaises(AssertionError):
                fn()
        finally:
            CK.TMachine._owes_dead_attempt = orig

    def test_the_other_reading_a(self):
        """A give-up after the run is over owing a DEAD_AFTER attempt: (a) two handshakes when the wait is over."""
        self.owed(lambda: N.check_a(N85.run(lose=N.lost_from(120.002, 125.502), row="N88")))

    def test_the_other_reading_b(self):
        """(b) the handshake by hand given up at 45 s followed by an INIT."""
        self.owed(lambda: N.check_b(N85.run(lose=N.lost_from(40.0, 45.5), hand_at=40.0, row="N88")))

    def test_rekey_not_tried_again(self):
        """(a) REKEY_AFTER's handshake not tried again after its give-up: no handshake when the wait is over."""
        CK.REKEY_RETRY = False
        try:
            with self.assertRaises(AssertionError):
                N.n88()
        finally:
            CK.REKEY_RETRY = True


if __name__ == "__main__":
    unittest.main()
