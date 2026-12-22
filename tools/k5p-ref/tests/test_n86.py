"""K5P draft 83: N86 (DEAD_AFTER and a control-only session the peer's handshake gave), with mutations."""

import unittest

from k5pref import clock as CK, n86 as N


class TestN86(unittest.TestCase):
    def test_record(self):
        N.n86()


class TestMutants(unittest.TestCase):
    def test_owed_attempt_waits_for_the_old_back_off(self):
        """(b): the reset of the back-off leaves the owed attempt at 27 s."""
        CK.OWED_AT_RESET = False
        try:
            with self.assertRaises(AssertionError):
                N.n86()
        finally:
            CK.OWED_AT_RESET = True

    def test_the_peers_control_only_session_ends_the_run(self):
        """(b): a control-only session from B's handshake taken as the end of A's run: A starts no handshake."""
        orig = CK.TMachine._established

        def established(self, sess, used, now):
            if sess.kind == "control-only" and getattr(sess, "role", None) != "i" and self.current is not None \
                    and getattr(self.current, "dead_fired", False):
                self.current.dead_over, self.retry = True, None
            return orig(self, sess, used, now)
        CK.TMachine._established = established
        try:
            with self.assertRaises(AssertionError):
                N.n86()
        finally:
            CK.TMachine._established = orig

    def test_the_loop(self):
        """(a): a completion that re-arms DEAD_AFTER (draft 82's loop): INITs after 27 s."""
        CK.DEAD_ONCE = False
        try:
            with self.assertRaises(AssertionError):
                N.n86()
        finally:
            CK.DEAD_ONCE = True


if __name__ == "__main__":
    unittest.main()
