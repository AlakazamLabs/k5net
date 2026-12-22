"""K5P draft 87: N89 (the counts that start when a session became Established), with mutations."""

import unittest

from k5pref import clock as CK, n89 as N


class TestN89(unittest.TestCase):
    def test_record(self):
        N.n89()


class TestMutants(unittest.TestCase):
    def from_keys(self, fn):
        """Every count that starts at Established started instead where the keys were derived (at an initiator, the
        RESP): the reading draft 87 rules out."""
        orig = CK.TMachine._established

        def est(self, sess, used, now):
            out = orig(self, sess, used, now)
            k = getattr(sess, "keys_at", None)
            if k is not None:
                sess.established_at = k
            return out
        CK.TMachine._established = est
        try:
            with self.assertRaises(AssertionError):
                fn()
        finally:
            CK.TMachine._established = orig

    def test_pk_req_from_the_keys(self):
        self.from_keys(lambda: N.check_a(N.run_a("O"), "O"))

    def test_restricted_after_from_the_keys(self):
        self.from_keys(lambda: N.check_b(N.run_b()))

    def test_keep_previous_from_the_keys(self):
        self.from_keys(lambda: N.check_c(N.run_c()))

    def test_no_cookie_request_in_b(self):
        """K5P L643: O's 1 s resend of §8.5's INIT goes without its cookie request: (b) fails."""
        orig = CK.TMachine._cookie_request_due
        CK.TMachine._cookie_request_due = lambda self, hs, which: False
        try:
            with self.assertRaises(AssertionError):
                N.check_b(N.run_b())
        finally:
            CK.TMachine._cookie_request_due = orig

    def test_current_before_established(self):
        """The new session current from the RESP at its initiator: (c) fails at A."""
        orig = CK.TMachine.receive

        def receive(self, desc, pkt, now, src=None, **kw):
            out = orig(self, desc, pkt, now, src, **kw)
            hs = self.hs
            if hs is not None and hs.state == "AwaitAck" and getattr(hs, "session", None) is not None \
                    and self.current is not None and self.current is not hs.session:
                self.previous.append(self.current)
                self.current = hs.session
            return out
        CK.TMachine.receive = receive
        try:
            with self.assertRaises(AssertionError):
                N.check_c(N.run_c())
        finally:
            CK.TMachine.receive = orig


if __name__ == "__main__":
    unittest.main()
