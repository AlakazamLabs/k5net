"""N58 (K5P draft 48): the initiator forgets a cookie at DEAD_AFTER and when a fragmented attempt is given up."""

import json
import os
import unittest

from k5pref import n58
from k5pref.clock import Sim

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestN58(unittest.TestCase):
    def test_committed(self):
        with open(os.path.join(HERE, "vectors", "n58-cookie-after-restart.json")) as f:
            v = json.load(f)
        a = [e for e in v["N58 (a)"]["trace"] if e["t"] >= 41.0]
        self.assertEqual([e["what"] for e in a[:3]], ["IP packet", "cookie request (handshake 3)", "cookie reply"])
        self.assertEqual(a[1]["t"], 56.0)
        b = v["N58 (b)"]["trace"]
        self.assertEqual(sorted({e["t"] for e in b if e["what"].startswith("INIT fragment") and e["t"] < 5}), [0.0, 1.0, 3.0])
        self.assertEqual(next(e for e in b if e["what"].startswith("cookie request"))["t"], 6.0)

    def test_without_draft_48_b_stalls(self):
        """Mutant: the cookie kept at the give-up (draft 47): the next attempt goes as fragments under the stale cookie
        again, and N58 (b) fails."""
        from k5pref import clock
        orig = clock.TMachine.forget_cookie
        clock.TMachine.forget_cookie = lambda self, addr, now, why: None
        try:
            with self.assertRaises(AssertionError):
                n58.n58b()
            with self.assertRaises(AssertionError):
                n58.n58a()
        finally:
            clock.TMachine.forget_cookie = orig

    def test_without_the_restart_trigger_a_fails(self):
        """Mutant: a restart that keeps no note of itself in the pair-key machine (§8.4's restart trigger missing): no
        exchange follows (a)'s session, and N58 (a) fails."""
        from k5pref import pairkey
        orig = pairkey.Refresher.process_restarted
        pairkey.Refresher.process_restarted = lambda self: None
        try:
            with self.assertRaises(AssertionError):
                n58.n58a()
        finally:
            pairkey.Refresher.process_restarted = orig

    def test_per_address(self):
        """§4.6 and §4.8 key the cookie and the mark by the responder's address."""
        sim = Sim()
        A, B = sim.A, sim.B
        A.cookies[B.addr] = (b"\x01" * 16, 0.0)
        A.small[B.addr] = 0.0
        other = (B.addr[0], B.addr[1] + 1)
        self.assertEqual(A.cookie_for(B.addr, 1.0), b"\x01" * 16)
        self.assertIsNone(A.cookie_for(other, 1.0))
        self.assertFalse(A.is_small(other, 1.0))
        self.assertIsNone(A.cookie_for(B.addr, 120.0))        # 120 s old: not used
        self.assertFalse(A.is_small(B.addr, 600.0))           # 10 minutes: cleared


if __name__ == "__main__":
    unittest.main()
