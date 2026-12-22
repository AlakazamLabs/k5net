"""K5P draft 101, biscuit flags bit 2 (§4.4, §4.5 step 4): a session answered under a submitted key; N54's part that
moves. With mutations."""

import unittest

from k5pref import pairkey as PKM
from k5pref import rotation24 as R24
from k5pref.responder import Responder


class TestBit2(unittest.TestCase):
    def test_n54(self):
        r = R24.n54()
        new = r["submitted, restarted before the apply: to the new (submitted) S_r"]
        self.assertEqual(new["the session: answered under a submitted key (draft 101)"], "until the apply")

    def test_no_bit_2(self):
        old = Responder._build_resp

        def without(self, *a, **kw):
            kw["submitted"] = False
            return old(self, *a, **kw)
        Responder._build_resp = without
        try:
            self.assertRaises(AssertionError, R24.n54)
        finally:
            Responder._build_resp = old

    def test_apply_and_withdraw(self):
        class S:
            submitted_key = "until the apply"
        r = Responder.__new__(Responder)
        r.me, r.me_pending, r.me_prev, r.me_prev_until = "old", "new", None, None
        r.sessions = {b"1": S()}
        r.submitted_end = None
        r.apply_rotation(10.0)
        self.assertIsNone(r.sessions[b"1"].submitted_key)
        self.assertEqual(r.submitted_end, "applied")
        s2 = S()
        r.sessions = {b"2": s2}
        r.me_pending = "newer"
        r.withdraw_rotation()
        self.assertEqual(s2.submitted_key, "for good")
        self.assertEqual(r.submitted_end, "withdrawn")

    def test_no_exchange_in_a_submitted_session(self):
        class S:
            submitted_key = "until the apply"
            erased = False
            kind = "restricted"
            established_at = 0.0
        self.assertTrue(PKM.old_key(S()))
        self.assertIsNone(PKM.pick([S()]))


if __name__ == "__main__":
    unittest.main()
