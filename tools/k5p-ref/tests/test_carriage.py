"""Control draft 62, §8.1 "A result goes back the way its request came" (CN141 to CN144)."""

import unittest

from k5pref.cplane.carriage import Carriage

SIG = "signer-machine"


def hub():
    h = Carriage("hub", True, signer_machine=SIG)
    h.sessions = {SIG, "m1", "m2", "m3"}
    return h


class TestCarriage(unittest.TestCase):
    def test_cn141_submit_and_invite_sign(self):
        h = hub()
        self.assertEqual(h.request("e1", "m1", 0), [SIG])
        self.assertEqual(h.result("e1", SIG, 1), ["m1"])                 # to that member and no other session
        self.assertEqual(h.request("inv1", "m2", 2), [SIG])               # INVITE_SIGN, by invite_id
        self.assertEqual(h.result("inv1", SIG, 3), ["m2"])
        # a machine that is no hub between the sender and the hub
        m = Carriage("m3", False, hubs=["hub"])
        m.sessions = {"hub", "m4"}
        self.assertEqual(m.request("e2", "m4", 0), ["hub"])
        self.assertEqual(m.result("e2", "hub", 1), ["m4"])

    def test_cn141_61_seconds_and_65_ids(self):
        h = hub()
        h.request("e1", "m1", 0)
        self.assertEqual(h.result("e1", SIG, 61), [])                     # 61 s after its request
        self.assertEqual(h.counted["a result that matches no pair"], 1)
        h = hub()
        for i in range(65):
            h.request("x%d" % i, "m1", i * 0.5)
        self.assertEqual(h.counted["a pair forgotten past 64"], 1)
        self.assertEqual(h.result("x0", SIG, 33), [])                     # the first pair was forgotten

    def test_cn142_two_members_one_body(self):
        h = hub()
        h.request("e1", "m1", 0)
        h.request("e1", "m2", 0)
        self.assertEqual(sorted(h.result("e1", SIG, 1)), ["m1", "m2"])
        self.assertEqual(h.result("e1", SIG, 2), [])

    def test_cn143_unmatched_and_from_a_member(self):
        h = hub()
        self.assertEqual(h.result("never", SIG, 0), [])
        h.request("e1", "m1", 0)
        self.assertEqual(h.result("e1", "m2", 1), [])                     # from a member that is not the signer's machine
        self.assertEqual(h.counted["a result from a peer it sends no requests to"], 1)
        self.assertEqual(h.result("e1", SIG, 2), ["m1"])                  # the pair stayed

    def test_cn144_no_session_with_the_signer(self):
        h = hub()
        h.sessions.discard(SIG)
        self.assertEqual(h.request("e1", "m1", 0), [])
        self.assertEqual(h.counted["a request it cannot pass on"], 1)
        self.assertEqual(len(h.pairs), 0)
        h.sessions.add(SIG)
        self.assertEqual(h.request("e1", "m1", 5), [SIG])                 # the member's resend
        self.assertEqual(h.result("e1", SIG, 6), ["m1"])

    def test_old_rule_fails(self):
        """Mutant (draft 61): a result taken from any peer and given to every session. CN143 and CN141 fail."""
        orig_take, orig_res = Carriage.takes_from, Carriage.result

        def any_peer(self, frm):
            return True

        def everyone(self, rid, frm, now):
            return sorted(self.sessions - {frm})
        Carriage.takes_from, Carriage.result = any_peer, everyone
        try:
            with self.assertRaises(AssertionError):
                self.test_cn141_submit_and_invite_sign()
            with self.assertRaises(AssertionError):
                self.test_cn143_unmatched_and_from_a_member()
        finally:
            Carriage.takes_from, Carriage.result = orig_take, orig_res


if __name__ == "__main__":
    unittest.main()
