"""Control drafts 103, 108 and 114: CN171 (a suspended machine and the members that are not hubs), with mutations."""

import os
import tempfile
import unittest

from k5pref import clock as CK, scenarios as SC
from k5pref.cplane import cn171 as C


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestRecord(unittest.TestCase):
    def test_the_file(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            C.main(d)
            with open(os.path.join(d, "node-own-suspension.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-own-suspension.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def test_ps_pair_key_kept(self):
        fails(self, [(SC.Machine, "erase_pair_keys_for_suspension", lambda self, now: None)], C.cn171)

    def test_a_handshake_answered_while_suspended(self):
        orig = CK.TMachine.receive

        def receive(self, desc, pkt, now, src=None):
            was = getattr(self, "self_suspended", False)
            self.self_suspended = False
            try:
                return orig(self, desc, pkt, now, src)
            finally:
                self.self_suspended = was
        fails(self, [(CK.TMachine, "receive", receive)], C.cn171)

    def test_cookie_request_refused(self):
        """N79: P's cookie request refused while M is suspended (§4.7: it is answered)."""
        from k5pref.wire import T_COOKIE_REQ, T_FRAG, T_INIT
        fails(self, [(CK.TMachine, "refused_while_suspended",
                      lambda self, pkt: pkt[0] in (T_INIT, T_COOKIE_REQ) or (pkt[0] == T_FRAG and pkt[2] == T_INIT))],
              C.cn171)

    def test_p_back_with_an_old_lease_state(self):
        def back(self, t):
            self.state = self.saved
        fails(self, [(C.LeaseTable, "back", back)], C.cn171)

    def test_draft_103s_hub_side(self):
        """Control draft 114: the row of draft 103 had M keep its session of 0 s with H: the notice not passed on and no
        handshake at 5 s."""
        fails(self, [(C, "PASS_ON", False), (C, "HANDSHAKE_AT_ONCE", False)], C.cn171)

    def test_the_notice_passed_on_but_no_handshake(self):
        """M's frames would go into a session with no other end (§7, draft 104)."""
        fails(self, [(C, "HANDSHAKE_AT_ONCE", False)], C.cn171)

    def test_a_handshake_but_the_notice_not_passed_on(self):
        fails(self, [(C, "PASS_ON", False)], C.cn171)

    def test_the_peers_role_alone(self):
        """Control draft 108, §6.3 rule 4: with lease(role of P) alone (86,400 s) the lease still holds at 30 s in run (ii)."""
        self.assertEqual(C.LEASE, 60)
        fails(self, [(C, "LEASE", C.ROLE_LEASE["P"])], C.cn171)

if __name__ == "__main__":
    unittest.main()
