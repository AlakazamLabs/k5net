"""Control draft 108: CN173, the direct lease is the pair's (§6.3 rule 4), with mutations."""

import os
import tempfile
import unittest

from k5pref import pathsm as PM
from k5pref.cplane import cn173 as C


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
            with open(os.path.join(d, "node-pair-lease.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-pair-lease.json")) as b:
                self.assertEqual(a.read(), b.read())

    def test_rule(self):
        self.assertEqual(C.direct_lease(C.BORN, 4, 1), 900)
        self.assertEqual(C.direct_lease(C.BORN, 1, 4), 900)
        self.assertEqual(C.direct_lease(C.BORN, None, 4), 900)
        self.assertEqual(C.direct_lease(C.BORN, None, 1), 86400)
        self.assertIsNone(C.direct_lease(C.BORN, 4, None, peer_hub=True))


class TestMutants(unittest.TestCase):
    def test_the_peers_role_alone(self):
        """Draft 107's rule 4: at A of role 4, B's lease (86,400) keeps the direct path open."""
        def peer_alone(leases, own_role, peer_role, own_hub=False, peer_hub=False):
            return None if (own_hub or peer_hub) else leases[peer_role - 1]
        fails(self, [(C, "direct_lease", peer_alone)], C.cn173)

    def test_the_own_role_alone(self):
        def own_alone(leases, own_role, peer_role, own_hub=False, peer_hub=False):
            return None if (own_hub or peer_hub) else leases[own_role - 1]
        fails(self, [(C, "direct_lease", own_alone)], C.cn173)

    def test_a_hub_leased(self):
        """Rule 6 gone: a hub's session leased like a member's."""
        def leased(leases, own_role, peer_role, own_hub=False, peer_hub=False):
            return leases[(own_role or 1) - 1]
        fails(self, [(C, "direct_lease", leased)], C.cn173)

    def test_taken_whatever_the_lease(self):
        """Paths draft 24 gone: A's two packets in (a') reach B's TUN."""
        fails(self, [(PM.Machine, "takes_ip", lambda self, peer, kind: True)], C.cn173)


if __name__ == "__main__":
    unittest.main()
