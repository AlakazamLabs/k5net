"""Control draft 99: an INVITE_END sent again (CN167, node-invite-repeat; node-makers (e); CN150), with mutations."""

import os
import tempfile
import unittest

from k5pref.cplane import cn167 as C, join as JN, makers as M

_W = []


def world():
    if not _W:
        from k5pref.cplane.tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        g = Gen(os.path.join(here, "cases", "control"))
        _W.append(JN.World(g, g.run()))
    return _W[0]


def fails(test, attr, new, fn):
    old = getattr(JN.HubJoin, attr)
    setattr(JN.HubJoin, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(JN.HubJoin, attr, old)


class TestRecords(unittest.TestCase):
    def test_the_files(self):
        W = world()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            C.main(d, W)
            M.main(d)
            for name in ("node-invite-repeat.json", "node-makers.json"):
                with open(os.path.join(d, name)) as a, open(os.path.join(here, "vectors", "control", "node", name)) as b:
                    self.assertEqual(a.read(), b.read(), name)


class TestMutants(unittest.TestCase):
    def test_a_repeat_answered_8(self):
        fails(self, "withdrawn_by", lambda self, iid, s: False, lambda: C.case_a(world()))
        fails(self, "withdrawn_by", lambda self, iid, s: False, M.case_invite_end_result_lost)

    def test_any_members_repeat_answered_7(self):
        fails(self, "withdrawn_by", lambda self, iid, s: iid in [i for i, _s in self.withdrawn.values()],
              lambda: C.case_b(world()))

    def test_the_memory_outlives_the_nonces(self):
        fails(self, "forget_withdrawn", lambda self: None, lambda: C.case_c(world()))


if __name__ == "__main__":
    unittest.main()
