"""K5P draft 77: N82 (a hub under a suspension of its own, and its invite), with mutations."""

import unittest

from k5pref import n82 as N, responder as RS, scenarios as SC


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


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.set_n82()


class TestMutants(unittest.TestCase):
    def test_join_session_kept(self):
        def learns(self, now):
            self.resp.suspended_here = True
            return []
        fails(self, [(SC.Machine, "hub_learns_suspended", learns)], N.n82)

    def test_init_answered_while_suspended(self):
        fails(self, [(RS.Responder, "joins_refused", lambda self: False)], N.n82)

    def test_invite_rebound_after(self):
        orig = SC.Machine.hub_suspension_ended_here

        def ended(self, now):
            for inv in self.resp.invites.values():
                inv.bound_S = None
            return orig(self, now)
        fails(self, [(SC.Machine, "hub_suspension_ended_here", ended)], N.n82)

    def test_invite_ended_at_the_suspension(self):
        orig = SC.Machine.hub_learns_suspended

        def learns(self, now):
            for inv in self.resp.invites.values():
                inv.live = False
            return orig(self, now)
        fails(self, [(SC.Machine, "hub_learns_suspended", learns)], N.n82)


if __name__ == "__main__":
    unittest.main()
