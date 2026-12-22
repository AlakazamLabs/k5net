"""K5P draft 69: N69 (a control-only session whose lease returns) and N70 (a door is not kept), with mutations."""

import unittest

from k5pref import clock as CK, n69n70 as N, scenarios as SC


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
        N.n69_ab()
        N.n69_c()
        N.n70_a()
        N.n70_b()


class TestMutants(unittest.TestCase):
    def test_keepalive_after_not_10_s(self):
        """§5 KEEPALIVE_AFTER read as 15 s: the whole-run lists of N69 (a)/(b) would show the empty packets at 17.001."""
        from k5pref import clock as CK
        fails(self, [(CK, "KEEPALIVE_AFTER", 15.0)], N.n69_ab)

    def test_no_promotion(self):
        fails(self, [(SC.Machine, "promote", lambda self, s, now: [])], N.n69_ab)

    def test_promoted_but_not_current(self):
        def not_current(self, s, now):
            s.kind = "normal"
            self.slot["control-only"] = None
            self.promoted_at = getattr(self, "promoted_at", []) + [(now, s.local_index)]
            return []
        fails(self, [(SC.Machine, "promote", not_current)], N.n69_ab)

    def test_the_older_session_not_made_previous(self):
        orig = SC.Machine.promote

        def keeps(self, s, now):
            cur = self.current
            out = orig(self, s, now)
            if cur is not None and cur in self.previous:
                self.previous.remove(cur)
                cur.prev_at = None
            return out
        fails(self, [(SC.Machine, "promote", keeps)], N.n69_c)

    def test_a_door_promoted(self):
        fails(self, [(SC.Machine, "erase_door", lambda self, x, now: self.promote(x, now))], N.n70_a)

    def test_a_door_kept(self):
        fails(self, [(SC.Machine, "erase_door", lambda self, x, now: None)], N.n70_a)

    def test_no_handshake_at_the_member(self):
        fails(self, [(CK.TMachine, "member_handshake", lambda self, now: [])], N.n70_a)


if __name__ == "__main__":
    unittest.main()
