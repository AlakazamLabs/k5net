"""K5P draft 73: N76 (a promotion and the pair key); paths draft 21: PN52's tags. With mutations."""

import unittest

from k5pref import n76 as N, pathsm as PM, pn52 as P, scenarios as SC


def fails(test, cls, attr, new, fn):
    old = getattr(cls, attr)
    setattr(cls, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(cls, attr, old)


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.n76()
        P.pn52()


class TestMutants(unittest.TestCase):
    def test_a_new_mark_at_the_promotion(self):
        orig = SC.Machine.promote

        def promote(self, s, now):
            out = orig(self, s, now)
            if self.role == "O":
                self.req_watch = (s, now)
            return out
        fails(self, SC.Machine, "promote", promote, N.n76)

    def test_the_restricted_session_kept_at_the_promotion(self):
        orig = SC.Machine.promote

        def promote(self, s, now):
            self.erase_restricted = lambda now: None        # this machine, at its promotion only
            return orig(self, s, now)
        fails(self, SC.Machine, "promote", promote, N.n76)

    def test_a_tag_at_the_move(self):
        orig = PM.Machine.promoted

        def tags(self, t, peer, table, kind):
            orig(self, t, peer, table, kind)
            for p in self.paths.values():
                if p.peer == peer and p.table == "pair" and p.tag is None and p.state == "Validated":
                    p.tag = self.rand(4)
        fails(self, PM.Machine, "promoted", tags, P.case_a)

    def test_a_tag_in_the_limited_table(self):
        orig = PM.Machine.validate

        def validate(self, t, p):
            orig(self, t, p)
            if p.tag is None:
                p.tag = self.rand(4)
        fails(self, PM.Machine, "validate", validate, P.case_a)

    def test_no_tag_at_the_next_response(self):
        fails(self, PM.Machine, "tag_late", lambda self, t, p: None, P.case_a)


if __name__ == "__main__":
    unittest.main()
