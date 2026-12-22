"""Control draft 141: CN200 (an entry above the head whose prev is not held starts a walk at once), with mutations: each
rule has one, and a case's check must refuse it."""

import unittest

from k5pref.cplane import cn199 as W199
from k5pref.cplane import cn200 as C


class NoWalkAsk(W199.Node):
    """Before draft 141: an ENTRY above the head whose prev is not held asks nothing (it waits for a HEAD)."""

    def walks_at_entry(self):
        return False


class NotApplied(W199.Node):
    """The walk connects but the kept entry is not applied in that step."""

    def walk_connects(self):
        return None


class PassedOnBehind(W199.Node):
    """Entries applied while Behind passed on as by a Synced machine."""

    def pass_on(self, e, via):
        behind, self.behind = self.behind, False
        try:
            return W199.Node.pass_on(self, e, via)
        finally:
            self.behind = behind


class TestCN200(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn200()["record"], "node-walk-at-the-entry")

    def test_no_walk_ask(self):
        a = C.run("a", NoWalkAsk)
        self.assertEqual(a["heads at the end"]["M"], "E4")       # the row's 'before this rule'
        self.assertRaises(AssertionError, C.check, a, "a")
        self.assertRaises(AssertionError, C.check, C.run("b", NoWalkAsk), "b")

    def test_kept_entry_applied(self):
        for case in "ab":
            self.assertRaises(AssertionError, C.check, C.run(case, NotApplied), case)

    def test_behind_passes_none(self):
        self.assertRaises(AssertionError, C.check, C.run("b", PassedOnBehind), "b")


if __name__ == "__main__":
    unittest.main()
