"""Control draft 140 and K5P draft 102: CN199 (the machine an entry removes is sent it first), with mutations: each rule
has one, and a case's check must refuse it."""

import unittest

from k5pref.cplane import cn199 as C


class ErasesFirst(C.Node):
    """Before draft 140: the session is erased with nothing sent on it."""

    def sends_first(self):
        return False


class AsksEverySession(C.Node):
    """The record's first reading, not the rule: every session it holds, at each HEAD."""

    def ask_whom(self, frm):
        return [x.other(self.name) for x in self.sessions()]


class NoResend(C.Node):
    """The asks are never sent again (§8's 1, 2 and 4 s left out)."""

    def ask_again(self, x, d):
        return None


class NoWalkAsk(C.Node):
    """Before draft 141: an ENTRY above the head whose prev is not held asks nothing."""

    def walks_at_entry(self):
        return False


class WalkResent(C.Node):
    """The step of the walk sent again as a catch-up ask is (§8's walk row: asked once)."""

    def walk_step_resent(self):
        return True


class TestCN199(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn199()["record"], "node-removed-is-sent-it-first")

    def test_erases_first(self):
        # the row's 'before this rule': M stays at E5 for good, with three sessions whose other ends were erased
        a = C.run("a", ErasesFirst)
        self.assertEqual(a["heads at the end"]["M"], "E5")
        self.assertRaises(AssertionError, C.check, a, "a")
        for case in "cdef":
            self.assertRaises(AssertionError, C.check, C.run(case, ErasesFirst), case)

    def test_asks_by_the_rows(self):
        b = C.run("b", AsksEverySession)
        self.assertEqual(len([f for f in b["frames (t, from, to, what, entry, fate)"]
                              if f[1] == "M" and f[0] < 1.0 and f[3] == "GET_ENTRIES"]), 9)
        self.assertRaises(AssertionError, C.check, b, "b")
        self.assertRaises(AssertionError, C.check, C.run("b", NoResend), "b")

    def test_walk_at_the_entry(self):
        self.assertRaises(AssertionError, C.check, C.run("b", NoWalkAsk), "b")
        w = C.run("b", WalkResent)
        self.assertEqual(len([f for f in w["frames (t, from, to, what, entry, fate)"]
                              if f[1] == "M" and f[3] == "GET_ENTRIES by name"]), 4)
        self.assertRaises(AssertionError, C.check, w, "b")

    def test_door_erases_first(self):
        x = C.door_run(sends_first=False)
        self.assertEqual([p for p in x["packets from 2.5 s (t, from, what)"] if p[0] == 3.0], [])
        self.assertRaises(AssertionError, C.check_door, x)


if __name__ == "__main__":
    unittest.main()
