"""Control draft 113: an INVITE's answer that comes after the invite was withdrawn (CN177,
node-invite-answer-after-withdrawal), with mutations."""

import unittest

from k5pref.cplane import cn177 as C, results as R

from tests.test_cn176 import world


def record():
    return C.cn177(world())


class TestRecord(unittest.TestCase):
    def test_cn177(self):
        r = record()
        self.assertEqual([x[2] for x in r["(c) the 0 late"]["I's answers (t, code, what its tool shows)"]],
                         ["held", "ended by its issuer", "ended by its issuer"])


class TestMutants(unittest.TestCase):
    def fails(self, attr, new):
        old = R.Asker.__dict__[attr]
        setattr(R.Asker, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(R.Asker, attr, old)

    def test_the_late_answer_shows_the_invites_first_answer(self):
        """Draft 111's tool: a later answer shows what the INVITE's own first answer showed (held), the withdrawal
        notwithstanding."""
        def draft111(self, key, copies, out):
            if key not in self.answered and copies > 1:
                self.answered[key] = [copies - 1, out]
        self.fails("after_first", draft111)

    def test_taken_as_held_undoes_the_withdrawal(self):
        orig = R.Asker.later_answer

        def held(self, key, r):
            out = orig(self, key, r)
            return "held" if r.code == 5 else out
        self.fails("later_answer", held)

    def test_the_late_answer_counted(self):
        orig = R.Asker.later_answer

        def counted(self, key, r):
            self._count("refused, code %d" % r.code)
            return orig(self, key, r)
        self.fails("later_answer", counted)


if __name__ == "__main__":
    unittest.main()
