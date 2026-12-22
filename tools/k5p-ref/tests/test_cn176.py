"""Control draft 111: a first answer that is late, and the repeat's answer after it (CN176, node-invite-late-answer), with
mutations."""

import os
import unittest

from k5pref.cplane import cn176 as C, join as JN, results as R

_W = []


def world():
    if not _W:
        from k5pref.cplane.tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        g = Gen(os.path.join(here, "cases", "control"))
        _W.append(JN.World(g, g.run()))
    return _W[0]


def record():
    return C.cn176(world())


IID = bytes([0x77]) * 8


def body(code):
    return IID + bytes([code])


class TestRecord(unittest.TestCase):
    def test_cn176(self):
        r = record()
        self.assertEqual([x[2] for x in r["(a) INVITE"]["I's answers (t, code, what its tool shows)"]], ["held", "held"])


class TestAsker(unittest.TestCase):
    def test_a_5_to_a_single_copy_is_still_not_held(self):
        """CN15, CN145, CN146: a 5 to a single copy is a refusal; a stray answer after the first is for nothing asked."""
        a = R.Asker()
        a.ask("INVITE_RESULT", IID, "INVITE")
        self.assertEqual(a.receive("INVITE_RESULT", body(0)), "held")
        self.assertIsNone(a.receive("INVITE_RESULT", body(5)))
        self.assertEqual(a.counted, {"INVITE_RESULT for nothing asked": 1})

    def test_forgotten_when_every_copy_is_answered(self):
        a = R.Asker()
        a.ask("INVITE_RESULT", IID, "INVITE_END")
        a.ask("INVITE_RESULT", IID, "INVITE_END (again)", repeat=True)
        self.assertEqual(a.receive("INVITE_RESULT", body(7)), "ended by its issuer")
        self.assertEqual(a.receive("INVITE_RESULT", body(7)), "ended by its issuer")
        self.assertEqual(a.answered, {})
        self.assertIsNone(a.receive("INVITE_RESULT", body(7)))

    def test_other_results_unchanged(self):
        """Draft 111 says it of INVITE and INVITE_END only: a SUBMIT's second answer is for nothing asked, as before."""
        a = R.Asker()
        eid = bytes([0x55]) * 32
        a.ask("SUBMIT_RESULT", eid, "SUBMIT")
        a.ask("SUBMIT_RESULT", eid, "SUBMIT (again)", repeat=True)
        self.assertEqual(a.receive("SUBMIT_RESULT", eid + bytes([0])), "accepted")
        self.assertIsNone(a.receive("SUBMIT_RESULT", eid + bytes([4])))


class TestMutants(unittest.TestCase):
    def fails(self, attr, new):
        old = R.Asker.__dict__[attr]
        setattr(R.Asker, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(R.Asker, attr, old)

    def test_forgotten_at_the_first_answer(self):
        """Draft 110's tool: the request forgotten at its first answer; the repeat's answer is for nothing asked."""
        self.fails("remembers", staticmethod(lambda frame: False))

    def test_the_repeats_answer_read_as_a_first(self):
        """The later answer read on its own: a 5 to a request already answered shown as 'this nonce is held'."""
        def as_first(self, key, r):
            del self.answered[key]
            self.shown.append("%s: %s" % (key[0], r.shown))
            return r.shown
        self.fails("later_answer", as_first)

    def test_the_later_answer_counted(self):
        orig = R.Asker.later_answer

        def counted(self, key, r):
            self._count("refused, code %d" % r.code)
            return orig(self, key, r)
        self.fails("later_answer", counted)


if __name__ == "__main__":
    unittest.main()
