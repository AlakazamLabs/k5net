"""Control draft 87, §8.2 L591: an ask over the second's allowance is held, not dropped; one kept per session and kind,
the newest; a kept ask goes with its session. SL-CN160, the fetch records' hub, and the three mutations."""

import unittest

from k5pref.cplane import joinfetch as F


class TestAllowance(unittest.TestCase):
    def test_the_vector(self):
        F.sl_cn160()

    def test_one_kept_the_newest(self):
        a = F.Allowance(64)
        self.assertEqual(len(a.ask(0, "a1", list(range(64)))[0]), 64)
        self.assertEqual(a.ask(100, "a2", list(range(64))), ([], None))
        self.assertEqual(a.ask(200, "a3", list(range(64))), ([], "a2"))
        self.assertEqual(a.kept[0], "a3")
        self.assertEqual(a.release(1000), ("a3", list(range(64))))
        self.assertIsNone(a.kept)

    def test_the_rest_of_a_partial_ask(self):
        a = F.Allowance(64)
        a.ask(0, "a1", list(range(24)))
        sent, _ = a.ask(10, "a2", list(range(64)))
        self.assertEqual((len(sent), len(a.kept[1])), (40, 24))

    def test_a_session_end_takes_its_kept_ask(self):
        a = F.Allowance(32)
        for i in range(33):
            a.ask(i, "q%d" % i, [i])
        a.end()
        self.assertEqual(a.release(1000), (None, []))


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new):
        old = getattr(F.Allowance, attr)
        setattr(F.Allowance, attr, new)
        try:
            with self.assertRaises(AssertionError):
                F.sl_cn160()
        finally:
            setattr(F.Allowance, attr, old)

    def test_drops_an_over_limit_ask(self):
        self._fails("keep", lambda self, label, rest: None)

    def test_keeps_every_over_limit_ask(self):
        def every(self, label, rest):
            self.kept = (label, (self.kept[1] if self.kept else []) + rest)
            return None
        self._fails("keep", every)

    def test_a_kept_ask_outlives_its_session(self):
        def ends_only(self):
            self.ended = True
        self._fails("end", ends_only)


if __name__ == "__main__":
    unittest.main()
