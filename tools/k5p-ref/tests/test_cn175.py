"""Control draft 109: CN175, a holder in a crash loop, with mutations; and the draft 108 start in CN161 and CN174 (e)."""

import os
import tempfile
import unittest

from k5pref.cplane import cn174 as C4, cn175 as C, noderecs2 as N, passholder as P

_G = []


def gen():
    if not _G:
        _G.append(N._gen()[0])
    return _G[0]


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
            C.main(d, gen())
            with open(os.path.join(d, "node-pass-crash-loop.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-pass-crash-loop.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def test_draft_108_start(self):
        """A start that takes the saved time as it stands: (b) held at 0 for as long as the loop goes on."""
        fails(self, [(P.Holder, "start_count", lambda self, run: run)], lambda: C.cn175(gen()))

    def test_draft_108_start_cn161(self):
        fails(self, [(P.Holder, "start_count", lambda self, run: run)], lambda: P.cn161(gen()))

    def test_draft_108_start_cn174(self):
        fails(self, [(P.Holder, "start_count", lambda self, run: run)], lambda: C4.cn174(gen()))

    def test_the_sum_not_saved_at_the_start(self):
        """Stopped again before its next save, it starts from the same number twice."""
        fails(self, [(P.Holder, "save_at_start", lambda self: None)], lambda: C.cn175(gen()))

    def test_saved_on_the_running_minute(self):
        """the authors' ruling: the save is on the machine's running minute, not 60 s from the take. Taken 30 s after its start
        and run 60 s more, the pass is on disk with 30 s (saved at the minute), not 0 (the take) or 60."""
        g = gen()
        W, _log, _kd, holder, _sent = C4.control_holder(g)
        holder.runs(30)
        holder.take_file(C4.make(W, 0x97), "p")
        holder.runs(60)
        self.assertEqual([r for _b, r in holder.disk.values()], [30])      # saved at its 60 s of running time


if __name__ == "__main__":
    unittest.main()
