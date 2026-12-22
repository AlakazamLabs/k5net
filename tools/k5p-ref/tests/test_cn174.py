"""Control draft 108: CN174, a pass at its holder opens the holder's side (§10, §6.4), with mutations."""

import os
import tempfile
import unittest

from k5pref.cplane import cn174 as C, noderecs2 as N, passholder as P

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
            with open(os.path.join(d, "node-pass-holder-side.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-pass-holder-side.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def run_all(self):
        C.cn174(gen())

    def test_the_holders_side_closed(self):
        """Before draft 108: holding a pass gave the holder nothing."""
        fails(self, [(P.Holder, "lease_state", lambda self, peer: None)], self.run_all)

    def test_only_decoded(self):
        """Before draft 108: the holder only decoded the file."""
        none = lambda self, d, b: None
        fails(self, [(P.Holder, s, none) for s in ("step2", "step3", "step4", "step6", "step7")], self.run_all)

    def test_no_step_2(self):
        fails(self, [(P.Holder, "step2", lambda self, d, b: None)], self.run_all)

    def test_no_step_3(self):
        fails(self, [(P.Holder, "step3", lambda self, d, b: None)], self.run_all)

    def test_no_step_6(self):
        fails(self, [(P.Holder, "step6", lambda self, d, b: None)], self.run_all)

    def test_no_step_7(self):
        fails(self, [(P.Holder, "step7", lambda self, d, b: None)], self.run_all)

    def test_no_own_list(self):
        """(d): the file of (a) taken again, its time renewed."""
        def step8(self, d, b):
            return "(§10 step 8: it holds 16 passes)" if len(self.passes) >= P.MAX_PASSES else None
        fails(self, [(P.Holder, "step8", step8)], self.run_all)

    def test_list_kept_across_a_restart(self):
        """§10: the id of a pass it takes is saved in its list, and a restart keeps the list; a list lost at the start
        lets the file be taken again."""
        g = gen()
        W, _log, _kd, holder, _sent = C.control_holder(g)
        p = C.make(W, 0x91)
        self.assertTrue(holder.take_file(p, "p"))
        holder.restart(0)
        self.assertFalse(holder.take_file(p, "p"))
        holder.kd.pass_seen.clear()
        holder.disk = type(holder.disk)()
        holder.restart(0)
        self.assertTrue(holder.take_file(p, "p"))

    def test_a_notice_does_not_override(self):
        """(f): the pass goes on opening the holder's side after a notice against T."""
        def state(self, peer):
            return "Passed" if any(peer in p["targets"] for p in self.passes.values()) else None
        fails(self, [(P.Holder, "lease_state", state),
                     (C, "h_state", lambda holder, kd, peer: holder.lease_state(peer) or "Expired")], self.run_all)

    def test_target_on_the_holders_clock(self):
        """T's state for H ended with H's: nothing of T's dropped at H."""
        def t_state(kd, peer, t):
            return "Passed" if any(h == peer and end - 0.001 - t > 1e-9 for h, end in kd.passes.values()) else "Expired"
        fails(self, [(C, "t_state", t_state)], self.run_all)


if __name__ == "__main__":
    unittest.main()
