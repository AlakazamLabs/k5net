"""K5P draft 76: which session carries a control frame (§5): N75's frames, N80, N81. With mutations."""

import unittest

from k5pref import n75 as N75, n80n81 as N, scenarios as SC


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


def current_first(self):
    """The rule before draft 76 in one implementation: the current normal session whenever there is one."""
    for s in (self.current, self.slot["control-only"], self.slot["restricted-i"], self.slot["restricted-r"]):
        if s is not None and not s.erased:
            return s
    return None


def made_last(self):
    """'Made last' over every kind: the newest live session, a restricted one too."""
    live = [s for s in self.live() if s.kind in ("normal", "control-only", "restricted")]
    return max(live, key=lambda s: s.established_at) if live else None


def restricted_first(self):
    """The restricted session ahead of the others."""
    for s in (self.slot["restricted-i"], self.slot["restricted-r"], self.slot["control-only"], self.current):
        if s is not None and not s.erased:
            return s
    return None


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.set_n80_n81()
        N75.set_n75()


class TestMutants(unittest.TestCase):
    def test_n75_current_normal_first(self):
        """N75 (draft 76): M's frames on the older normal session."""
        fails(self, [(SC.Machine, "control_session", current_first)], N75.n75_a)

    def test_n80_current_normal_first(self):
        fails(self, [(SC.Machine, "control_session", current_first)], N.n80)

    def test_n81_made_last_over_every_kind(self):
        """N81 must fail an implementation that picks 'made last' over every kind (the restricted session of 5 s)."""
        fails(self, [(SC.Machine, "control_session", made_last)], N.n81)

    def test_n81_restricted_first(self):
        fails(self, [(SC.Machine, "control_session", restricted_first)], N.n81)

    def test_order_not_clock(self):
        """Two sessions Established at the same instant are ordered by the machine's steps, not by established_at."""
        from k5pref import clock as CK
        from k5pref.n69n70 import keyed_sim
        sim, A, B, I = keyed_sim(latency=0.0)
        A.resp.roster.entries[B.me.peer_id].admit_answer = "control-only"
        sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand"))
        sim.run(0.5)
        co = A.slot["control-only"]
        self.assertIsNotNone(co)
        A.resp.roster.entries[B.me.peer_id].admit_answer = "yes"
        sim.at(1.0, "B", lambda t: B.start_hs(t, "by hand"))
        sim.run(1.5)
        cur = A.current
        self.assertTrue(cur is not None and cur is not co and cur.est_order > co.est_order)
        cur.established_at = co.established_at = 0.0          # the same clock time: the order still decides
        self.assertIs(A.control_session(), cur)
        cur.est_order, co.est_order = co.est_order, cur.est_order
        self.assertIs(A.control_session(), co)

    def test_n80_initiator_kind_fixed_normal(self):
        """N80: B's handshake of 20 s, with its lease out, made normal at B (the kind not following B's answer)."""
        from k5pref import clock as CK
        fails(self, [(CK.TMachine, "own_admit", lambda self: "yes")], N.n80)


if __name__ == "__main__":
    unittest.main()
