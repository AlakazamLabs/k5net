"""K5P draft 70: N71 to N74 and §10's new timers (a lane's 3 s, a previous static key's 24 hours), with mutations."""

import unittest

from k5pref import clock as CK, n71n74 as N, pairkey as PKM
from k5pref.responder import Responder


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
        N.n71()
        N.n72()
        N.n73()
        N.n74()


class TestMutants(unittest.TestCase):
    def test_n71_the_mark_always_a_deadline(self):
        orig = CK.TMachine.next_deadline

        def nd(self):
            d = orig(self)
            w = getattr(self, "req_watch", None)
            if w is not None:
                m = w[1] + PKM.O_REQ_WAIT
                d = m if d is None else min(d, m)
            return d
        fails(self, [(CK.TMachine, "next_deadline", nd)], N.n71)

    def test_n71_the_age_read_when_the_timer_runs(self):
        orig = PKM.Other.req_can_fire          # O's side of the exchange
        fails(self, [(PKM.Other, "req_can_fire", lambda self, sess, at: orig(self, sess, at + 60.0))], N.n71)

    def test_n72_the_schedule_from_the_last_key_made(self):
        def rotate(self, now):
            from k5pref.mstime import ms
            if self.keys_due is not None and ms(now) >= ms(self.keys_due):
                self.resp.new_bk(self._rand("bk", 32))
                self.resp.new_rk(self._rand("rk", 32))
                self.key_rotations.append((now, self.keys_due))
                self.keys_due = now + CK.KEY_EVERY
        fails(self, [(CK.TMachine, "rotate_keys", rotate)], N.n72)

    def test_n72_a_packet_before_the_rotation_of_its_instant(self):
        orig = CK.TMachine.housekeeping

        def hk(self, now):
            import inspect
            if inspect.stack()[1].function == "receive":
                return None
            return orig(self, now)
        fails(self, [(CK.TMachine, "housekeeping", hk)], N.n72_c_checked)

    def test_n73_the_ephemeral_drawn_before_the_index(self):
        orig = Responder.fresh_index

        def fresh(self):
            held = self.rand("e_r", 32)
            r0 = self.rand

            def r(label, n):
                if label == "e_r":
                    self.rand = r0
                    return held
                return r0(label, n)
            self.rand = r
            return orig(self)
        fails(self, [(Responder, "fresh_index", fresh)], N.n73)

    def test_n74_no_dead_after_on_a_join_session(self):
        fails(self, [(CK.TMachine, "_joiners_newest", lambda self, s: False)], N.n74)

    def test_n74_dead_after_after_j_done(self):
        fails(self, [(CK.TMachine, "_joiners_newest",
                      lambda self, s: getattr(s, "role", None) == "i" and s is self.join_session())], N.n74)


class TestTimers(unittest.TestCase):
    """§10 (draft 70): a lane's previous key erased 3 s after the first packet under its current key, and a previous
    static key's 24 hours, are timers: each is a deadline and is done at it."""

    def lane(self):
        sim = N.after_v1()
        A = sim.A
        s = A.current
        rx = s.rx[0]
        rx.keys[-1] = b"previous"
        rx.prev, rx.cur_first_time = -1, 2.0
        return A, s, rx

    def test_lane(self):
        A, s, rx = self.lane()
        self.assertEqual(A.next_deadline(), 5.0)
        A.due(5.0)
        self.assertIsNone(rx.prev)
        self.assertNotIn(-1, rx.keys)

    def test_lane_mutant_no_deadline(self):
        old = CK.TMachine._lane_prev_deadlines
        CK.TMachine._lane_prev_deadlines = lambda self, s: []
        try:
            A, s, rx = self.lane()
            self.assertNotEqual(A.next_deadline(), 5.0)
        finally:
            CK.TMachine._lane_prev_deadlines = old

    def static(self):
        sim = N.after_v1()
        A = sim.A
        A.resp.me_prev, A.resp.me_prev_until = A.me, 50.0
        s = A.current
        s.old_key_until = 50.0
        return A, s

    def test_static(self):
        A, s = self.static()
        self.assertEqual(A.next_deadline(), 50.0)
        A.due(50.0)
        self.assertIsNone(A.resp.me_prev)
        self.assertTrue(s.erased)
        self.assertIsNot(A.current, s)

    def test_static_mutant_no_deadline(self):
        old = CK.TMachine._static_ends
        CK.TMachine._static_ends = lambda self: []
        try:
            A, s = self.static()
            self.assertNotEqual(A.next_deadline(), 50.0)
        finally:
            CK.TMachine._static_ends = old


if __name__ == "__main__":
    unittest.main()
