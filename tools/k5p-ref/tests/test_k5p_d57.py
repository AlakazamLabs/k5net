"""K5P draft 57: §8.4 L539, what counts (a normal or control-only session in either slot, current or previous, whatever
static keys it was made with); N52 remade; and the check of every stepped record against the timers of §10
(k5pref.audit), run as a test so that a later draft that changes a timer fails it."""

import unittest

from k5pref import audit as AU
from k5pref import pairkey as PKM
from k5pref import rotation24 as R24
from k5pref import scenarios as S


def r_with_one_counting_session(kind):
    """V1, V8 and V2 (A-B normal). kind 'previous': handshake 3 makes V2 previous and the new current is dead, so V2 is R's
    one session that counts. kind 'old key': V2, made (as if) under a previous static key, is R's one session."""
    A, B, net = S.v1_v8()
    A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    v2 = B.current
    if kind == "previous":
        A.set_inputs(S.hs_inputs(3)); B.set_inputs(S.hs_inputs(3))
        net.run("A", A.initiate(3, 2.0), 2.0)
        assert v2 in B.previous and B.current is not v2
        B.current.dead_fired = True
    else:
        v2.old_key_until = 86400.0
    return A, B, v2


def restricted_at(B, A, k=4):
    imp = S.Impostor(A.me, B.me)
    B.set_inputs(S.hs_inputs(k), S.ex_inputs(2))
    _sess, frames = imp.handshake(B, k, 5.0)
    return [d for d, _p in frames]


class TestCounts(unittest.TestCase):
    def test_a_previous_session_counts(self):
        A, B, v2 = r_with_one_counting_session("previous")
        self.assertTrue(PKM.counts(v2))
        self.assertNotIn("PK1", restricted_at(B, A))      # no trigger: no PK1 on the restricted session

    def test_a_session_under_an_old_static_key_counts(self):
        A, B, v2 = r_with_one_counting_session("old key")
        self.assertTrue(PKM.counts(v2))
        self.assertNotIn("PK1", restricted_at(B, A))      # (a PK_PING on V2 is §8.5's, draft 51)


class TestN52(unittest.TestCase):
    def test_made_at_86380(self):
        r = R24.n52()
        ends = r["its ends, in order (s)"]
        self.assertEqual(list(ends.values()), [86400.0, 86425.0, 86560.0])


class TestTimerAudit(unittest.TestCase):
    def test_every_record_holds_no_state_past_a_timer(self):
        self.assertEqual(AU.run(), [])

    def test_each_check_fires(self):
        """A stepped pair that outlives each end, touched past it: the audit names every timer."""
        a = AU.Audit()
        with a:
            a.where = "synthetic"
            A, B, net = S.v1_v8()
            A.set_inputs(S.hs_inputs(2), S.ex_inputs(2)); B.set_inputs(S.hs_inputs(2), S.ex_inputs(2))
            net.run("A", A.initiate(2, 1.0), 1.0)
            v2 = B.current
            A.set_inputs(S.hs_inputs(3)); B.set_inputs(S.hs_inputs(3), S.ex_inputs(2))
            net.run("A", A.initiate(3, 2.0), 2.0)            # V2 previous at B and A
            B.send_data(b"\x45" + bytes(19), 3.0)              # unanswered: DEAD_AFTER due at 18 s
            B._send(B.pk.trigger(4.0), 4.0)                   # R's exchange, its PK1 never delivered: 30 s at 34 s
            B.tick(200.0)                                     # past them all at B
        timers = {f["timer"] for f in a.flags}
        self.assertTrue({"REJECT_AFTER", "KEEP_PREVIOUS", "DEAD_AFTER", "the exchange's 30 s (R)"} <= timers, a.flags)

    def test_restricted_after_and_the_rotation_fire(self):
        a = AU.Audit()
        with a:
            a.where = "synthetic"
            I, Rr, Rn, resp = R24._rotated_responder()
            made = R24._handshake(resp, R24.initiator(I, Rr), 100.0, 100.0)
            resp.expire_old_key_sessions(146.0)               # restricted and alone: 45 s ended at 145 s
            resp.expire_old_key_sessions(86400.0 - 0.001)
        self.assertIn("RESTRICTED_AFTER", {f["timer"] for f in a.flags})
        b = AU.Audit()
        with b:
            b.where = "synthetic"
            I, Rr, Rn, resp = R24._rotated_responder()
            R24._handshake(resp, R24.initiator(I, Rr), 86399.0, 86399.0)
            s = next(iter(resp.sessions.values()))
            s.old_key_until = 86399.5
            b.look_responder(resp, 86399.9)
        self.assertIn("the 24 hours of a rotation", {f["timer"] for f in b.flags})


class TestMutants(unittest.TestCase):
    def _fails(self, new, *rows):
        old = PKM.counts
        PKM.counts = new
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            PKM.counts = old

    def test_a_previous_session_does_not_count(self):
        orig = PKM.counts
        self._fails(lambda s: orig(s) and getattr(s, "prev_at", None) is None,
                    TestCounts("test_a_previous_session_counts").test_a_previous_session_counts)

    def test_an_old_key_session_does_not_count(self):
        orig = PKM.counts
        self._fails(lambda s: orig(s) and getattr(s, "old_key_until", None) is None,
                    TestCounts("test_a_session_under_an_old_static_key_counts").test_a_session_under_an_old_static_key_counts)


if __name__ == "__main__":
    unittest.main()
