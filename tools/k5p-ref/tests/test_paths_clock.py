"""Paths §4, §5 and §6 as clocked records, and group B's remainder (§0's replays, §3's relayed validation through the
relay envelope, §7.1's list, policy §2's lease rule), with five mutations aimed at the harm."""

import unittest

from k5pref import pathsclock as C, pathsclockvec as K, pathsm as PM, pathsvec as X
from k5pref.policy import policyvec as PV


class TestRecords(unittest.TestCase):
    def test_clocked(self):
        for f in K.RECORDS:
            f()

    def test_group_b(self):
        X.pa0_1(), X.pa3_7(), X.pa7_2(), PV.p2_6()

    def test_rto_arithmetic(self):
        self.assertEqual(C.rto_ms(10000, 3750), 25)
        self.assertEqual(C.rto_ms(10000, 2812), 25)          # 21.248 ms rounds up to 22, then the 25 ms floor
        self.assertEqual(C.rto_ms(2000000, 300000), 3000)


class TestMutants(unittest.TestCase):
    def _fails(self, cls, attr, new, record):
        old = getattr(cls, attr)
        setattr(cls, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(cls, attr, old)

    def test_a_replayed_probe_accepted(self):
        from k5pref.wire import Drop
        seen = {}

        def lax(self, sess, pkt):
            try:
                _k, pt = sess.open(pkt)
                seen[pkt] = pt
                return pt
            except Drop:
                return seen.get(pkt)
        self._fails(PM.Machine, "open_wire", lax, X.pa0_1)

    def test_a_relayed_path_validated_without_a_probe(self):
        self._fails(PM.Machine, "on_grant", lambda self, t, p: self.validate(t, p), X.pa3_7)

    def test_data_on_the_failover_path_after_a_better_one_is_validated(self):
        self._fails(C.Sim, "better_rank_ready", lambda self, t, cand: False, K.failover)

    def test_hysteresis_made_strict(self):
        self._fails(C.Sim, "hysteresis", lambda self, cur, other: other.srtt * 5 < cur.srtt * 4 and
                    cur.srtt - other.srtt > 2000, K.c_hysteresis)

    def test_suspect_on_a_larger_request_alone(self):
        self._fails(C.Sim, "makes_suspect", lambda self, small: True, K.c_suspect_larger)


if __name__ == "__main__":
    unittest.main()
