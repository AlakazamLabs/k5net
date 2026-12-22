"""K5P draft 65: N67 (an index in use is drawn again, before the message is built), with mutations; and the jitter
byte of §9.1's back-off drawn once per back-off (INTEROP.md §3.4)."""

import unittest

from k5pref import clock as CK, n67 as N, responder as RS, scenarios as SC


class TestRecords(unittest.TestCase):
    def test_a(self):
        N.part_a()

    def test_b(self):
        N.part_b()

    def test_c(self):
        N.part_c()

    def test_d(self):
        N.part_d()


class TestMutants(unittest.TestCase):
    def _fails(self, patches, record):
        old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
        for obj, attr, new in patches:
            setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            for obj, attr, v in old:
                setattr(obj, attr, v)

    def test_the_initiator_does_not_draw_again(self):
        self._fails([(CK, "initiator_index", lambda draws, in_use: draws[0])], N.part_a)

    def test_a_clash_puts_the_attempt_off(self):
        orig = CK.TMachine.start_hs

        def busy(self, now, reason, dead_sess=None):
            if self.hs is None and self._hs_inputs(self.sim.next_hs)["index_i"] in self.indexes_in_use():
                self.log("t=%g" % now, "busy: the index is in use")
                return []
            return orig(self, now, reason, dead_sess)
        self._fails([(CK.TMachine, "start_hs", busy)], N.part_a)

    def test_the_responder_does_not_draw_again(self):
        self._fails([(RS.Responder, "index_in_use", lambda self, idx: False)], N.part_b)

    def test_the_responder_ignores_its_machines_own_handshake(self):
        def own_sessions_only(self, idx):
            s = self.sessions.get(idx)
            return s is not None and not s.erased
        self._fails([(RS.Responder, "index_in_use", own_sessions_only)], N.part_b)

    def test_the_initiator_draws_forever(self):
        def forever(draws, in_use):
            return next((x for x in draws if x not in in_use), None)
        self._fails([(CK, "initiator_index", forever)], N.part_d)

    def test_the_initiator_sends_under_an_index_in_use_at_the_cap(self):
        def last(draws, in_use):
            got = next((x for x in draws[:33] if x not in in_use), None)
            return got if got is not None else draws[32]
        self._fails([(CK, "initiator_index", last)], N.part_d)

    def test_the_responder_draws_forever(self):
        def forever(self):
            while True:
                idx = self.rand("index_r", 4)
                if not self.index_in_use(idx):
                    return idx
        self._fails([(RS.Responder, "fresh_index", forever)], N.part_d)

    def test_the_responder_answers_under_an_index_in_use_at_the_cap(self):
        def last(self):
            for _ in range(33):
                idx = self.rand("index_r", 4)
                if not self.index_in_use(idx):
                    return idx
            return idx
        self._fails([(RS.Responder, "fresh_index", last)], N.part_d)

    def test_no_alarm_at_the_initiator(self):
        self._fails([(SC.Machine, "source_broken", lambda self, what: None)], N.part_d)

    def test_no_alarm_at_the_responder(self):
        self._fails([(RS.Responder, "source_broken", lambda self, what: None)], N.part_d)

    def test_no_check_at_conf_step_5(self):
        self._fails([(RS.Responder, "conf_index_taken", lambda self, idx: False)], N.part_c)


class TestJitter(unittest.TestCase):
    def _draws(self):
        sim = CK.Sim()
        sim.lose = lambda t, frm, d: True
        A = sim.A
        seen = []
        orig = A._rand

        def r(label, n):
            if label == "jitter":
                seen.append(sim.t)
            return orig(label, n)
        A._rand = r
        sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand"))
        sim.run(5.5)
        return seen

    def test_one_jitter_draw_per_back_off(self):
        self.assertEqual(self._draws(), [5000])

    def test_mutant_no_jitter_draw(self):
        orig = CK.TMachine._back_off

        def no_draw(self, now, hs):         # _back_off as it was before the jitter byte was drawn
            wait = self.backoff
            if self._held(hs):
                self.backoff = min(CK.BACKOFF_MAX, self.backoff * 2)
            if not self._any_session() and wait > CK.BACKOFF_NO_SESSION:
                wait = CK.BACKOFF_NO_SESSION
            self.not_before = now + wait
            s = hs.dead_sess if hs.dead_sess is not None else self.current
            if self._still_dead(s):
                self.retry = (now + wait, s)
            return wait
        CK.TMachine._back_off = no_draw
        try:
            self.assertNotEqual(self._draws(), [5000])
        finally:
            CK.TMachine._back_off = orig



class TestJitterMap(unittest.TestCase):
    """§9.1 (K5P draft 67): the wait after a give-up is w plus floor(w * b / 1020) ms."""

    def _wait_after_give_up(self, byte):
        sim = CK.Sim()
        sim.lose = lambda t, frm, d: True
        A = sim.A
        orig = A._rand
        A._rand = lambda label, n: bytes([byte]) if label == "jitter" else orig(label, n)
        sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand"))
        sim.run(5.5)
        return round((A.not_before - 5.0) * 1000)

    def test_00_80_ff(self):
        # the first give-up's wait is 1 s: 1000 ms, then + floor(1000 * b / 1020)
        self.assertEqual([self._wait_after_give_up(b) for b in (0x00, 0x80, 0xFF)], [1000, 1125, 1250])

    def test_the_map(self):
        self.assertEqual([CK.jittered(w, b) for w, b in ((8000, 0xFF), (60000, 0x80), (60000, 0x00), (1, 0xFF))],
                         [10000, 67529, 60000, 1])

    def test_mutant_byte_ignored(self):
        orig = CK.jittered
        CK.jittered = lambda w, b: w
        try:
            self.assertNotEqual([self._wait_after_give_up(b) for b in (0x00, 0x80, 0xFF)], [1000, 1125, 1250])
        finally:
            CK.jittered = orig

    def test_mutant_divisor_1024(self):
        orig = CK.jittered
        CK.jittered = lambda w, b: w + (w * b) // 1024
        try:
            self.assertNotEqual([self._wait_after_give_up(b) for b in (0x00, 0x80, 0xFF)], [1000, 1125, 1250])
        finally:
            CK.jittered = orig


if __name__ == "__main__":
    unittest.main()
