"""K5P draft 88: N90, N91, N92 (which suite an initiator offers; the responder's list; a joiner's suites), CQ-88-1
(a join session renewed as a hub session) and K4.9.7 remade, with mutations."""

import unittest

from k5pref import clock as CK, groupc82 as GC, n90, n91, n92, responder as RS, scenarios as SC, suites as SU


class TestRule(unittest.TestCase):
    def test_offer_table(self):
        self.assertEqual(SU.offer((1, 2), (1, 2)), 1)
        self.assertEqual(SU.offer((1, 2), (2,)), 2)
        self.assertEqual(SU.offer((2,), (1, 2)), 2)
        self.assertEqual(SU.offer((2,), (2,)), 2)
        self.assertIsNone(SU.offer((1,), (2,)))
        self.assertIsNone(SU.offer((2,), (1,)))
        self.assertEqual(SU.offer((1,), (1, 2)), 1)

    def test_record_values(self):
        self.assertEqual((SU.value((1, 2)), SU.value((2,)), SU.value((1,))), (3, 2, 1))
        self.assertEqual(SU.parse("2,1"), (1, 2))
        for bad in ("", "3", "0,2", "x"):
            with self.assertRaises(ValueError):
                SU.parse(bad)

    def test_joiner_without_the_record(self):
        sim = CK.Sim()
        sim.A.join_code, sim.A.suites, sim.A.peer_suites = "x", (1, 2), None
        self.assertEqual(sim.A.offered_suite(), 2)
        sim.A.peer_suites = (1, 2)
        self.assertEqual(sim.A.offered_suite(), 1)

    def test_restart_keeps_the_list(self):
        sim = CK.Sim()
        sim.A.suites = (1, 2)
        sim.A.restart_responder(1.0, bytes(32), bytes(32))
        self.assertEqual(sim.A.suites, (1, 2))


class TestAttemptKeepsItsSuite(unittest.TestCase):
    """K5P draft 89 (L95): an attempt under way when a list changes keeps its suite to its end, its resends included,
    and the next attempt follows the new lists; a responder that no longer lists that suite drops the INIT at step 1."""

    def run_world(self, b_drops_suite_1):
        from k5pref.n69n70 import keyed_sim
        from k5pref.n86 import is_init
        sim, A, B, _I = keyed_sim(latency=0.001)
        for m in (A, B):
            m.suites, m.peer_suites = (1, 2), (1, 2)
        sim.lose = lambda t, frm, desc: frm == "A" and t < 2.5

        def change(t):
            A.peer_suites = (2,)                     # A's record of B now lists suite 2 alone
            if b_drops_suite_1:
                B.suites = (2,)                      # and B's own record says so
            return []
        sim.at(0.0, "A", A.send_ip)
        sim.at(2.0, "A", change)
        sim.run(12.0)
        return [(e["t"], e["packet"][2], e["lost"]) for e in sim.trace if e["from"] == "A" and is_init(e["packet"])], A, B

    def test_resends_keep_the_suite(self):
        inits, A, B = self.run_world(False)
        # 0 s and 1 s lost; the list changes at 2 s; the resend of 3 s is still suite 1 and B (listing both) answers it
        self.assertEqual(inits, [(0.0, 1, True), (1.0, 1, True), (3.0, 1, False)])
        self.assertEqual([s.suite for s in A.sessions.values() if s.established_at is not None], [1])

    def test_the_next_attempt_follows_the_new_lists(self):
        inits, A, B = self.run_world(True)
        # the resend of 3 s is suite 1, dropped at B's step 1; given up at 5 s; the next attempt (6 s) is suite 2
        self.assertEqual(inits, [(0.0, 1, True), (1.0, 1, True), (3.0, 1, False), (6.0, 2, False)])
        self.assertEqual([s.suite for s in A.sessions.values() if s.established_at is not None], [2])


class TestAttemptMutant(unittest.TestCase):
    def test_a_list_change_starts_over(self):
        """The attempt under way follows a changed list: dropped, and a new one in the new suite at its next timer."""
        orig = CK.TMachine.due

        def due(self, now):
            hs = self.hs
            if hs is not None and hs.state == "AwaitResp" and hs.suite != self.offered_suite():
                self.hs = None
                return self.start_hs(now, "a list changed (mutant)")
            return orig(self, now)
        CK.TMachine.due = due
        try:
            with self.assertRaises(AssertionError):
                TestAttemptKeepsItsSuite("test_resends_keep_the_suite").test_resends_keep_the_suite()
        finally:
            CK.TMachine.due = orig


class TestRecords(unittest.TestCase):
    def test_n90(self):
        n90.n90()

    def test_n91(self):
        n91.n91()

    def test_n92(self):
        n92.n92()

    def test_k4_9_7(self):
        GC.k4_9_7_join_rekey()


class TestMutants(unittest.TestCase):
    def patched(self, obj, name, value, fn):
        orig = obj.__dict__[name] if isinstance(obj, type) else getattr(obj, name)
        setattr(obj, name, value)
        try:
            with self.assertRaises(AssertionError):
                fn()
        finally:
            setattr(obj, name, orig)

    def test_suite_2_first(self):
        """Suite 2 preferred when both list both: (a) gives suite 2."""
        def offer(own, peer):
            return next((s for s in (2, 1) if s in own and s in peer), None)
        self.patched(SU, "offer", offer, lambda: n90.check("a", n90.run("a")))

    def test_fallback_to_suite_2(self):
        """No 'none': with nothing in common, suite 2 anyway; (d) sends an INIT."""
        orig = SU.offer
        self.patched(SU, "offer", lambda own, peer: orig(own, peer) or 2, lambda: n90.check("d", n90.run("d")))

    def test_fallback_after_a_give_up(self):
        """Another suite after a give-up: the INIT after the back-off goes in suite 2."""
        orig = SC.Machine.offered_suite

        def offered(self):
            return 2 if getattr(self, "not_before", None) is not None else orig(self)
        self.patched(SC.Machine, "offered_suite", offered, lambda: n90.check("a", n90.run("a")))

    def test_responder_answers_any_suite(self):
        """The responder ignores its own list: N91 (a)'s INIT of suite 1 is answered."""
        self.patched(RS.Responder, "suite_listed", lambda self, s: s in (1, 2), lambda: n91.check_a(n91.run_a()))

    def test_responder_asks_the_pairs_suite(self):
        """The responder answers only the pair's suite (§4.1's rule from both lists): N91 (b) is dropped."""
        self.patched(RS.Responder, "suite_listed", lambda self, s: s in self.suites and s == SU.offer(self.suites, (1, 2)),
                     lambda: n91.check_b(n91.run_b()))

    def test_joiner_offers_its_own_list(self):
        """A joiner with no record of its hub offers from its own list alone: suite 1 from 0 s."""
        orig = SC.Machine.offered_suite

        def offered(self):
            if getattr(self, "join_code", None) and self.peer_suites is None:
                return SU.offer(self.suites, self.suites)
            return orig(self)
        self.patched(SC.Machine, "offered_suite", offered, lambda: n92.check(n92.run()))

    def test_joiner_keeps_suite_2(self):
        """The joiner stays in suite 2 after it holds the hub's record: the REKEY_AFTER handshake in suite 2."""
        orig = SC.Machine.offered_suite

        def offered(self):
            return 2 if getattr(self, "join_code", None) else orig(self)
        self.patched(SC.Machine, "offered_suite", offered, lambda: n92.check(n92.run()))

    def test_join_session_waits_to_send(self):
        """CQ-88-1's reading 2: a join session waits for something to send; N92 has no REKEY_AFTER handshake, and
        K4.9.7's goes at 140 s."""
        for fn in (lambda: n92.check(n92.run()), GC.k4_9_7_join_rekey):
            CK.REKEY_JOIN_AS_HUB = False
            try:
                with self.assertRaises(AssertionError):
                    fn()
            finally:
                CK.REKEY_JOIN_AS_HUB = True


if __name__ == "__main__":
    unittest.main()
