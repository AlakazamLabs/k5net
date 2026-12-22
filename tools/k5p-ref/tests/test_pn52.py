"""Paths drafts 19 to 23: PN52, a control-only session becomes normal (pn52-promotion), with mutations."""

import unittest

from k5pref import pathsm as PM, pn52 as P


def fails(test, attr, new, fn):
    old = getattr(PM.Machine, attr)
    setattr(PM.Machine, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(PM.Machine, attr, old)


class TestRecord(unittest.TestCase):
    def test_pn52(self):
        P.pn52()


class TestMutants(unittest.TestCase):
    def test_no_relayed_path_moves(self):
        """Paths draft 23 (§1): a relayed path in a control-only session's table (none should be there) does not move."""
        m = PM.Machine("B", ["192.0.2.1"], hubs=[("H", ("198.18.0.10", 5000))], log=[], rand=P.fixed(0x53))
        r = m.create(1000, "A", "control-only", "relayed", "H", 0, "a relayed path, by hand", rank=3)
        m.validate(1000, r)
        m.promoted(P.T, "A", "control-only", "control-only")
        self.assertEqual([q for q in m.paths.values() if q.kind == "relayed"], [])

    def test_a_door_table_taken(self):
        fails(self, "takes_table", lambda self, kind: True, lambda: P.case_cd("door", "the door"))

    def test_the_hint_written_by_the_move(self):
        orig = PM.Machine.promoted

        def writes(self, t, peer, table, kind):
            orig(self, t, peer, table, kind)
            for p in list(self.paths.values()):
                if p.hint_pending:
                    self.write_hint(t, p, "at the move")
        fails(self, "promoted", writes, P.case_a)

    def test_a_probe_sent_by_the_move(self):
        orig = PM.Machine.promoted

        def probes(self, t, peer, table, kind):
            orig(self, t, peer, table, kind)
            for p in [p for p in self.paths.values() if p.peer == peer and p.table == "pair" and p.kind == "direct"]:
                self.request_on(t, p, False)
        fails(self, "promoted", probes, P.case_a)


class TestDraft25(unittest.TestCase):
    """Paths draft 25 (§1): a pair table's path that takes a limited path's state is last heard at the later of the two
    times and keeps the later of the two next-request times; a path that moves in whole keeps its own as they are."""

    def take(self, twin_heard, p_heard, twin_due, p_due):
        m, p, _r = P.world([], pair="older normal session")
        q = next(x for x in m.paths.values() if x.table == "pair" and x.kind == "direct")
        q.last_heard, p.last_heard, q.next_due, p.next_due = twin_heard, p_heard, twin_due, p_due
        m.promoted(P.T, "A", "control-only", "control-only")
        self.assertEqual([x.id for x in m.paths.values()], [q.id])
        return q.state, q.rtt, q.last_heard, q.next_due

    def test_the_later_last_heard_and_next_request(self):
        self.assertEqual(self.take(2000, 8000, 3000, 11000), ("Validated", 20, 8000, 11000))
        self.assertEqual(self.take(9000, 8000, 12000, 11000), ("Validated", 20, 9000, 12000))   # never moved back
        self.assertEqual(self.take(None, 8000, 500, 1000), ("Validated", 20, 8000, 1000))
        self.assertEqual(self.take(2000, None, 500, 1000), ("Validated", 20, 2000, 1000))

    def test_a_moved_path_keeps_its_own(self):
        m, p, _r = P.world([])
        p.last_heard, p.next_due = 7000, 9000
        m.promoted(P.T, "A", "control-only", "control-only")
        self.assertEqual((p.table, p.state, p.rtt, p.last_heard, p.next_due), ("pair", "Validated", 20, 7000, 9000))

    def test_mutant_own_times_kept(self):
        """Draft 24's machine: the pair table's path kept its own last-heard and next-request times."""
        def old(self, twin, p):
            twin.state, twin.rtt = "Validated", p.rtt
        fails(self, "take_state", old, lambda: TestDraft25("test_the_later_last_heard_and_next_request")
              .test_the_later_last_heard_and_next_request())

    def test_mutant_the_limited_paths_times(self):
        """The limited path's times taken whatever they are: a later time of the pair table's own is moved back."""
        def theirs(self, twin, p):
            twin.state, twin.rtt, twin.last_heard, twin.next_due = "Validated", p.rtt, p.last_heard, p.next_due
        fails(self, "take_state", theirs, lambda: TestDraft25("test_the_later_last_heard_and_next_request")
              .test_the_later_last_heard_and_next_request())


if __name__ == "__main__":
    unittest.main()
