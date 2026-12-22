"""Relay draft 14 (EN35, EN36), relay drafts 16 and 17 (EN35 (c), (d)) and paths draft 20 (PN53), with mutations."""

import unittest

from k5pref import pathsrest as PR, pn53, relay as RL, relay14 as R


def fails(test, cls, attr, new, fn):
    old = getattr(cls, attr)
    setattr(cls, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(cls, attr, old)


class TestRecords(unittest.TestCase):
    def test_all(self):
        R.en35()
        R.en36()
        pn53.pn53()


class TestMutants(unittest.TestCase):
    def test_no_open_at_the_leases_return(self):
        fails(self, RL.RelayPeer, "lease_holds_again", lambda self, other, now, req, normal_with=None, lanes=1: [], R.en35)

    def test_a_mark_kept_at_a_restart(self):
        orig = RL.RelayPeer.started

        def started(self, now):
            keep = set(self.marks)
            orig(self, now)
            self.marks = keep
        fails(self, RL.RelayPeer, "started", started, R.en35)

    def test_the_gaps_open_held_by_a_wait(self):
        orig = RL.RelayPeer.hub_session_established

        def held(self, hub_pid, had, req, now):
            out = orig(self, hub_pid, had, req, now)
            return [f for f in out if not (self.waits.get((hub_pid, f[2][4:20])) and now < self.waits[(hub_pid, f[2][4:20])][0])]
        fails(self, RL.RelayPeer, "hub_session_established", held, R.en36)

    def test_the_wait_reset_by_a_gap(self):
        orig = RL.RelayPeer.hub_session_established

        def reset(self, hub_pid, had, req, now):
            out = orig(self, hub_pid, had, req, now)
            if not had:
                for k in [k for k in self.waits if k[0] == hub_pid]:
                    self.waits.pop(k)
                    self.wait_base.pop(k, None)
            return out
        fails(self, RL.RelayPeer, "hub_session_established", reset, R.en36)

    def test_the_hint_kept_at_a_suspension(self):
        fails(self, PR.Hint, "peer_suspended", lambda self, t, at_hub: None, pn53.pn53)

    def test_the_hint_said_erased_but_kept(self):
        """The erase line written in the suspension's step but the hint left in place: the step's field is B's address."""
        def said(self, t, at_hub):
            self.emit(t, "HINT ERASED", "(mutant: the line alone)")
        fails(self, PR.Hint, "peer_suspended", said, pn53.pn53)


class TestDraft16(unittest.TestCase):
    """Relay draft 16 and EN35 (c), (d) of draft 17: mutations of each of draft 16's points."""

    def test_rules_not_read_at_the_leases_return(self):
        """Draft 14's rule: the open goes whatever the rules say."""
        def open_anyway(self, other, now, req, normal_with=lambda hub: True, lanes=1):
            out = []
            for h, o in sorted(self.marks):
                if o == other and normal_with(h) and (h, o) not in self.sets:
                    self.reqs[(h, req)] = o
                    out.append((h, RL.RELAY_OPEN, RL.f_open(req, o, lanes)))
            self.forget_marks(other)
            return out
        fails(self, RL.RelayPeer, "lease_holds_again", open_anyway, R.en35)

    def test_a_change_of_the_rules_forgets_the_marks(self):
        orig = RL.RelayPeer.state_changed

        def forget(self, now):
            for _h, o in sorted(self.marks):
                if not self.may_talk(o):
                    self.forget_marks(o)
            return orig(self, now)
        fails(self, RL.RelayPeer, "state_changed", forget, R.en35)

    def test_marks_kept_when_no_open_is_sent(self):
        orig = RL.RelayPeer.lease_holds_again

        def keep(self, other, now, req, normal_with=lambda hub: True, lanes=1):
            held = set(self.marks)
            out = orig(self, other, now, req, normal_with=normal_with, lanes=lanes)
            if not out:
                self.marks = held
            return out
        fails(self, RL.RelayPeer, "lease_holds_again", keep, R.en35)

    def test_the_wait_ended_by_a_change_of_the_rules(self):
        """Against the authors' ruling: line 97 ends a wait only at a grant."""
        orig = RL.RelayPeer.state_changed

        def end_waits(self, now):
            self.waits.clear()
            return orig(self, now)
        fails(self, RL.RelayPeer, "state_changed", end_waits, R.en35)


class TestMarkForgotten(unittest.TestCase):
    """Relay draft 14: a mark is forgotten when the other peer is removed or suspended."""

    def run_case(self):
        p, _ = R.en35_run(until=42)
        self.assertTrue(p.pb.marks)
        state = {"admit": "no"}
        p.pb.admit_relayed = lambda other: state["admit"]
        p.pb.state_changed(42.0)
        return p

    def test_forgotten(self):
        self.assertEqual(self.run_case().pb.marks, set())

    def test_forgotten_mutant(self):
        old = RL.RelayPeer.forget_marks
        RL.RelayPeer.forget_marks = lambda self, other: None
        try:
            self.assertNotEqual(self.run_case().pb.marks, set())
        finally:
            RL.RelayPeer.forget_marks = old


if __name__ == "__main__":
    unittest.main()
