"""K5P draft 56: RESTRICTED_AFTER (§5 L410, §8.5 L577, §9.3 L639). A restricted session that is a machine's only session
with the peer is erased there 45 s after the later of when it became Established and when the machine's last counting
normal or control-only session stopped counting; dropped while such a session counts; whether an exchange committed makes
no difference; it erases and starts nothing. The rule by itself, N60 and N48, and mutations of the old text."""

import unittest

from k5pref import clock as CK
from k5pref import deadsession as D
from k5pref import n101 as N101
from k5pref.clock import Sim, start_v1
from k5pref.clockneg import Attacker


def beside_a_normal_session():
    """After V1, V8 and V2: an attacker opens a restricted session at B (R) at 10 s, beside V2's normal session, which
    counts. Returns (sim, B, the restricted session at B)."""
    sim = Sim()
    start_v1(sim)
    att = Attacker(sim, sim.A.me, sim.B)
    sim.at(10.0, "B", lambda t: (att.open(t), [])[1])
    sim.run(10.0)
    B = sim.B
    return sim, B, att.opened[0][3]


def n101c():
    """K5P draft 103's N101 (c): O sends nothing non-empty on its restricted only-session, so RESTRICTED_AFTER erases it
    at 45 s (N60 no longer reaches it: since draft 103 each end there goes at 15 s)."""
    sim, _did = N101.run("c")
    N101.check("c", sim)


def committed_then_silent():
    """V1 and V8 at 0 s; O's PK_ACK is lost, so R commits and stays in Done on the restricted session, its kept PK3
    unanswered; every INIT after V1's is lost, so that session is each end's only one. O's 15 s run begins with its lost
    PK_ACK at 0 s. At 2 s O is given one control frame (a GET_HELD, 0x25, empty), which goes on the restricted session:
    it authenticates at R and ends R's run (K5P draft 103), and R answers it with its empty packet at 12 s, which ends
    O's before its 15 s. So no 15 s end at either: each
    erases the session at RESTRICTED_AFTER, 45 s, R in Done on it all the same (L577: whether an exchange committed makes
    no difference)."""
    sim = Sim()
    start_v1(sim, lose=lambda t, frm, d: d == "PK_ACK"
             or (d.startswith("INIT") and "handshake 1," not in d and "handshake 1)" not in d))
    sim.at(2.0, "A", lambda t: sim.A.send_control([(0x25, b"")], t))
    sim.run(50.0)
    ra = lambda m: [t for t, w in m.fired if w.startswith("RESTRICTED_AFTER")]
    assert sim.B.pk.state == "Done", sim.B.pk.state
    assert not [w for m in (sim.A, sim.B) for _t, w in m.fired if w.startswith("DEAD_AFTER: restricted session")]
    assert ra(sim.A) == [45.0] and ra(sim.B) == [45.0], (sim.A.fired, sim.B.fired)


class TestRule(unittest.TestCase):
    def test_none_while_a_normal_session_counts(self):
        _sim, B, r = beside_a_normal_session()
        self.assertIsNone(B._restricted_deadline(r))

    def test_from_when_the_normal_session_stops_counting(self):
        """Established at 10 s beside V2; V2 dead at 30 s: erased at 75 s, not 55 s."""
        _sim, B, r = beside_a_normal_session()
        B.current.dead_fired = True
        B._track_counting(30.0)
        self.assertEqual(B._restricted_deadline(r), 75.0)

    def test_dropped_when_it_counts_again(self):
        _sim, B, r = beside_a_normal_session()
        B.current.dead_fired = True
        B._track_counting(30.0)
        B.current.dead_fired = False                  # something authenticated on it: it counts again
        B._track_counting(40.0)
        self.assertIsNone(B._restricted_deadline(r))
        B.current.dead_fired = True                   # and from nothing the next time none counts
        B._track_counting(50.0)
        self.assertEqual(B._restricted_deadline(r), 95.0)

    def test_n60(self):
        for case in ("a", "b"):
            with self.subTest(case):
                D._n60(case)                          # since draft 103: each end at 15 s; normal before 50 s

    def test_n101c(self):
        n101c()

    def test_committed_then_silent(self):
        committed_then_silent()

    def test_n48(self):
        D.n48()                                       # A's restricted sessions end at 133 s and 193 s

    def test_n34d_does_not_move(self):
        r = D.n34d()
        self.assertFalse([w for _t, w in r["timer firings, A"] if w.startswith("RESTRICTED_AFTER")])


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, *rows):
        old = getattr(CK.TMachine, attr)
        setattr(CK.TMachine, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            setattr(CK.TMachine, attr, old)

    def test_waits_for_reject_after(self):
        """Mutant (draft 55): a restricted session alone waits for its REJECT_AFTER."""
        self._fails("_restricted_deadline", lambda self, s: None, n101c, committed_then_silent, D.n48)

    def test_only_when_no_exchange_committed(self):
        """Mutant: counted only when no exchange committed on the session (R in Done on it keeps it)."""
        orig = CK.TMachine._restricted_deadline

        def unless_committed(self, s):
            if getattr(self.pk, "state", None) == "Done" and getattr(self.pk, "committed_on", None) is s:
                return None
            return orig(self, s)
        self._fails("_restricted_deadline", unless_committed, committed_then_silent)

    def test_erasure_starts_a_handshake(self):
        """Mutant: the erasure starts a handshake (it starts nothing, L577)."""
        orig = CK.TMachine._restricted_erase

        def starts(self, s, now, run=None):
            orig(self, s, now, run=run)
            return self.start_hs(now, "RESTRICTED_AFTER")
        self._fails("_restricted_erase", starts, lambda: D._n60("a"), lambda: D._n60("b"), n101c)

    def test_counted_from_established_beside_a_session_that_died_later(self):
        """Mutant: the 45 s counted from Established even when a normal session beside it stopped counting later."""
        def from_established(self, s):
            if s.kind != "restricted" or s.erased or self.counts_any():
                return None
            return s.established_at + CK.RESTRICTED_AFTER
        self._fails("_restricted_deadline", from_established,
                    TestRule("test_from_when_the_normal_session_stops_counting").test_from_when_the_normal_session_stops_counting)


if __name__ == "__main__":
    unittest.main()
