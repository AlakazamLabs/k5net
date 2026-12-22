"""Job 90 and control draft 101 (CN169): entry 0 judged whole at a start and at a joiner's first entry (node-entry0),
one mutation per refusal, and the id checked last."""

import os
import tempfile
import unittest

from k5pref.cplane import entry as E, entry0rec as R
from k5pref.cplane.keys import hybrid_verify

_W = []


def world():
    if not _W:
        from k5pref.cplane.join import World, honest_run
        from k5pref.cplane.tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
        _W.append((W, honest_run(W)[4]))
    return _W[0]


class TestRecord(unittest.TestCase):
    def test_the_file(self):
        W, comp = world()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            R.main(d, W, comp)
            with open(os.path.join(d, "node-entry0.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-entry0.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new):
        W, comp = world()
        old = getattr(E, attr)
        setattr(E, attr, new)
        try:
            with self.assertRaises(AssertionError):
                R.entry0_judged(W, comp)
        finally:
            setattr(E, attr, old)

    def test_an_approval_missing_taken(self):
        self._fails("birth_approvals_listed", lambda se, st: None)

    def test_an_approval_over_another_body_taken(self):
        self._fails("birth_approvals_verify", lambda se, st, bb: None)

    def test_no_co_signature_taken(self):
        self._fails("birth_cosigned", lambda se: None)

    def test_co_signed_by_the_standby_taken(self):
        def either(se, st, bb):
            msg = E.cosign_message(bb, se.approvals_bytes(), len(se.approvals), se.device_sig)
            if not (hybrid_verify(st.active, b"k5r cosign", msg, se.cosign)
                    or hybrid_verify(st.standby, b"k5r cosign", msg, se.cosign)):
                raise E.Rejected("co-signature")
        self._fails("birth_cosign_verify", either)

    def test_a_device_signature_taken(self):
        self._fails("birth_no_device_sig", lambda se: None)

    def test_the_id_checked_last(self):
        """Control draft 101 (CN169 (g), (h)): E1 is first; checked after E6 the joiner names E4 or E3 instead."""
        orig = E.accept_birth

        def last(se, network_id_expected=None):
            st, nid = orig(se, None)
            if network_id_expected is not None and nid != network_id_expected:
                e = E.Rejected("entry 0's id is not the join line's network_id")
                e.step = "E1"
                raise e
            return st, nid
        self._fails("accept_birth", last)

    def test_the_start_holds_the_id(self):
        """A start from disk has no id to hold entry 0 to (E2 to E6): judged against its own network_id, (g) at a start
        would name E1."""
        from k5pref.cplane import machine as M
        orig = M.Machine.start_judge_entry0

        def held(self, e0_bytes):
            se = E.SignedEntry.decode(e0_bytes)
            if E.entry_id(se.body.encode()) != self.network_id:
                return "refused at E1: entry 0's id is not the join line's network_id"
            return orig(self, e0_bytes)
        W, comp = world()
        M.Machine.start_judge_entry0 = held
        try:
            with self.assertRaises(AssertionError):
                R.entry0_judged(W, comp)
        finally:
            M.Machine.start_judge_entry0 = orig


if __name__ == "__main__":
    unittest.main()
