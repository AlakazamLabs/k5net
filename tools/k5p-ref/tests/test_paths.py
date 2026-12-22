"""Paths §0 to §3 and §7.1 (spec/k5p-paths-v1.md): the reference's paths machine, its records in vectors/paths (tied to
§11's PV and PN rows), and seven mutations aimed at the harm."""

import os
import tempfile
import unittest

from k5pref import pathsm as PM, pathsvec as X

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestRecords(unittest.TestCase):
    def test_all(self):
        for f in X.RECORDS:
            f()

    def test_committed(self):
        with tempfile.TemporaryDirectory() as d:
            X.main(d)
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(HERE, "vectors", "paths", fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, *records):
        old = getattr(PM.Machine, attr)
        setattr(PM.Machine, attr, new)
        try:
            for r in records:
                with self.assertRaises(AssertionError):
                    r()
        finally:
            setattr(PM.Machine, attr, old)

    def test_a_response_to_another_address(self):
        self._fails("respond_to", lambda self, src, socket: ("198.51.100.250", src[1]), X.pv1, X.pn3)

    def test_a_response_larger_than_its_request(self):
        old = PM.Machine.response_bytes
        self._fails("response_bytes", lambda self, req, obs, n: old(self, req, obs, n) + b"\0" * 32, X.pv1, X.pn3)

    def test_a_path_validated_by_the_handshake(self):
        def validating(self, t, peer, conf_src):
            p = self.create(t, peer, "pair", "direct", conf_src, 0, "the handshake")
            self.validate(t, p)
        self._fails("on_session", validating, X.pn4_pn13)

    def test_data_on_an_unvalidated_path(self):
        self._fails("may_send", lambda self, p, what: True, X.pn4_pn13)

    def test_the_budget_not_enforced_for_a_newcomer(self):
        """A newcomer's requests are let past the budget: the 30 new peers of pn8's second part send 90 to one IP."""
        old = PM.Machine.budget_allows
        self._fails("budget_allows", lambda self, ip, peer, t: True if self.newcomer(ip, peer, t) else
                    old(self, ip, peer, t), X.pn8)

    def test_the_newcomers_share_not_kept(self):
        """The other reading: the last 8 not kept for newcomers. The fourth peer then waits a minute."""
        self._fails("newcomer", lambda self, ip, peer, t: False, X.pn8)

    def test_a_round_not_fewest_sent(self):
        """Paths draft 17: the turn is fewest sent, not a round of peers (with 'if that one may not go, none goes')."""
        def round_robin(self, waiting, ip, t):
            order = self.turn.setdefault(ip, [])
            for q in waiting:
                if q.peer not in order:
                    order.append(q.peer)
            for peer in list(order):
                mine = [q for q in waiting if q.peer == peer]
                if mine:
                    order.remove(peer)
                    order.append(peer)
                    return mine[0]
        self._fails("pick", round_robin, X.pn8)

    def test_times_fixed_from_creation(self):
        """Paths draft 17: each gap from the request before it as sent; the mutant keeps the times fixed from creation."""
        self._fails("next_time", lambda self, p, sent_at: p.created + PM.schedule_ms(p.sent), X.pn8)

    def test_a_path_from_a_packets_source(self):
        def from_source(self, t, peer, src, table):
            return self.create(t, peer, table, "direct", src, 0, "a packet's source")
        self._fails("path_from_source", from_source, X.pn3)

    def test_a_private_candidate_not_skipped(self):
        self._fails("private_skipped", lambda self, a, claim: False, X.pn_skip)


if __name__ == "__main__":
    unittest.main()
