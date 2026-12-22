"""Relay draft 27: EN44 (a gap that ends on the old session) and EN19 (a grant with the same set_no restarts the paths
in Probing), with mutations: each rule has one, and the record's check must refuse it."""

import unittest

from k5pref import relay as RL
from k5pref import relay27 as C
from k5pref import relayneg as N


class NoOpenOnCountingAgain(RL.RelayPeer):
    """Before draft 27: only a session becoming Established ends a gap."""

    def dead_counts_again(self):
        return False


class NoRestart(RL.RelayPeer):
    """Before draft 27: a grant with the same set_no changes nothing."""

    def restart_on_same_grant(self):
        return False


class SecondOpen(RL.RelayPeer):
    """The new session counted as after a gap though the old one counts again."""

    def hub_session_established(self, hub_pid, had_counting_normal, req, now):
        return super().hub_session_established(hub_pid, False, req, now)


class TestRelay27(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.relay_draft_27()["rows"][0]["id"], "EN44")

    def test_no_open_on_counting_again(self):
        # the row's own: before draft 27 A sent none at all (the old session counts, so the new one is no gap)
        x = C.run(NoOpenOnCountingAgain)
        self.assertEqual(x["RELAY_OPENs (t, by, on which session)"], [])
        self.assertEqual(x["A's relayed path at the end"], "Probing")
        self.assertRaises(AssertionError, C.check, x)

    def test_no_restart(self):
        x = C.run(NoRestart)
        self.assertEqual(x["A's relayed path at the end"], "Probing")
        self.assertRaises(AssertionError, C.check, x)

    def test_second_open(self):
        x = C.run(SecondOpen)
        self.assertEqual([o[2] for o in x["RELAY_OPENs (t, by, on which session)"]], ["old", "new"])
        self.assertRaises(AssertionError, C.check, x)

    def test_en19(self):
        r = N.en19()
        self.assertEqual(r["A_path_in_probing"]["schedule started again at (s)"], [3.0])
        self.assertEqual(r["A_path_in_probing"]["state after the grant"], "Probing")
        old = RL.RelayPeer.restart_on_same_grant
        RL.RelayPeer.restart_on_same_grant = lambda self: False
        try:
            self.assertRaises(AssertionError, N.en19)
        finally:
            RL.RelayPeer.restart_on_same_grant = old


if __name__ == "__main__":
    unittest.main()
