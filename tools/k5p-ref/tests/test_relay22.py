"""Relay draft 22: EN41 (a peer whose own relayed lease is out asks for nothing), with mutations."""

import unittest

from k5pref import relay as RL, relay22 as R


class TestEN41(unittest.TestCase):
    def test_record(self):
        R.en41()

    def test_no_gap_open_while_not_yes(self):
        """A want recorded while yes; the lease goes out: a session after a gap opens nothing for that pair (by any case)."""
        st = {"a": "yes"}
        hub, other = b"\x41" * 16, b"\xb1" * 16
        p = RL.RelayPeer(bytes(16), admit_relayed=lambda o: st["a"])
        p.add_hub(hub, ("198.18.0.10", 5000))
        self.assertIsNotNone(p.want(hub, other, 1, 7, 1.0))
        st["a"] = "control-only"
        self.assertEqual(p.hub_session_established(hub, False, 7, 2.0), [])
        st["a"] = "yes"
        self.assertEqual(len(p.hub_session_established(hub, False, 7, 3.0)), 1)

    def test_lease_unarmed_is_not_yes(self):
        """'After a start' (no relayed lease until a heartbeat): admit on a relayed path is control-only: no want."""
        p = RL.RelayPeer(bytes(16))
        p.add_hub(b"\x41" * 16, ("198.18.0.10", 5000))
        p.lease_armed = False
        self.assertIsNone(p.want(b"\x41" * 16, b"\xb1" * 16, 1, 7, 1.0))


class TestMutants(unittest.TestCase):
    def rule(self, value, case):
        RL.WANT_RULE = value
        try:
            with self.assertRaises(AssertionError):
                R.check(case, R.run(case))
        finally:
            RL.WANT_RULE = "yes"

    def test_draft_21_rule_only(self):
        """Only a 'no' admit stops a want: with the lease out A opens at its need (draft 14's open, grant, close, mark)."""
        for c in "abc":
            self.rule("no", c)

    def test_no_rule(self):
        for c in "abc":
            self.rule(None, c)


if __name__ == "__main__":
    unittest.main()
