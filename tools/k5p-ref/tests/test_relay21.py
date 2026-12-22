"""Relay draft 21: EN37 (c) (a suspended machine's mark and its opens), with mutations."""

import unittest

from k5pref import relay as RL, relay21 as R


class TestEN37c(unittest.TestCase):
    def test_record(self):
        R.en37c()

    def test_no_want_while_admit_is_no(self):
        p = RL.RelayPeer(bytes(16), admit_relayed=lambda o: "no")
        p.add_hub(b"\x41" * 16, ("198.18.0.10", 5000))
        self.assertIsNone(p.want(b"\x41" * 16, b"\xb1" * 16, 1, 7, 1.0))
        self.assertEqual(getattr(p, "wanted", {}), {})
        self.assertEqual(p.hub_session_established(b"\x41" * 16, False, 7, 2.0), [])


class TestMutants(unittest.TestCase):
    def fails(self, fn):
        with self.assertRaises(AssertionError):
            R.check(R.run())

    def test_need_kept_behind_the_door(self):
        """CQ-R21-1's reading 2: the need stands, so A opens on the session of 30 s and again at 40 s by the mark."""
        RL.WANT_RULE = None
        try:
            self.fails(None)
        finally:
            RL.WANT_RULE = "yes"

    def test_mark_kept_at_the_notice(self):
        """The mark survives the notice: the lease's return at 40 s opens."""
        orig = RL.RelayPeer.__dict__["own_notice_in_force"]

        def keep(self, now):
            marks = set(self.marks)
            out = orig(self, now)
            self.marks = marks
            return out
        RL.RelayPeer.own_notice_in_force = keep
        try:
            self.fails(None)
        finally:
            RL.RelayPeer.own_notice_in_force = orig

    def test_no_door(self):
        """Opens behind the door (and no admit rule): A opens from 6 s."""
        RL.WANT_RULE = None
        orig = RL.RelayPeer.__dict__["want"]

        def want(self, hub_pid, other, lanes, req, now=None):
            door, self.behind_door = self.behind_door, False
            try:
                return orig(self, hub_pid, other, lanes, req, now)
            finally:
                self.behind_door = door
        RL.RelayPeer.want = want
        try:
            self.fails(None)
        finally:
            RL.RelayPeer.want = orig
            RL.WANT_RULE = "yes"


if __name__ == "__main__":
    unittest.main()
