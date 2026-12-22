"""Relay draft 18 (EN37: a machine that is itself suspended sends no RELAY_CLOSE; EN38: a new set that repeats one id of a
lane), with mutations."""

import unittest

from k5pref import relay as RL, relay18 as R
from k5pref.wire import Drop, rep


def fails(test, cls, attr, new, fn):
    old = cls.__dict__[attr]
    setattr(cls, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(cls, attr, old)


class TestRecords(unittest.TestCase):
    def test_all(self):
        R.en37()
        R.en38()

    def test_behind_the_door_nothing_is_taken_or_sent(self):
        p = RL.RelayPeer(rep(0xA1, 16))
        p.add_hub(rep(0x41, 16), ("198.18.0.10", 5000))
        p.own_notice_in_force(1.0)
        for ct in (RL.RELAY_GRANT, RL.RELAY_CLOSE, RL.RELAY_SIZE, RL.RELAY_REFUSE):
            with self.assertRaises(Drop):
                p.on_frame(rep(0x41, 16), "normal", ct, bytes(64), 2.0)
        self.assertEqual(sum(v for k, v in p.drops.items() if "behind the door" in k), 4)
        self.assertIsNone(p.want(rep(0x41, 16), rep(0xB1, 16), 1, 7, 2.0))
        self.assertEqual(p.hub_session_established(rep(0x41, 16), False, 7, 2.0), [])
        p.own_notice_ended(3.0)
        self.assertIsNotNone(p.want(rep(0x41, 16), rep(0xB1, 16), 1, 7, 3.0))


class TestMutants(unittest.TestCase):
    def test_draft_17_close_when_its_own_notice_is_in_force(self):
        """Before draft 18: its own admit for B stops being yes, so it closes the set (§7's general case)."""
        fails(self, RL.RelayPeer, "own_notice_in_force", lambda self, now: [], R.en37)

    def test_no_door_for_frames(self):
        """A grant reaching a machine behind the door is judged as any grant: closed (A's admit for B is no)."""
        fails(self, RL.RelayPeer, "door", lambda self, ctype: None, R.en37)

    def test_the_door_without_erasing(self):
        orig = RL.RelayPeer.own_notice_in_force

        def keep_sets(self, now):
            held, paths = dict(self.sets), dict(self.paths)
            out = orig(self, now)
            self.sets, self.paths = held, paths
            return out
        fails(self, RL.RelayPeer, "own_notice_in_force", keep_sets, R.en37)

    def test_a_lane_kept_on_its_send_id_alone(self):
        """The implementation draft 18 names: the path kept, with the name it receives under, when the send_id is the same."""
        fails(self, RL.RelayPeer, "lane_kept",
              lambda self, held, g, lane: held is not None and lane < held["lanes"] and held["ids"][lane][0] == g["ids"][lane][0],
              R.en38)

    def test_a_lane_kept_on_either_id(self):
        fails(self, RL.RelayPeer, "lane_kept",
              lambda self, held, g, lane: held is not None and lane < held["lanes"]
              and (held["ids"][lane][0] == g["ids"][lane][0] or held["ids"][lane][1] == g["ids"][lane][1]),
              R.en38)

    def test_lanes_never_kept_is_the_rule_for_these_rows(self):
        """Both rows change one id; a machine that never keeps a lane passes them (an honest hub repeats neither id):
        this mutation must NOT fail, and the both-ids case is checked by hand."""
        old = RL.RelayPeer.__dict__["lane_kept"]
        RL.RelayPeer.lane_kept = lambda self, held, g, lane: False
        try:
            R.en38()
        finally:
            RL.RelayPeer.lane_kept = old
        p = RL.RelayPeer(rep(0xA1, 16))
        held = dict(lanes=1, ids=[(rep(0x42, 8), rep(0x43, 8))])
        self.assertTrue(p.lane_kept(held, dict(ids=[(rep(0x42, 8), rep(0x43, 8))]), 0))
        self.assertFalse(p.lane_kept(held, dict(ids=[(rep(0x42, 8), rep(0x63, 8))]), 0))
        self.assertFalse(p.lane_kept(None, dict(ids=[(rep(0x42, 8), rep(0x43, 8))]), 0))


if __name__ == "__main__":
    unittest.main()
