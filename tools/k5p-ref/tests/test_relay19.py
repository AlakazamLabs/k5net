"""Relay draft 19: EN39 (a new set that repeats both ids of a lane; the old lane is the one of the same number), with
mutations."""

import unittest

from k5pref import relay as RL, relay19 as R


def fails(test, attr, new, fn):
    old = RL.RelayPeer.__dict__[attr]
    setattr(RL.RelayPeer, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(RL.RelayPeer, attr, old)


class TestEN39(unittest.TestCase):
    def test_record(self):
        R.en39()


class TestMutants(unittest.TestCase):
    def test_ids_another_lane_had(self):
        """A lane kept when its ids are any old lane's (the reading draft 19 rules out): (c) fails."""
        fails(self, "lane_kept", lambda self, held, g, lane: held is not None and lane < held["lanes"]
              and g["ids"][lane] in held["ids"], lambda: R.check_c(R.run("c")))

    def test_never_kept(self):
        """Draft 17's rule: every lane of a new set a new path: (a) fails."""
        fails(self, "lane_kept", lambda self, held, g, lane: False, lambda: R.check_a(R.run("a")))

    def test_kept_on_send_id_alone(self):
        fails(self, "lane_kept", lambda self, held, g, lane: held is not None and lane < held["lanes"]
              and held["ids"][lane][0] == g["ids"][lane][0], lambda: R.check_b(R.run("b")))

    def test_close_with_any_set_no(self):
        """A RELAY_CLOSE taken whatever set_no it carries: (a)'s first close erases the set."""
        orig = RL.RelayPeer.__dict__["on_close"]

        def any_close(self, from_pid, body, now):
            held = self.sets.get((from_pid, body[:16]))
            if held is not None:
                body = body[:16] + held["set_no"]
            return orig(self, from_pid, body, now)
        fails(self, "on_close", any_close, lambda: R.check_a(R.run("a")))

    def test_mark_kept_with_the_name(self):
        """CQ-R19-1's reading 1: the mark stays with the name when its path is removed: EN39 (c) and EN38 (a) fail."""
        from k5pref import relay18
        RL.FORGET_MARK = False
        try:
            with self.assertRaises(AssertionError):
                R.check_c(R.run("c"))
            with self.assertRaises(AssertionError):
                relay18.en38()
        finally:
            RL.FORGET_MARK = True

    def test_cookie_forgotten_with_the_path(self):
        """CQ-R19-1's reading 2: the cookie goes with the path too: EN39 (c) fails."""
        orig = RL.RelayPeer.__dict__["_path_gone"]

        def gone(self, k, now):
            p = self.path_of.get(k)
            if p is not None and self.k5p is not None:
                self.k5p.cookies.pop((p[1], 0), None)
            return orig(self, k, now)
        fails(self, "_path_gone", gone, lambda: R.check_c(R.run("c")))

    def test_small_grant_sets_the_mark(self):
        """§3 (L148): a new path whose grant's size is below 1400 has the mark for its send name."""
        from k5pref import relayvec as X
        from k5pref.clock import Sim
        I, Rr, hub, hub_addr, pa, pb = X._world()
        X._open(I, Rr, hub, pa, pb, 1)
        key = (X.HUB, Rr.peer_id)
        A = Sim().A
        pa.k5p = A
        held = pa.sets[key]
        g = RL.f_grant(0, Rr.peer_id, 1, 1300, R.next_set_no(held["set_no"]), [R.granted_ids()[:2]])
        pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g, 2.0)
        self.assertTrue(A.is_small((pa.path_of[key + (0,)][1], 0), 2.0))


if __name__ == "__main__":
    unittest.main()
