"""Control draft 129, row CN187: hubs hold sessions with each other; with mutations, each of which the record's checks
must refuse."""

import unittest

from k5pref.cplane import cn187 as C


def no_hub_to_hub(x, y):
    """Each hub waits for the other to begin (the reading draft 129 rules out)."""
    return x not in C.HUBS and y in C.HUBS


def hub_to_member(x, y):
    return y != x


def lower_hub_only(x, y):
    """Only one of the two hubs begins (a tie-break by name): no crossing."""
    if x in C.HUBS:
        return y in C.HUBS and x < y
    return y in C.HUBS


class TestRecord(unittest.TestCase):
    def test_record(self):
        C.cn187()

    def test_without_hub_sessions(self):
        # the row's last sentence: neither hub asks, RH stays held at both, M applies it
        b = C.run("b", starts_fn=no_hub_to_hub)
        self.assertRaises(AssertionError, C.check_b, b, False)
        end = b["at the end (applied, held)"]
        self.assertEqual(end["ha"], [None, [C.RH]])
        self.assertEqual(end["hb"], [None, [C.RH]])
        self.assertEqual(end["M"], [C.RH, []])
        self.assertFalse([f for f in C.sent(b, "ASK") if f[1] in C.HUBS])
        # the veto reaches hb only by M, which passes it on
        bv = C.run("b", veto=True, starts_fn=no_hub_to_hub)
        self.assertEqual([f[1] for f in C.sent(bv, "VETO", to="hb")], ["M"])


class TestMutants(unittest.TestCase):
    def test_hub_starts_toward_member(self):
        self.assertRaises(AssertionError, C.check_a, C.run("a", starts_fn=hub_to_member))

    def test_one_hub_begins(self):
        self.assertRaises(AssertionError, C.check_a, C.run("a", starts_fn=lower_hub_only))

    def test_frames_on_the_oldest_session(self):
        real = C.World.carrier
        C.World.carrier = lambda self, x, y: (self.held(x, y) or [None])[0]
        try:
            self.assertRaises(AssertionError, C.check_c, C.run("c"))
        finally:
            C.World.carrier = real

    def test_veto_not_passed_on(self):
        real = C.World.on_veto
        C.World.on_veto = lambda self, x, key: self.m[x].on_veto(key, C.BASE)
        try:
            self.assertRaises(AssertionError, C.check_b, C.run("b", veto=True), True)
        finally:
            C.World.on_veto = real

    def test_cut_hub_waits(self):
        # the hub that lost the session does not start again: ha's GET_HELD goes on a session hb has erased
        real = C.World.erase_all

        def erase(self, x, y):
            for s in self.held(x, y):
                s.gone.add(x)
        C.World.erase_all = erase
        try:
            self.assertRaises(AssertionError, C.check_c, C.run("c"))
        finally:
            C.World.erase_all = real


if __name__ == "__main__":
    unittest.main()
