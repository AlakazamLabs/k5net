"""K5P drafts 105 and 106 (§4.4, §4.5 step 4, §8.2, §8.4): a machine behind the peer on the roster takes no part in a
pair-key exchange in that session until it is level; at the initiator by the epoch its RESP showed, at the responder by
the biscuit's flags bit 3. N103, with mutations: O not gated; the test read against the epoch at Established rather than
now; a responder that reads the epoch kept for the peer alone (N103 (h))."""

import unittest

from k5pref import n103 as N, scenarios as SC


def case(c):
    sim, _did = N.run(c)
    N.check(c, N.facts(sim))


def fails(test, attr, *cases):
    old = getattr(SC, attr)
    setattr(SC, attr, not old)
    try:
        for c in cases:
            with test.assertRaises(AssertionError, msg="N103 (%s)" % c):
                case(c)
    finally:
        setattr(SC, attr, old)


class TestN103(unittest.TestCase):
    def test_record(self):
        N.n103()

    def test_each_case(self):
        for c in "abcdefgh":
            with self.subTest(c):
                case(c)


class TestMutants(unittest.TestCase):
    def test_o_not_gated(self):
        """O, behind, takes the PK1s it should drop: (d) and (f) fail."""
        fails(self, "BEHIND_O", "d", "f")

    def test_epoch_at_established(self):
        """The test read against this machine's epoch when the session was made: the session never opens."""
        fails(self, "BEHIND_NOW", "d", "e", "f", "g")

    def test_per_peer_only_responder(self):
        """A responder that reads the epoch kept for the peer alone shuts the session it answered level: (h) fails."""
        fails(self, "BEHIND_BY_BIT", "h")


if __name__ == "__main__":
    unittest.main()
