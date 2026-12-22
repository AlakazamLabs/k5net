"""Control draft 67, §8.1: an unlisted or reserved code in a result is a refusal, not a malformed frame; the rest of the
frame is still held to its row; a carrier passes an unlisted code on unchanged."""

import os
import unittest

from k5pref.cplane import join as J, results as R, tier1
from k5pref.cplane.carriage import Carriage
from k5pref.cplane.state import Malformed

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
_W = []
EID, IID = bytes([0xE1]) * 32, bytes([0x31]) * 8


def world():
    if not _W:
        g = tier1.Gen(CASES)
        _W.append(J.World(g, g.run()))
    return _W[0]


def body(frame, code, rid=None):
    n = R.ROWS[frame][1]
    return (rid if rid is not None else (EID if n == 32 else IID[:n])) + bytes([code])


class TestDecode(unittest.TestCase):
    def test_what_the_hub_sends(self):
        """The reference's own INVITE_RESULT and J_REFUSED frames read back as listed codes."""
        W = world()
        hub = J.HubJoin(W)
        hub.invite(W.alpha, W.inv1 + W.join_psk)
        hub.invite_end(W.alpha, W.invite_id)
        hub.invite_end(W.alpha, W.invite_id)      # control draft 99: the issuer's repeat is answered 7 again
        hub.invite_end(W.charlie, W.invite_id)    # ... and another member's, 8
        self.assertEqual([R.decode("INVITE_RESULT", b).code for _to, f, b in hub.out if f == "INVITE_RESULT"], [0, 7, 7, 8])
        hub._refuse(4, "test")
        r = R.decode("J_REFUSED", hub.out[-1][2])
        self.assertEqual((r.code, r.listed, r.shown), (4, True, "not this invite"))

    def test_invite_signed_carries_the_invite_at_0_only(self):
        W = world()
        r = R.decode("INVITE_SIGNED", W.invite_id + b"\x00" + W.inv1)
        self.assertEqual((r.code, r.invite), (0, W.inv1))
        for bad in (W.invite_id + b"\x00", W.invite_id + b"\x00" + W.inv1[:-1],
                    W.invite_id + b"\x01" + W.inv1, W.invite_id + b"\x09" + W.inv1):    # any code but 0, with more bytes
            with self.assertRaises(Malformed):
                R.decode("INVITE_SIGNED", bad)

    def test_unlisted_and_reserved_codes(self):
        for frame, codes in (("SUBMIT_RESULT", (5, 6, 11, 255)), ("INVITE_RESULT", (9, 200)),
                             ("INVITE_SIGNED", (7, 255)), ("J_REFUSED", (0, 5, 255))):
            for c in codes:
                with self.subTest(frame=frame, code=c):
                    r = R.decode(frame, body(frame, c))
                    self.assertEqual((r.code, r.listed, r.shown), (c, False, "refused, code %d" % c))

    def test_rest_of_the_row(self):
        for frame in R.ROWS:
            good = body(frame, 250)
            for bad in (good[:-1], good + b"\x00"):
                with self.subTest(frame=frame, n=len(bad)), self.assertRaises(Malformed):
                    R.decode(frame, bad)


class TestAsker(unittest.TestCase):
    def test_unlisted_code_ends_the_wait(self):
        for frame in R.ROWS:
            with self.subTest(frame):
                a = R.Asker()
                b = body(frame, 0xF0)
                a.ask(frame, b[:-1])
                self.assertEqual(a.receive(frame, b), "refused, code 240")
                self.assertEqual(a.waiting, {})
                self.assertEqual(a.counted, {"refused, code 240": 1})

    def test_malformed_dropped_still_waiting(self):
        a = R.Asker()
        a.ask("SUBMIT_RESULT", EID)
        self.assertIsNone(a.receive("SUBMIT_RESULT", body("SUBMIT_RESULT", 0) + b"\x00"))
        self.assertEqual(a.counted, {"malformed SUBMIT_RESULT": 1})
        self.assertIn(("SUBMIT_RESULT", EID), a.waiting)
        self.assertEqual(a.receive("SUBMIT_RESULT", body("SUBMIT_RESULT", 9)), "a re-root is on hold")

    def test_listed_code(self):
        a = R.Asker()
        a.ask("INVITE_RESULT", IID)
        self.assertEqual(a.receive("INVITE_RESULT", body("INVITE_RESULT", 7)), "ended by its issuer")
        self.assertEqual(a.counted, {})


class TestCarrier(unittest.TestCase):
    def test_unlisted_code_passed_on_unchanged(self):
        h = Carriage("hub", True, signer_machine="S")
        h.sessions = {"S", "m1"}
        for frame, rid in (("SUBMIT_RESULT", EID), ("INVITE_SIGNED", IID)):
            with self.subTest(frame):
                h.request(rid, "m1", 0)
                b = body(frame, 0xEE, rid)
                self.assertEqual(h.pass_on(frame, b, "S", 1), [("m1", b)])

    def test_malformed_dropped_pairs_stay(self):
        h = Carriage("hub", True, signer_machine="S")
        h.sessions = {"S", "m1"}
        h.request(IID, "m1", 0)
        self.assertEqual(h.pass_on("INVITE_SIGNED", IID + b"\x03" + bytes(5), "S", 1), [])
        self.assertEqual(h.counted["a malformed result"], 1)
        self.assertEqual(h.pass_on("INVITE_SIGNED", IID + b"\x03", "S", 2), [("m1", IID + b"\x03")])


class TestMutant(unittest.TestCase):
    def test_unknown_code_as_malformed_fails(self):
        """Mutant (before draft 67): an unlisted or reserved code dropped as malformed. The decoder's test raises, the asker
        and carrier tests fail (the asker is left waiting; the carrier passes nothing on)."""
        orig = R.decode

        def strict(frame, b):
            r = orig(frame, b)
            if not r.listed:
                raise Malformed("unlisted code")
            return r
        R.decode = strict
        try:
            for t in (TestDecode("test_unlisted_and_reserved_codes").test_unlisted_and_reserved_codes,
                      TestAsker("test_unlisted_code_ends_the_wait").test_unlisted_code_ends_the_wait,
                      TestCarrier("test_unlisted_code_passed_on_unchanged").test_unlisted_code_passed_on_unchanged):
                with self.assertRaises((AssertionError, Malformed), msg=t.__name__):
                    t()
        finally:
            R.decode = orig


if __name__ == "__main__":
    unittest.main()
