"""INTEROP.md §5 and §6: the driver's comparison, on hand-made transcripts and on live runs of the reference's peer and its
mutants against the committed oracle (interop/oracle)."""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from interop import checks, driver as D       # noqa: E402

ORACLE = os.path.join(ROOT, "interop", "oracle")


def tr(*lines, peer="A"):
    return {"transcript": [[peer, 0, l] for l in lines]}


SENT = "SENT t=0 to=198.18.0.2:40000 bytes=0102"
EV = "EVENT t=0 hs-start index=0a0b0c0d why=hand"
END = "END t=0 next=1000"


class TestCompare(unittest.TestCase):
    def test_equal(self):
        self.assertIsNone(D.compare(tr("NEED bk 32", SENT, EV, END), tr("NEED bk 32", SENT, EV, END)))

    def test_sent_and_event_are_separate_streams(self):
        """the authors' ruling 5: an event written before or after its datagram is no difference."""
        self.assertIsNone(D.compare(tr(SENT, EV, END), tr(EV, SENT, END)))

    def test_mutant_streams_interleaved(self):
        """The same pair compared line by line, as before the ruling, differs: the canonical order is what makes it equal."""
        a, b = tr(SENT, EV, END), tr(EV, SENT, END)
        self.assertNotEqual([l for _p, _t, l in a["transcript"]], [l for _p, _t, l in b["transcript"]])

    def test_two_sents_in_another_order_differ(self):
        s2 = "SENT t=0 to=198.18.0.2:40000 bytes=0103"
        d = D.compare(tr(SENT, s2, END), tr(s2, SENT, END))
        self.assertEqual(d["kind"], "bytes")

    def test_need_order(self):
        d = D.compare(tr("NEED bk 32", "NEED rk 32", END), tr("NEED rk 32", "NEED bk 32", END))
        self.assertEqual(d["kind"], "need")

    def test_need_stream_is_per_turn(self):
        """A NEED a peer writes while it works, before the RECV line it belongs to, is still in its turn's stream."""
        recv = "RECV t=0 from=192.0.2.1:51820 bytes=01 verdict=delivered"
        self.assertIsNone(D.compare(tr("NEED e_r 32", recv, END), tr(recv, "NEED e_r 32", END)))

    def test_need_in_another_turn_differs(self):
        d = D.compare(tr("NEED e_r 32", END, END), tr(END, "NEED e_r 32", END))
        self.assertIsNotNone(d)

    def test_held_is_a_set(self):
        self.assertIsNone(D.compare(tr("HELD session 0a0b0c0d send0:ls0 recv0:ls1"),
                                    tr("HELD session 0a0b0c0d recv0:ls1 send0:ls0")))
        self.assertEqual(D.compare(tr("HELD session 0a0b0c0d send0:ls0 recv0:ls1"),
                                   tr("HELD session 0a0b0c0d send0:ls0 recv0:ls0 recv0:ls1"))["kind"], "held")

    def test_verdict_and_step(self):
        a = "RECV t=0 from=x bytes=06 verdict=delivered"
        self.assertEqual(D.compare(tr(a), tr("RECV t=0 from=x bytes=06 verdict=dropped step=6/tag"))["kind"], "verdict")
        self.assertEqual(D.compare(tr("RECV t=0 from=x bytes=06 verdict=dropped step=6/tag"),
                                   tr("RECV t=0 from=x bytes=06 verdict=dropped step=6/replay"))["kind"], "step")

    def test_other_event_kinds_are_not_compared(self):
        self.assertIsNone(D.compare(tr(SENT, END), tr(SENT, "EVENT t=0 not-sent ctype=13 step=4.9/ctype", END)))

    def test_missing_and_extra(self):
        self.assertEqual(D.compare(tr(SENT, END), tr(END))["kind"], "missing")
        self.assertEqual(D.compare(tr(END), tr(SENT, END))["kind"], "extra")
        self.assertEqual(D.compare(tr(END), tr(END, END))["kind"], "extra")


def live(sid, suite, a=D.REF, b=D.REF):
    sc = D.load_scenario(sid)
    res = D.Run(sc, suite, a, b).go()
    with open(os.path.join(ORACLE, "%s-suite%d.json" % (sid, suite))) as f:
        oracle = json.load(f)
    return sc, res, D.compare(oracle, res)


class TestLive(unittest.TestCase):
    """The reference's peer against the committed oracle, and three mutants of it as B: each is caught, with its kind."""

    def test_s1_equal_and_checked(self):
        sc, res, diff = live("S1", 2)
        self.assertIsNone(diff)
        self.assertEqual(checks.check(sc, 2, res), [])

    def test_mutant_no_jitter(self):
        """A draws the jitter byte when its first handshake completes restricted (§9.1); the mutant A does not."""
        _sc, _res, diff = live("S1", 2, a=D.REF + " --mutant no-jitter")
        self.assertEqual((diff["peer"], diff["kind"]), ("A", "need"))

    def test_mutant_old_verdict(self):
        _sc, _res, diff = live("S1", 2, b=D.REF + " --mutant old-verdict")
        self.assertEqual((diff["peer"], diff["kind"]), ("B", "verdict"))

    def test_mutant_flipped_conf(self):
        """A, the initiator, sends the CONF; the mutant A flips its last byte."""
        sc, res, diff = live("S1", 2, a=D.REF + " --mutant flip-conf")
        self.assertEqual((diff["peer"], diff["kind"]), ("A", "bytes"))
        self.assertTrue(checks.check(sc, 2, res))     # and the vector check fails too
        # B refuses the flipped CONF, so A ends waiting for the ACK: its HELD lists the session under the handshake's
        # scope (INTEROP.md §3.8, from the CONF to the ACK), and no HELD session line
        held = [l for p, _t, l in res["transcript"] if p == "A" and l.startswith("HELD ")]
        hs = [l for l in held if l.startswith("HELD handshake 0a0b0c0d ")]
        self.assertEqual(len(hs), 1, held)
        self.assertIn("send0:ls0", hs[0].split(" "))
        self.assertFalse([l for l in held if l.startswith("HELD session")], held)


if __name__ == "__main__":
    unittest.main()
