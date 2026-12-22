"""Control draft 75, §5.1 L337: the signer's GET_HELD after a start goes to each hub on its first session with that hub, and
again on a new session only while that hub's answer has not come whole (noderecs3.NodeSigner.held_ask). The rule by
itself, the records that use it as committed, and mutations of draft 74's text and of the opposite reading."""

import json
import os
import unittest

from k5pref.cplane import noderecs3 as N3, noderecs5 as N5

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def started():
    W, chain, st, _p = N3.world(gen())
    S = N3.new_signer(W, chain, st, 1000, [])
    S.start(False)
    return chain, S


class TestHeldAsk(unittest.TestCase):
    def test_first_session_before_or_after_the_catch_up(self):
        """A hub first reached after the catch-up is asked."""
        chain, S = started()
        self.assertTrue(S.held_ask("hub"))
        S.on_head("hub", chain[-1][1], chain[-1][0])
        S.on_held_end("hub")
        self.assertTrue(S.caught_up)
        self.assertTrue(S.held_ask("h2"))

    def test_asked_again_while_not_whole(self):
        """A session that ends before the answer is whole: the next session with that hub is asked again."""
        _chain, S = started()
        self.assertTrue(S.held_ask("hub"))          # the first session; it ends with no HELD_END
        self.assertTrue(S.held_ask("hub"))          # the next session: asked again

    def test_not_asked_after_a_whole_answer(self):
        _chain, S = started()
        self.assertTrue(S.held_ask("hub"))
        S.on_held_end("hub")
        self.assertFalse(S.held_ask("hub"))         # any later session: not asked for this

    def test_a_new_start_asks_again(self):
        _chain, S = started()
        S.held_ask("hub")
        S.on_held_end("hub")
        S.start(False)
        self.assertTrue(S.held_ask("hub"))

    def test_records(self):
        g = gen()
        for name, fn in (("node-signer-restart", N3.node_signer_restart), ("node-signer-time", N3.node_signer_time),
                         ("node-signer-window", N5.node_signer_window)):
            with self.subTest(name), open(os.path.join(NODE, name + ".json")) as f:
                self.assertEqual(json.load(f), json.loads(json.dumps(fn(g))))


class TestRestartSeconds(unittest.TestCase):
    """node-signer-restart: what is sent in a second is delivered in that second; the HEADs of second 65 (L217: 60 s after
    each side's last send, at 5) and the heartbeat of second 68 (L335: 60 s after 1300, signed at 8) are two batches."""

    def test_a_run_between_seconds(self):
        r = N3.node_signer_restart(gen())                    # N3.sec_check runs inside
        log = r["log"]
        # by content, not frame number (job 86's TIME resends, §8, added frames before these): the hub's HEAD of second 65
        # and the heartbeat of second 68
        head = [l for l in log if l.startswith("> SEND ") and l.endswith(" hub S HEAD epoch=3 head=real")][-1]
        fid = head.split()[2]
        i_head = log.index("DELIVER %s" % fid)
        self.assertLess(log.index(head), log.index("RUN", i_head - 6))
        hb = next(l for l in log if l.startswith("> SEND ") and l.endswith(" S h2 HEARTBEAT issued=1360"))
        self.assertLess(i_head, log.index(hb))

    def test_one_run_per_ticks_fails(self):
        """Mutant (the record before job 43): one RUN after a whole TICKS run."""
        N3.RUN_EACH_SECOND = False
        try:
            with self.assertRaises(AssertionError):
                N3.node_signer_restart(gen())
        finally:
            N3.RUN_EACH_SECOND = True


class TestMutants(unittest.TestCase):
    def _fails(self, new, *rows):
        old = N3.NodeSigner.held_ask
        N3.NodeSigner.held_ask = new
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            N3.NodeSigner.held_ask = old

    def test_never_asked_again_after_the_first_session(self):
        """Mutant (draft 74's text): asked once, on the first session with the hub after the start."""
        def once(self, hub):
            if hub in self.held_asked:
                return False
            self.held_asked.add(hub)
            return True
        self._fails(once, TestHeldAsk("test_asked_again_while_not_whole").test_asked_again_while_not_whole)

    def test_asked_at_every_new_session(self):
        """Mutant: asked at every new session with a hub, whole or not."""
        self._fails(lambda self, hub: True,
                    TestHeldAsk("test_not_asked_after_a_whole_answer").test_not_asked_after_a_whole_answer,
                    lambda: N5.node_signer_window(gen()))


if __name__ == "__main__":
    unittest.main()
