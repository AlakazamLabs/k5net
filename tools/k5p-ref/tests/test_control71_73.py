"""Control drafts 71 to 73 (reference job 41): §5.1 L337, when a restarted signer has caught up (draft 71); §5.2 L354, a
hub's TIME report names the newest heartbeat it holds; §4.1 L217, HEAD 60 seconds after one's own last send on a session
(draft 72); §5.1 L341, the 150-second window (draft 72); §6.1 L421, a hub's push, to every peer except back to a role-5
sender (draft 73). Each rule by itself, the records CN154 and CN155 as committed, and mutations of the old text."""

import json
import os
import unittest

from k5pref.cplane import noderecs2 as N2, noderecs3 as N3, noderecs5 as N5, signer as SG, entry as E
from k5pref.cplane import objects as O

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def started_signer():
    W, chain, st, _p = N3.world(gen())
    S = N3.new_signer(W, chain, st, 1000, [])
    S.start(False)
    return W, chain, st, S


class TestCaughtUp(unittest.TestCase):
    """L337 (draft 71): caught up when at least one hub has answered its HEAD and its GET_HELD whole."""

    def test_not_at_the_head(self):
        W, chain, _st, S = started_signer()
        S.on_head("hub", chain[-1][1], chain[-1][0])
        self.assertFalse(S.caught_up)
        self.assertEqual([k for k, _x in S.tick(["hub"])], [])           # nothing signed before the whole answer
        S.on_held_end("hub")
        self.assertTrue(S.caught_up)
        self.assertEqual([k for k, _x in S.tick(["hub"])], ["HEARTBEAT"])

    def test_one_hub_answers_both(self):
        """A HEAD from one hub and a whole answer from another are not one hub's answer."""
        W, chain, _st, S = started_signer()
        S.on_head("hub", chain[-1][1], chain[-1][0])
        S.on_held_end("h2")
        self.assertFalse(S.caught_up)
        S.on_head("h2", chain[-1][1], chain[-1][0])
        self.assertTrue(S.caught_up)


class TestTimeReport(unittest.TestCase):
    """L354: a hub reports the heartbeat with the highest issued it holds (it takes those it is sent, §6.2)."""

    def hub(self):
        W, chain, st, _S = started_signer()
        mk = lambda i: O.heartbeat(W.w.hybrids["signer_active"], W.network_id, st.signer_gen, i, chain[-1][1], chain[-1][0])
        h = N3.NodeHub("hub", [(n, W.entries[n][0]) for n in W.entries], mk(1000), 2000, W.network_id, st, W.g.state0)
        h.live = True
        return h, mk

    def test_names_the_newest(self):
        h, mk = self.hub()
        self.assertEqual(h.report()[2], 1000)
        self.assertTrue(h.take(mk(1061), "1061"))
        self.assertFalse(h.take(mk(1030), "1030"))                       # §6.2 step 4: not above its top
        hb, est, issued = h.report()
        self.assertEqual((issued, hb), (1061, mk(1061)))
        for _ in range(9):
            h.tick()
        self.assertEqual(h.report()[1], 2009)                              # §6.3 rule 1: est runs with its clock


class TestHeadClock(unittest.TestCase):
    """L217 (draft 72): each side again 60 s after its own last send on the session."""

    def test_own_send(self):
        c = N3.HeadClock()
        c.sent("S", "hub", 0)
        c.sent("hub", "S", 0)
        c.sent("S", "hub", 30)                                             # an extra HEAD of S's (§8.2's Synced HEAD)
        c.received("S", "hub", 30)
        self.assertEqual(c.due(60), [("hub", "S")])
        self.assertEqual(c.due(89), [("hub", "S")])
        self.assertEqual(c.due(90), [("S", "hub"), ("hub", "S")])

    def test_sessions_twenty_seconds_apart(self):
        r = N5.node_signer_window(gen())
        self.assertEqual(r["(b) the period of HEAD"]["HEAD sent at (seconds of the record)"]["S to h2"], [20, 80, 140])


class TestWindow(unittest.TestCase):
    """L341 (draft 72): a HEAD from a hub in the last 150 seconds."""

    def code(self, ago):
        W, chain, st, _S = started_signer()
        S = N3.new_signer(W, chain, st, 1000, [])
        N3.running(S)
        S.last_head_at = S.time - ago
        p0_se, p0_st = W.entries[W.p0]
        b1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        n = len(S.codes)
        S.submit("b1", E.SignedEntry.decode(b1.encode()), "net")
        return S.codes[-1][1] if len(S.codes) > n else 0

    def test_150_and_151(self):
        self.assertEqual((self.code(150), self.code(151)), (0, 8))


class TestPush(unittest.TestCase):
    """L421 (draft 73): to every peer, the one it came from too, except back to a member of role 5 it came from."""

    def test_rule(self):
        role = {"M": 2, "P": 2, "S": 5}.get
        self.assertEqual(N2.hub_push_targets(["M", "P", "S"], "M", role), ["M", "P", "S"])
        self.assertEqual(N2.hub_push_targets(["M", "P", "S"], "S", role), ["M", "P"])

    def test_echo_re_arms(self):
        r = N5.node_hub_push(gen())
        self.assertIn("> REARM M h1000", r["log"])
        self.assertTrue(r["at the end"]["M"]["re-armed since its start"])


class TestRecords(unittest.TestCase):
    def test_committed(self):
        for name, fn in (("node-hub-push", N5.node_hub_push), ("node-signer-window", N5.node_signer_window)):
            with self.subTest(name), open(os.path.join(NODE, name + ".json")) as f:
                self.assertEqual(json.load(f), json.loads(json.dumps(fn(gen()))))


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, *rows):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            setattr(obj, attr, old)

    def test_caught_up_at_the_head(self):
        """Mutant (draft 70's L337 as the reference read it): caught up when a hub has answered its HEAD."""
        def at_head(self):
            if not self.caught_up and self.answered and not self.pending:
                self.caught_up = True
                self.emit("CAUGHTUP")
        self._fails(N3.NodeSigner, "_check_caught_up", at_head,
                    TestCaughtUp("test_not_at_the_head").test_not_at_the_head, lambda: N3.node_signer_time(gen()))

    def test_report_fixed_at_the_first(self):
        """Mutant: a hub's TIME report fixed at the heartbeat it held first."""
        orig_init = N3.NodeHub.__init__

        def init(self, *a, **k):
            orig_init(self, *a, **k)
            self.first = self.tm.held_hb, None

        def fixed(self):
            hb = self.first[0]
            return hb, self.tm.est, int.from_bytes(hb[N3.HB_ISSUED_AT:N3.HB_ISSUED_AT + 8], "little")
        N3.NodeHub.__init__ = init
        try:
            self._fails(N3.NodeHub, "report", fixed, TestTimeReport("test_names_the_newest").test_names_the_newest,
                        lambda: N3.node_signer_time(gen()))
        finally:
            N3.NodeHub.__init__ = orig_init

    def test_head_on_clock_marks(self):
        """Mutant (the first implementation's, draft 71): HEAD at multiples of 60 of the clock."""
        self._fails(N3.HeadClock, "due", lambda self, now: sorted(self.last) if now and now % 60 == 0 else [],
                    TestHeadClock("test_own_send").test_own_send, lambda: N5.node_signer_window(gen()))

    def test_head_counted_from_the_received_one(self):
        """Mutant: each side's 60 s counted from the HEAD it received."""
        def from_received(self, frm, to, now):
            self.last[(to, frm)] = now
        self._fails(N3.HeadClock, "received", from_received, TestHeadClock("test_own_send").test_own_send)

    def test_window_of_60(self):
        """Mutant (draft 71's L341): a window of 60 seconds."""
        self._fails(SG, "FRESH_HEAD", 60, TestWindow("test_150_and_151").test_150_and_151,
                    lambda: N5.node_signer_window(gen()))

    def test_no_echo_to_anyone(self):
        """Mutant (draft 72's L421): no push back to the sender. It fails the re-arm (CN154) and node-hub-heartbeat."""
        self._fails(N2, "hub_push_targets", lambda peers, sender, role_of: sorted(p for p in peers if p != sender),
                    TestPush("test_echo_re_arms").test_echo_re_arms, lambda: N2.node_hub_heartbeat(gen()))

    def test_echo_to_role_5_too(self):
        """Mutant (before draft 73): a push back to a role-5 sender too."""
        self._fails(N2, "hub_push_targets", lambda peers, sender, role_of: sorted(peers),
                    TestPush("test_rule").test_rule, lambda: N5.node_hub_push(gen()))


if __name__ == "__main__":
    unittest.main()
