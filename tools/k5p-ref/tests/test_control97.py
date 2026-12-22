"""Control drafts 96 and 97: §8's table of resends, row by row, each changed row with a mutation; and CN166's record."""

import os
import tempfile
import unittest

from k5pref.cplane import cn166 as C, join as JN, joinfetch as JF, joinwait as JW, machine as MC, noderecs3 as N3
from k5pref.cplane import results as R

_W = []


def world():
    if not _W:
        from k5pref.cplane.tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        g = Gen(os.path.join(here, "cases", "control"))
        W = JN.World(g, g.run())
        _W.append((W, JN.honest_run(W)[4]))
    return _W[0]


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestCN166(unittest.TestCase):
    def test_the_file(self):
        W, comp = world()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            C.main(d, W, comp)
            with open(os.path.join(d, "node-resends.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-resends.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestJReveal(unittest.TestCase):
    """J_REVEAL (§9.2 step 4): §8's 1, 2 and 4 s, unless a J_DONE or J_REFUSED has come; the CLI acts on the first."""

    def test_never_resent(self):
        W, _c = world()
        fails(self, [(JW.JoinWait, "reveal_resends", lambda self, until, inclusive=False: None)], lambda: C.part_a(W))
        fails(self, [(JW.JoinWait, "reveal_resends", lambda self, until, inclusive=False: None)], JW.cn163)

    def test_resent_after_j_done(self):
        W, _c = world()

        def done(self, t):
            self.emit(t, "RECV joiner J_DONE")             # the state left as it was: the resends go on
        fails(self, [(JW.JoinWait, "done", done)], lambda: C.part_a(W))

    def test_the_cli_acts_on_every_join_reveal(self):
        W, _c = world()
        orig = JN.CLI.join_reveal

        def every(self, body):
            self.revealed = {}
            return orig(self, body)
        fails(self, [(JN.CLI, "join_reveal", every)], lambda: C.part_a(W))

    def test_a_repeated_join_waiting_not_answered(self):
        """L536: the CLI answers a repeated JOIN_WAITING with the same JOIN_NONCE (it used to answer nothing)."""
        W, _c = world()
        orig = JN.CLI.join_waiting

        def silent(self, body):
            if body[:8] in self.waiting:
                return None, "the same JOIN_WAITING again: not answered again"
            return orig(self, body)
        fails(self, [(JN.CLI, "join_waiting", silent)], lambda: C.part_a(W))


class TestTime(unittest.TestCase):
    def test_time_resent_inside_a_round(self):
        orig = N3.NodeSigner.tick

        def resends(self, sessions=()):
            out = orig(self, sessions)
            if self.round_at is not None and self.time - self.round_at in (1, 3, 7):
                out += [("TIME", h) for h in sorted(sessions) if h not in self.round_answers]
            return out
        fails(self, [(N3.NodeSigner, "tick", resends)], C.part_b)


class TestJoinerFetch(unittest.TestCase):
    def test_fetch_resent_at_1_2_4(self):
        """A joiner that also resends its fetch under §8 (1, 3 and 7 s after each ask)."""
        W, comp = world()
        orig_due, orig_tick = JF.JoinerNode.idle_due, JF.JoinerNode.tick

        def resend_times(self):
            if self.last_ask is None or self.finished or self.stopped:
                return []
            return [self.last_ask + d for d in (1000, 3000, 7000)
                    if self.last_ask + d > getattr(self, "_resent_upto", -1)]

        def due(self):
            ds = [d for d in [orig_due(self)] + resend_times(self) if d is not None]
            return min(ds) if ds else None

        def tick(self, now):
            r = [t for t in resend_times(self) if t <= now]
            if r:
                self._resent_upto = max(r)
                last = self.last_ask
                self.emit("RESEND joiner (§8)")
                self.ask()
                self.last_ask = last                      # the resends count from the first ask
                return
            return orig_tick(self, now)
        fails(self, [(JF.JoinerNode, "idle_due", due), (JF.JoinerNode, "tick", tick)], lambda: C.part_c(W, comp))


class TestSignerCatchUp(unittest.TestCase):
    """A catch-up's GET_ENTRIES (§8.2, a higher HEAD): §8's 1, 2 and 4 s while no entry extends the head."""

    def run_signer(self, answer_at=None):
        g = N3._gen()[0]
        W, chain, st, _p = N3.world(g)
        S = N3.new_signer(W, chain, st, 1000, [])
        N3.running(S)
        to = S.on_head("hub", S.head[0] + 1, bytes([0x5E]) * 32)
        sent = []
        for _ in range(20):
            if answer_at is not None and S.time == answer_at:
                S.catch_asks = {}                        # as an entry that extends the head does (on_entry)
            for kind, x in S.tick(["hub", "h2"]):
                if kind == "GET_ENTRIES":
                    sent.append((S.time - 1000, x))
        return to, sent

    def test_resends(self):
        to, sent = self.run_signer()
        self.assertEqual(to, ["hub", "h2"])
        self.assertEqual(sent, [(1, "h2"), (1, "hub"), (3, "h2"), (3, "hub"), (7, "h2"), (7, "hub")])

    def test_answered(self):
        _to, sent = self.run_signer(answer_at=1002)
        self.assertEqual(sent, [(1, "h2"), (1, "hub")])

    def test_mutant_never_resent(self):
        orig = N3.NodeSigner.resend_catch_asks
        N3.NodeSigner.resend_catch_asks = lambda self, sessions: []
        try:
            self.assertNotEqual(self.run_signer()[1], [(1, "h2"), (1, "hub"), (3, "h2"), (3, "hub"), (7, "h2"), (7, "hub")])
        finally:
            N3.NodeSigner.resend_catch_asks = orig


class TestKeptNotice(unittest.TestCase):
    """§7: the re-root of a kept notice's epoch is asked once, on the notice's session; never again by a timer."""

    def run_machine(self):
        from k5pref.cplane import groupa78 as A, objects as O
        g, W, chain, st, pids, p0_se, p0_st = A.world()
        log = []
        m = A.machine(W, chain, st, pids, log)
        nk, _ = O.notice([W.w.tokens["tokA"]], W.network_id, bytes([0x21]) * 8, pids["bravo"], (1 << 40) + 31)
        m.give_notice(nk, "hub", "a notice stamped with a re-root not yet come")
        for _ in range(20):
            m.tick()
        return m

    def test_asked_once(self):
        m = self.run_machine()
        self.assertEqual([(s, e) for _t, s, e in m.notice_asks], [("hub", (1 << 40) + 31)])

    def test_mutant_not_asked(self):
        orig = MC.Machine.ask_notice_reroot
        MC.Machine.ask_notice_reroot = lambda self, n, session: None
        try:
            self.assertEqual(self.run_machine().notice_asks, [])
        finally:
            MC.Machine.ask_notice_reroot = orig

    def test_mutant_asked_again(self):
        orig = MC.Machine.tick

        def again(self):
            orig(self)
            for nid, (n, session, t) in list(self.kept.items()):
                if self.now - t in (1, 3, 7):
                    self.ask_notice_reroot(n, session)
        MC.Machine.tick = again
        try:
            self.assertNotEqual(len(self.run_machine().notice_asks), 1)
        finally:
            MC.Machine.tick = orig


class TestNamedReroot(unittest.TestCase):
    """Control draft 98 (§8's table, L521): a re-root a HEAD named is asked for at 0, 1 and 3 s; at 7 s it is counted as
    not given and nothing is sent."""

    def run_machine(self, give_at=None):
        from k5pref.cplane import cn165
        S = cn165.setup()
        m, _log = cn165.fresh(S, now=100)
        eid = cn165.eid(S["R"])
        m.ask_named("alpha", eid)
        while m.now < 112:
            m.tick()
            if give_at is not None and m.now == give_at:
                m.give_entry(S["R"].encode(), "R")
        return [t for t, _p, _e in m.named_sent], [t for t, _p, _e in m.not_given]

    def test_asks_and_not_given(self):
        self.assertEqual(self.run_machine(), ([100, 101, 103], [107]))

    def test_given(self):
        self.assertEqual(self.run_machine(give_at=102), ([100, 101], []))

    def test_mutant_a_fourth_ask_at_7_s(self):
        orig = MC.NAMED_RESENDS
        MC.NAMED_RESENDS = (1, 3, 7)
        try:
            self.assertNotEqual(self.run_machine(), ([100, 101, 103], [107]))
        finally:
            MC.NAMED_RESENDS = orig

    def test_mutant_never_counted_not_given(self):
        orig = MC.NAMED_GIVE_UP
        MC.NAMED_GIVE_UP = 10 ** 9
        try:
            self.assertNotEqual(self.run_machine(), ([100, 101, 103], [107]))
        finally:
            MC.NAMED_GIVE_UP = orig


class TestInviteRepeat(unittest.TestCase):
    """INVITE: a hub holding the invite answers a repeat with 5; the issuer's tool takes that as held."""

    def test_the_hub_answers_5(self):
        W, _c = world()
        hub = JN.HubJoin(W)
        self.assertTrue(hub.invite(W.alpha, W.inv1 + W.join_psk).endswith("INVITE_RESULT 0"))
        self.assertTrue(hub.invite(W.alpha, W.inv1 + W.join_psk).endswith("INVITE_RESULT 5"))

    def body(self, code):
        return bytes([0x77]) * 8 + bytes([code])

    def test_held_on_a_repeat(self):
        a = R.Asker()
        a.ask("INVITE_RESULT", bytes([0x77]) * 8, "INVITE")
        a.ask("INVITE_RESULT", bytes([0x77]) * 8, "INVITE (again)", repeat=True)
        self.assertEqual(a.receive("INVITE_RESULT", self.body(5)), "held")

    def test_5_to_a_first_send_is_a_refusal(self):
        a = R.Asker()
        a.ask("INVITE_RESULT", bytes([0x77]) * 8, "INVITE")
        self.assertNotEqual(a.receive("INVITE_RESULT", self.body(5)), "held")

    def test_mutant_5_on_a_repeat_a_refusal(self):
        orig = R.Asker.held_on_repeat
        R.Asker.held_on_repeat = lambda self, frame, code, asked: False
        try:
            a = R.Asker()
            a.ask("INVITE_RESULT", bytes([0x77]) * 8, "INVITE", repeat=True)
            self.assertNotEqual(a.receive("INVITE_RESULT", self.body(5)), "held")
        finally:
            R.Asker.held_on_repeat = orig


if __name__ == "__main__":
    unittest.main()
