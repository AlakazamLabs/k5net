"""Control draft 78: §5.1 L334, a signer that cannot use its key signs nothing and says "come again" (SUBMIT_RESULT 8,
INVITE_SIGNED 1, the alarm), keeps the position it saved, and skips a heartbeat that falls due (the next is tried when it
falls due); L343, the console skips the 150-second HEAD rule. Each rule by itself, and mutations."""

import unittest

from k5pref.cplane import entry as E, noderecs3 as N3, noderecs5 as N5, signer as SG

_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def running():
    W, chain, st, _p = N3.world(gen())
    S = N3.new_signer(W, chain, st, 1000, [])
    N3.running(S)
    p0_se, p0_st = W.entries[W.p0]
    return W, S, p0_se, p0_st


def code(S, name, body, via="net"):
    n = len(S.codes)
    S.submit(name, E.SignedEntry.decode(body.encode()), via)
    return S.codes[-1][1] if len(S.codes) > n else 0


class TestKeyUnusable(unittest.TestCase):
    def test_come_again_and_the_position_stays(self):
        W, S, p0_se, p0_st = running()
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        x1b, _ = N3.ord_body(W, p0_se, p0_st, 2)
        S.key_ok = False
        self.assertEqual(code(S, "x1", x1), 8)
        self.assertIn(("the signer's key cannot be used", "x1"), S.alarms)
        self.assertEqual(S.positions.get(x1.body.prev), E.entry_id(x1.body.encode()))
        S.key_ok = True
        self.assertEqual(code(S, "x1b", x1b), 4)         # another body for the saved position
        self.assertEqual(code(S, "x1", x1), 0)           # the same body, the key back: co-signed
        self.assertEqual(S.log[-1], "> COSIGN S x1")

    def test_an_invite_gets_1(self):
        """CV8's inv1 (bytes 0..234), which this signer co-signs with its key (tests/test_control_tier1.py)."""
        from k5pref.cplane import tier1
        from k5pref.cplane.noderecs2 import CASES
        g = tier1.Gen(CASES)
        out = g.run()
        inv = bytes.fromhex(next(x for x in out["cv8-invite"]["objects"] if x["name"] == "inv1")["invite"])
        sg = SG.Signer(g.network_id, [(8, g.id_of("e8"))], g.state_at("e8"), g.state0, g.network_id, 1000,
                       g.w.hybrids["signer_active"], [])
        sg.start(False)
        sg.caught_up = True
        sg.key_ok = False
        self.assertEqual(sg.invite_sign(inv[:234]), inv[34:42] + bytes([1]))   # "come again"
        self.assertIn(("the signer's key cannot be used", "an invite"), sg.alarms)
        sg.key_ok = True
        self.assertEqual(sg.invite_sign(inv[:234])[8], 0)

    def test_a_missed_heartbeat_is_tried_when_next_due(self):
        _W, S, _p0, _st = running()
        S.key_ok = False
        hbs = []
        for _ in range(100):                             # 1001 to 1100
            hbs += [k for k, _x in S.tick([])]
        self.assertEqual(hbs, [])
        self.assertEqual(len([a for a in S.alarms if a[1].startswith("a heartbeat due")]), 1)   # at 1060 only
        S.key_ok = True
        for _ in range(30):                              # 1101 to 1130
            for k, _x in S.tick([]):
                hbs.append(S.time)
        self.assertEqual(hbs, [1120])                    # 60 s after the missed one, not at once


class TestConsole(unittest.TestCase):
    def test_skips_the_head_rule(self):
        W, S, p0_se, p0_st = running()
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        S.last_head_at = S.time - 151
        self.assertEqual(code(S, "x1", x1, via="console"), 0)


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, *rows):
        old = getattr(SG.Signer, attr)
        setattr(SG.Signer, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            setattr(SG.Signer, attr, old)

    def test_position_released(self):
        """Mutant: the position is released when the key is missing."""
        orig = SG.Signer._come_again

        def release(self, name, prev):
            self.positions.pop(prev, None)
            return orig(self, name, prev)
        self._fails("_come_again", release,
                    TestKeyUnusable("test_come_again_and_the_position_stays").test_come_again_and_the_position_stays)

    def test_retried_every_second(self):
        """Mutant: a missed heartbeat is retried every second."""
        def every_second(self):
            self.alarms.append(("the signer's key cannot be used", "a heartbeat due at %d" % self.time))
        self._fails("_missed_heartbeat", every_second,
                    TestKeyUnusable("test_a_missed_heartbeat_is_tried_when_next_due").test_a_missed_heartbeat_is_tried_when_next_due)

    def test_console_window_of_60(self):
        """Mutant (L343 before draft 78, read as a window): the console holds to a 60-second HEAD rule."""
        def sixty(self, via):
            limit = SG.FRESH_HEAD if via == "net" else 60
            return self.last_head_at is not None and self.time - self.last_head_at <= limit
        old_submit = SG.Signer.submit

        def submit(self, name, se, via):
            if via != "net" and not sixty(self, via):
                return self._refuse(name, 8, "mutant: the console's 60 s")
            return old_submit(self, name, se, via)
        self._fails("submit", submit, TestConsole("test_skips_the_head_rule").test_skips_the_head_rule,
                    lambda: N5.node_signer_window(gen()))


if __name__ == "__main__":
    unittest.main()
