"""Control draft 126: CN185 (the second slot, §6.2), with mutations."""

import unittest

from k5pref.cplane import cn185 as C, timecase as T

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def fails(test, patches):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            C.check(C.run(world()))
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


TM = T.TimeMachine


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn185()
        self.assertEqual(list(rec["cases"]), ["(a)", "(b)", "(c)", "(d)", "(e)", "(f)", "(g)"])


class TestMutants(unittest.TestCase):
    def test_no_second_slot(self):
        # draft 125's machine: B' fails step 2 and is refused; (a) needs the signer's next heartbeat
        fails(self, [(TM, "_may_keep2", lambda self, h, via: False)])

    def test_any_peer_fills_it(self):
        # (b): a member that is no hub fills the slot
        orig = TM._may_keep2
        fails(self, [(TM, "_may_keep2", lambda self, h, via: orig(self, h, "ha"))])

    def test_any_higher_generation(self):
        # (g): signer_gen two above is kept
        fails(self, [(TM, "_may_keep2", lambda self, h, via: h["signer_gen"] > self.state.signer_gen
                      and h["issued"] > self.top and h["epoch"] > self.head_epoch and via in self.hubs)])

    def test_first_holds_it(self):
        # (e): the first to arrive holds the slot
        orig = TM._keep2

        def keep2(self, b, label, via):
            if self.kept2 is not None:
                self.emit("REFUSE M", label)
                return None
            return orig(self, b, label, via)
        fails(self, [(TM, "_keep2", keep2)])

    def test_judged_at_an_ordinary_entry(self):
        # (c): judged when E6 is applied
        orig = TM._rejudge

        def rejudge(self):
            orig(self)
            self._judge2()
        fails(self, [(TM, "_rejudge", rejudge)])

    def test_kept_after_a_refusal(self):
        # (d): refused at the re-root, it stays (judged again at the next entry)
        orig = TM._judge2

        def judge2(self):
            k = self.kept2
            orig(self)
            if k is not None and self.last_hb_at is None:
                self.kept2 = k
        fails(self, [(TM, "_judge2", judge2)])

    def test_not_emptied_at_150_s(self):
        orig = TM._expire

        def expire(self):
            k = self.kept2
            orig(self)
            self.kept2 = k
        fails(self, [(TM, "_expire", expire)])

    def test_kept_across_a_restart(self):
        orig = TM.restart

        def restart(self):
            k = self.kept2
            orig(self)
            self.kept2 = k
        fails(self, [(TM, "restart", restart)])

    def test_slots_touch(self):
        # a second-slot heartbeat that empties the first: (c) loses V
        orig = TM._keep2

        def keep2(self, b, label, via):
            self._empty("touched (mutant)")
            return orig(self, b, label, via)
        fails(self, [(TM, "_keep2", keep2)])


if __name__ == "__main__":
    unittest.main()
