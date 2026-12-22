"""Control draft 124: CN181 (a re-root below the epoch a machine was shown, §8.2), with mutations."""

import unittest

from k5pref.cplane import cn181 as C, timecase as T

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
        rec = C.cn181()
        self.assertEqual(rec["record"], "node-reroot-below-shown")
        self.assertEqual([o["epoch"] for o in rec["objects"].values()], [6, 7, 8])


def held_not_fetched(test, rule=None):
    """A HEAD naming a re-root M holds (its own last, entry 0 here) or naming none fetches nothing."""
    old = TM.fetches_reroot
    if rule is not None:
        TM.fetches_reroot = rule
    try:
        W = world()
        m = T.TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, [])
        m.hubs, m.sessions = list(C.HUBS), list(C.SESSIONS)
        m.show_head(8, W.e8_id, "ha", reroot=W.ids[0])
        m.show_head(8, W.e8_id, "hb")
        test.assertEqual(m.fetches, [])
    finally:
        TM.fetches_reroot = old


class TestRule(unittest.TestCase):
    def test_held_not_fetched(self):
        held_not_fetched(self)


class TestMutants(unittest.TestCase):
    def test_reroot_synced_whatever_it_was_shown(self):
        # draft 122's re-root row, read as 'Synced' whatever it was shown: no ask after R, and E7 and E8 passed on
        orig = TM.give_reroot

        def give_reroot(self, b, label, via=None):
            orig(self, b, label, via)
            if self.sync == "Behind":
                self.asks.pop()
                self.sync, self.shown_max, self.asked = "Synced", None, set()
        fails(self, [(TM, "give_reroot", give_reroot)])

    def test_head_at_the_reroot(self):
        orig = TM.give_reroot

        def give_reroot(self, b, label, via=None):
            orig(self, b, label, via)
            self.heads_sent.append(self._t())
        fails(self, [(TM, "give_reroot", give_reroot)])

    def test_behind_passes_entries_on(self):
        orig = TM.give_entry

        def give_entry(self, b, label, via=None):
            n = len(self.passed_on)
            orig(self, b, label, via)
            if len(self.passed_on) == n:
                self.passed_on.append((self._t(), label, [s for s in self.sessions if s != via]))
        fails(self, [(TM, "give_entry", give_entry)])

    def test_reroot_not_passed_on(self):
        orig = TM.give_reroot

        def give_reroot(self, b, label, via=None):
            orig(self, b, label, via)
            self.passed_on.pop()
        fails(self, [(TM, "give_reroot", give_reroot)])

    def test_no_fetch_by_name(self):
        # §8, after the table, left out: a HEAD naming a re-root M does not hold fetches nothing
        fails(self, [(TM, "fetches_reroot", lambda self, reroot: False)])

    def test_fetch_whatever_is_named(self):
        with self.assertRaises(AssertionError):
            held_not_fetched(self, lambda self, reroot: True)

    def test_reroot_back_to_its_sender(self):
        orig = TM.give_reroot

        def give_reroot(self, b, label, via=None):
            orig(self, b, label, None)
        fails(self, [(TM, "give_reroot", give_reroot)])


if __name__ == "__main__":
    unittest.main()
