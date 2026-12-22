"""Control draft 82, §4.3 L284 and §9.2 step 7 L660: a joiner applies a re-root at or below the issuer's head without a
hold, judged by the chain and never by epoch, and stops on any re-root above it. SL-CN157's chains and CN76's joiner half,
each rule by itself, and the four mutations."""

import os
import unittest

from k5pref.cplane import entry as E, joinreroot as J
from k5pref.cplane.join import World, honest_run
from k5pref.cplane.tier1 import Gen

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_W = []


def world():
    if not _W:
        g = Gen(os.path.join(HERE, "cases", "control"))
        W = World(g, g.run())
        _W.append((W, honest_run(W)[4]))
    return _W[0]


def run(name_start):
    W, comp = world()
    for name, head, entries, labels, _new, _x, _m in J.chains(W, comp):
        if name.startswith(name_start):
            return J.joiner_verify(W.nid, W.hub_record.S, comp, head, entries, labels), entries, head
    raise KeyError(name_start)


class TestChains(unittest.TestCase):
    def test_each_above_chain_is_valid_but_for_where_its_reroot_sits(self):
        """The three re-roots above H are good entries of their forms; the add on each verifies under it."""
        W, comp = world()
        forms = []
        for name, head, entries, _l, _n, _x, _m in J.chains(W, comp)[:3]:
            st8 = W.g.chain["e8"][1]
            e8_id = E.entry_id(entries[8].body.encode())
            st0 = E.accept_birth(W.g.e0)[0]
            rr, form = E.accept_reroot(st0, (8, e8_id), W.nid, entries[9], ever_signers={st8.active, st8.standby})
            forms.append(form)
            E.accept_ordinary(rr.state, E.entry_id(entries[9].body.encode()), entries[9].body.epoch, W.nid, entries[10])
            self.assertEqual(head, e8_id)
        self.assertEqual(forms, [E.ONE_TOKEN, E.TWO_TOKENS, E.BRAND_NEW])

    def test_r1_sits_at_h_epoch(self):
        _mine, entries, head = run("above H: a one-token")
        self.assertEqual(entries[9].body.epoch, entries[8].body.epoch)
        self.assertGreater(E.entry_id(entries[9].body.encode()), head)

    def test_above_stops(self):
        for start in ("above H: a one-token", "above H: a two-token re-root built on H", "above H: a two-token re-root built on H with"):
            mine, _e, _h = run(start)
            self.assertFalse(mine["joins"])
            self.assertEqual((mine["written"], mine["held"], mine["reason"]), (0, [], J.ASK_AGAIN))

    def test_below_applied_without_a_hold(self):
        mine, entries, _h = run("below H: the one-token")
        self.assertTrue(mine["joins"])
        self.assertEqual((mine["written"], mine["held"]), (len(entries), []))
        self.assertIn("APPLY R4: a re-root at or below the issuer's head (one token), without a hold", mine["lines"])

    def test_below_with_a_bit_turned_refused(self):
        mine, _e, _h = run("below H, one bit")
        self.assertFalse(mine["joins"])
        self.assertEqual(mine["reason"], "R4' refused: an approval doesn't verify")

    def test_the_vector(self):
        W, comp = world()
        J.sl_cn157(W, comp)


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new):
        old = getattr(J, attr)
        setattr(J, attr, new)
        try:
            W, comp = world()
            with self.assertRaises(AssertionError):
                J.sl_cn157(W, comp)
        finally:
            setattr(J, attr, old)

    def test_above_is_held(self):
        """Mutant: a re-root above H is held (draft 81's text)."""
        def held(se, label, out):
            out["held"].append(label)
            out["lines"].append("HOLD %s" % label)
            return True
        self._fails("on_above", held)

    def test_below_is_held(self):
        """Mutant: a held form below H is held like any machine's."""
        def held(rr, form, label, out):
            if form != E.TWO_TOKENS:
                out["held"].append(label)
            return True
        self._fails("on_below", held)

    def test_compared_by_epoch(self):
        """Mutant: 'at or below' compared by epoch."""
        self._fails("at_or_below", lambda eid, se, below, head_epoch: se.body.epoch <= head_epoch)

    def test_no_check_under_no_hold(self):
        """Mutant: a re-root below H is applied unchecked."""
        def unchecked(base, held_max, nid, se, ever):
            return E.Reroot.decode(se.body.change), E.ONE_TOKEN
        self._fails("check_below", unchecked)


if __name__ == "__main__":
    unittest.main()
