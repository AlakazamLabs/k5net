"""Control draft 70: §5.4 (L371, L372, L376) an objection across a re-root, CN153; CN147 as corrected (§4.3: at most one
held re-root per approving key); §5.2 L354, the signer's retry rounds. Each rule by itself, the node record
node-objection-reroot as committed, and mutations of the old text that fail them."""

import json
import os
import unittest
from collections import OrderedDict

from k5pref.cplane import noderecs3 as N3, noderecs4 as N4, rerootcase as RC
from k5pref.cplane.rerootcase import Machine, World

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []

CN147_DEFS = [
    "DEF e0 0 - s1 t1,t2,t3 s1,s2",
    "DEF c1 30 t1,t2 n1 t1,t2,t3 n1,n2",       # the first of the 65: brand-new signer keys, approved by t1 and t2
    "DEF c40 69 t1,t2 n2 t1,t2,t3 n2,n1",      # the 40th: other brand-new keys, the same two approving tokens
]


def gen():
    if not _G:
        _G.append(N4._gen()[0])
    return _G[0]


def machine(W, name="m"):
    m = Machine(name, W, [])
    m.why = []
    return m


def marks(m):
    return N4.objected(m)


class TestObjectionAcrossReroot(unittest.TestCase):
    """CN153 (L893), §5.4 L371, L372, L376."""

    def setUp(self):
        self.W = N4.world(gen())
        self.ob1 = self.W.veto("obj:sn@s1")          # s1's, marks t1 and t2
        self.ob2 = self.W.veto("obj:sx@s2")          # s2's (the standby key), marks t2 and t3

    def test_kept_when_both_tokens_and_the_key_stay(self):
        m = machine(self.W)
        m.give_objection(self.ob1)
        m.deliver("r1")
        self.assertEqual((m.base_name, marks(m)), ("r1", "t1,t2"))
        m.deliver("sn2")                             # brand-new signer keys, approved by t1 and t2, on the new base
        self.assertEqual(m.log[-1], "> REFUSE m sn2")
        self.assertNotIn("sn2", m.held)

    def test_dropped_when_a_token_is_replaced(self):
        m = machine(self.W)
        m.give_objection(self.ob1)
        m.deliver("r2")
        self.assertEqual((m.base_name, marks(m)), ("r2", "-"))
        m.give_objection(self.ob1)                   # the same bytes on the new base: not valid there
        self.assertEqual(marks(m), "-")
        self.assertIsNone(RC.objection_check(self.ob1, self.W.nid, m.base))

    def test_standby_switch(self):
        m = machine(self.W)
        m.give_objection(self.ob1)
        m.give_objection(self.ob2)
        self.assertEqual(marks(m), "t1,t2,t3")
        m.deliver("r3")                              # co-signed by s2, the base's standby: not stopped (L371)
        self.assertEqual(m.base_name, "r3")
        self.assertEqual(marks(m), "t2,t3")          # s1's dropped; s2's kept with both its marks
        self.assertEqual(list(dict.fromkeys(m.objected.values())), [self.ob2])

    def test_marks_are_worked_out_from_what_is_kept(self):
        """L371: t2 was saved under s1's objection; after the switch it is objected through s2's, which names it."""
        m = machine(self.W)
        m.give_objection(self.ob1)
        m.give_objection(self.ob2)
        self.assertIs(m.objected[self.W.K.tok["t2"].record], self.ob1)
        m.deliver("r3")
        self.assertIs(m.objected[self.W.K.tok["t2"].record], self.ob2)

    def test_record(self):
        with open(os.path.join(NODE, "node-objection-reroot.json")) as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(N4.node_objection_reroot(gen()))))


class TestCN147(unittest.TestCase):
    """L887 (draft 70's correction): the away machine holds the first and refuses the 40th (§4.3: at most one per
    approving key); the objection then drops the one it holds."""

    def test_first_held_fortieth_refused(self):
        W = World(gen(), {"id": "CN147", "definitions": CN147_DEFS})
        m = machine(W)
        m.deliver("c1")
        m.deliver("c40")
        self.assertEqual(list(m.held), ["c1"])
        self.assertEqual(m.log, ["> HOLD m c1", "> ALARM m held c1", "> REFUSE m c40"])
        m.give_objection(W.veto("obj:c1@s1"))
        self.assertEqual((list(m.held), m.log[-1]), ([], "> DROP m c1"))


class TestRetryRounds(unittest.TestCase):
    """§5.2 L354 (draft 70's wording): the re-ask 60 s after the evaluation that found too few; each ask a round of its
    own, evaluated when every hub has answered it or 10 s after it."""

    def signer(self):
        W, chain, st, _p = N3.world(gen())
        S = N3.new_signer(W, chain, st, 1000, [])
        S.start(False)
        return S

    def test_schedule(self):
        S = self.signer()
        S.ask_time("hub")
        asks = [1000]
        for _ in range(150):
            for kind, x in S.tick(["hub"]):
                if kind == "TIME":
                    asks.append(S.time)
                    S.ask_time(x)
        self.assertEqual(asks, [1000, 1070, 1140])

    def test_a_round_ends_when_every_hub_has_answered_it(self):
        W, chain, st, _p = N3.world(gen())
        S = N3.new_signer(W, chain, st, 1000, [])
        S.start(False)
        hb = N3.O.heartbeat(W.w.hybrids["signer_active"], W.network_id, st.signer_gen, 1000, chain[-1][1], chain[-1][0])
        S.ask_time("hub")
        S.ask_time("h2")
        S.on_report("hub", hb, 1500)
        self.assertIsNotNone(S.round_at)             # h2 has not answered this round
        S.on_report("h2", hb, 1400)
        self.assertIsNone(S.round_at)
        self.assertEqual(S.time, 1400)

    def test_record_rounds(self):
        r = N3.node_signer_time(gen())
        asks = [l for l in r["(ii) one hub never answers"]["log"] if " S hub TIME ask" in l]
        self.assertEqual(len(asks), 3)


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, *rows):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", row)):
                    row()
        finally:
            setattr(obj, attr, old)

    def test_objections_cleared_at_every_reroot(self):
        """Mutant (draft 65's 'it does not outlast its base'): every objection dropped when a re-root is applied."""
        t = TestObjectionAcrossReroot

        def clear(self):
            self.objected = OrderedDict()
            return [], []
        rows = []
        for n in ("test_kept_when_both_tokens_and_the_key_stay", "test_standby_switch", "test_record"):
            case = t(n)
            case.setUp()
            rows.append(getattr(case, n))
        self._fails(Machine, "rejudge_objections", clear, *rows)

    def test_retry_from_the_first_ask(self):
        """Mutant (draft 69's 'asks again every 60 seconds' read from the round's first ask)."""
        orig = N3.NodeSigner._evaluate

        def from_first(self):
            first = self.round_at
            r = orig(self)
            if self.next_ask is not None and first is not None:
                self.next_ask = first + N3.REASK
            return r
        case = TestRetryRounds("test_schedule")
        self._fails(N3.NodeSigner, "_evaluate", from_first, case.test_schedule, lambda: N3.node_signer_time(gen()))

    def test_two_held_by_one_key(self):
        """Mutant (CN147 before draft 70: the away machine held both): no 'at most one per approving key'."""
        orig = Machine.deliver

        def both(self, name):
            saved, self.held = self.held, OrderedDict()
            try:
                orig(self, name)
            finally:
                self.held = OrderedDict(list(saved.items()) + list(self.held.items()))
        self._fails(Machine, "deliver", both, TestCN147("test_first_held_fortieth_refused").test_first_held_fortieth_refused)

    def test_brand_new_by_any_named_key(self):
        """Mutant (the reference before job 40): a re-root naming any never-seen signer key counts as brand-new, so
        the objection stops the standby switch, which L371 says it does not touch."""
        def any_key(self, name):
            st = RC.E.Reroot.decode(self.W.ent[name]["se"].body.change).state
            return any(k not in self.ever_signers for k in (st.active, st.standby))
        case = TestObjectionAcrossReroot("test_standby_switch")
        case.setUp()
        self._fails(Machine, "_brand_new", any_key, case.test_standby_switch)


if __name__ == "__main__":
    unittest.main()
