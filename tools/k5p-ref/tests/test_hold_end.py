"""Control drafts 59, 60, 61 and 65: §4.3 "When a hold ends", with GET_HELD's nonce and HELD_END (CN139, CN140)."""

import os
import unittest

from k5pref.cplane import rerootcase as RC, tier1
from k5pref.cplane.state import Malformed

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
DEFS = ["DEF e0 0 - s1 t1,t2,t3,t4 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3,t4 n1,n2",       # step 3's hold: two tokens, brand-new signer keys
        "DEF sn2 31 t3,t4 n2 t1,t2,t3,t4 n2,n1",      # another, by two other tokens
        "BASE m1 e0"]
_G = []


def setup(hubs=("h",), me_hub=None, hold=("sn",)):
    if not _G:
        g = tier1.Gen(CASES)
        g.run()
        _G.append(g)
    W = RC.World(_G[0], {"id": "hold-end", "definitions": DEFS})
    log = []
    m = RC.Machine("m1", W, log)
    m.why = []
    for n in hold:
        m.deliver(n)
    assert all(n in m.held for n in hold), log
    return W, m, RC.HoldEnd(m, hubs, me_hub), log


def rec(W, k):
    return W.K.tok[k].record


class TestWhole(unittest.TestCase):
    def test_head_never_ends_an_answer(self):
        """CN139: a HEAD the hub sent by itself arrives first, then the objection, HEAD, HELD_END: nothing at the HEADs;
        the re-root is dropped at the objection."""
        W, m, he, log = setup()
        he.end_hold("sn")
        nonce = he.ask("h")
        he.on_head("h")
        self.assertIsNone(he.decide())
        m.give_object(W.objection("sn", "s1"))
        self.assertIn("> DROP m1 sn", log)
        he.on_head("h")
        self.assertEqual(he.on_held_end("h", RC.held_end(nonce, m.base_id, objected=[rec(W, "t1"), rec(W, "t2")])), "whole")
        self.assertIsNone(he.decide())

    def test_applied_at_held_end(self):
        W, m, he, log = setup()
        he.end_hold("sn")
        nonce = he.ask("h")
        he.on_head("h")
        self.assertIsNone(he.decide())
        self.assertEqual(he.on_held_end("h", RC.held_end(nonce, m.base_id)), "whole")
        self.assertEqual(he.decide(), "sn")

    def test_old_head_rule_fails(self):
        """Mutant (draft 58): a HEAD ends the answer. test_head_never_ends_an_answer fails."""
        orig = RC.HoldEnd.on_head

        def head_ends(self, hub):
            self.answers.append(dict(hub=hub, at=self.seq, base=self.m.base_id, vetoes=[], objected=[], held=[], whole=True))
        RC.HoldEnd.on_head = head_ends
        try:
            with self.assertRaises(AssertionError):
                self.test_head_never_ends_an_answer()
        finally:
            RC.HoldEnd.on_head = orig

    def test_held_end_before_the_objection(self):
        """CN139: the HELD_END names a key that binds and is not objected here: not whole; the objection comes and the
        re-root is dropped."""
        W, m, he, log = setup()
        he.end_hold("sn")
        nonce = he.ask("h")
        self.assertEqual(he.on_held_end("h", RC.held_end(nonce, m.base_id, objected=[rec(W, "t1"), rec(W, "t2")])), "not whole")
        self.assertIsNone(he.decide())
        m.give_object(W.objection("sn", "s1"))
        self.assertIn("> DROP m1 sn", log)

    def test_named_keys_that_bind_nothing(self):
        """CN139 (draft 60): objected keys that approve no re-root held under step 3's hold bind nothing: whole."""
        W, m, he, log = setup()
        he.end_hold("sn")
        nonce = he.ask("h")
        self.assertEqual(he.on_held_end("h", RC.held_end(nonce, m.base_id, objected=[rec(W, "t3"), rec(W, "t4")])), "whole")
        self.assertEqual(he.decide(), "sn")

    def test_old_binding_rule_fails(self):
        """Mutant (draft 59): every named objected key binds. test_named_keys_that_bind_nothing fails."""
        orig = RC.HoldEnd._binds
        RC.HoldEnd._binds = lambda self, key: True
        try:
            with self.assertRaises(AssertionError):
                self.test_named_keys_that_bind_nothing()
        finally:
            RC.HoldEnd._binds = orig

    def test_nonces(self):
        W, m, he, log = setup()
        early = he.ask("h")                               # sent before the hold ended
        he.end_hold("sn")
        self.assertEqual(he.on_held_end("h", RC.held_end(b"\x77" * 8, m.base_id)), "dropped")
        self.assertEqual(he.on_held_end("h", RC.held_end(early, m.base_id)), "whole")
        self.assertIsNone(he.decide())                    # its ask came before the hold ended: it counts for nothing

    def test_malformed(self):
        with self.assertRaises(Malformed):
            RC.parse_get_held(b"")
        with self.assertRaises(Malformed):
            RC.parse_held_end(bytes(40) + bytes([7]) + bytes(34 * 7) + bytes([0, 0]))
        with self.assertRaises(Malformed):
            RC.parse_held_end(RC.held_end(bytes(8), bytes(32)) + b"\x00")

    def test_other_base(self):
        W, m, he, log = setup()
        he.end_hold("sn")
        nonce = he.ask("h")
        self.assertEqual(he.on_held_end("h", RC.held_end(nonce, b"\x33" * 32, vetoes=[rec(W, "t1")])), "whole")


class TestHubsAndAnswers(unittest.TestCase):
    def test_only_hub(self):
        """CN140 (draft 61): a network's only hub applies its held re-root at its hold's end with nobody asked."""
        W, m, he, log = setup(hubs=("me",), me_hub="me")
        he.end_hold("sn")
        self.assertEqual(he.decide(), "sn")

    def test_old_hub_rule_fails(self):
        """Mutant (draft 60): a hub doesn't count itself. test_only_hub fails."""
        orig = RC.HoldEnd.counts_for

        def no_self(self, name):
            end = self.ended_at.get(name, 0)
            return {a["hub"] for a in self.answers if a["hub"] in self.hubs and a["hub"] != self.me_hub
                    and a["at"] > end and self._is_whole(a)}
        RC.HoldEnd.counts_for = no_self
        try:
            with self.assertRaises(AssertionError):
                self.test_only_hub()
        finally:
            RC.HoldEnd.counts_for = orig

    def test_three_hubs(self):
        W, m, he, log = setup(hubs=("me", "h2", "h3"), me_hub="me")
        he.end_hold("sn")
        self.assertIsNone(he.decide())                    # its own holdings alone: not more than half of three
        he.on_held_end("h2", RC.held_end(he.ask("h2"), m.base_id))
        self.assertEqual(he.decide(), "sn")               # itself and one other

    def test_each_answer_by_itself(self):
        """CN140: the first answer names a re-root never given; the second names it and a key whose veto is lost; the
        re-root is given: the first answer is whole and the held re-root is applied."""
        W, m, he, log = setup(hold=("sn",))
        he.end_hold("sn")
        sn2 = W.ent["sn2"]["id"]
        self.assertEqual(he.on_held_end("h", RC.held_end(he.ask("h"), m.base_id, held=[sn2])), "not whole")
        self.assertIn(sn2, he.wanted)
        self.assertEqual(he.on_held_end("h", RC.held_end(he.ask("h"), m.base_id, vetoes=[rec(W, "t3")], held=[sn2])),
                         "not whole")
        m.deliver("sn2")                                  # given: held (another two tokens)
        self.assertEqual(he.decide(), "sn")

    def test_old_last_answer_rule_fails(self):
        """Mutant (draft 60): a hub's last HELD_END replaces its earlier ones. test_each_answer_by_itself fails."""
        orig = RC.HoldEnd.on_held_end

        def last_only(self, hub, b):
            self.answers = [a for a in self.answers if a["hub"] != hub]
            return orig(self, hub, b)
        RC.HoldEnd.on_held_end = last_only
        try:
            with self.assertRaises(AssertionError):
                self.test_each_answer_by_itself()
        finally:
            RC.HoldEnd.on_held_end = orig

    def test_after_each_reroots_own_end(self):
        """CN140 (draft 61): an answer to an ask sent between two holds' ends counts for the first and not the second."""
        W, m, he, log = setup(hold=("sn", "sn2"))
        he.end_hold("sn")
        he.on_held_end("h", RC.held_end(he.ask("h"), m.base_id))
        he.end_hold("sn2")
        self.assertEqual(he.counts_for("sn"), {"h"})
        self.assertEqual(he.counts_for("sn2"), set())

    def test_old_after_any_end_fails(self):
        """Mutant (draft 60): "after the hold ended" read as after the latest end of any hold. test_after_each_reroots_own_end
        fails."""
        orig = RC.HoldEnd.counts_for

        def any_end(self, name):
            end = max(self.ended_at.values()) if self.ended_at else 0
            return {a["hub"] for a in self.answers if a["at"] > end and self._is_whole(a)}
        RC.HoldEnd.counts_for = any_end
        try:
            with self.assertRaises(AssertionError):
                self.test_after_each_reroots_own_end()
        finally:
            RC.HoldEnd.counts_for = orig


if __name__ == "__main__":
    unittest.main()
