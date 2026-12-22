"""Control draft 88, §10 "The holder's side" (L688-L695), §5.1 L335, C13: a pass at its holder. CN161 (node-pass-holder),
node-pass remade for targets only, each rule, and the mutations (control draft 108: the holder's step 6 and its
16-pass limit too)."""

import os
import unittest

from k5pref.cplane import noderecs2 as N, passholder as P

_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


class TestHolder(unittest.TestCase):
    def test_cn161(self):
        g, _out = gen()
        r = P.cn161(g)
        self.assertEqual(r["at the end"]["alpha (B)"]["holds"], [])
        self.assertEqual(r["refusals counted at alpha, by step"], {"8": 3, "6": 1})

    def test_node_pass_targets_only(self):
        g, _out = gen()
        log = N.node_pass(g)["log"]
        self.assertEqual([l for l in log if l.startswith("> SEND")], ["> SEND f1 bravo alpha PASS p1"])
        self.assertIn("> TAKE FILE bravo p2 (holder; dur 3600)", log)

    def test_off_time_not_counted(self):
        """Run 990, saved at 960, off 5,000: p is held with 960 and 60 for the start (draft 109), not 5,960."""
        g, _out = gen()
        log = P.cn161(g)["log"]
        self.assertIn("> RESTART alpha (off 5000 s; it holds p, q)", log)
        self.assertLess(log.index("> RESTART alpha (off 5000 s; it holds p, q)"),
                        log.index("> GONE alpha p (dur 3600 s of its clock have run: deleted)"))


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, also_node_pass=False):
        g, _out = gen()
        old = getattr(P.Holder, attr)
        setattr(P.Holder, attr, new)
        try:
            with self.assertRaises(AssertionError):
                P.cn161(g)
            if also_node_pass:
                with self.assertRaises(AssertionError):
                    N.node_pass(g)
        finally:
            setattr(P.Holder, attr, old)

    def test_presented_to_every_session(self):
        self._fails("presents_to", lambda self, p, peer: True, also_node_pass=False)

    def test_presented_twice_on_one_session(self):
        self._fails("already", lambda self, p, session: False)

    def test_not_saved_across_a_restart(self):
        self._fails("save", lambda self: None)

    def test_dur_counted_with_off_time(self):
        self._fails("off_time", lambda self, run, off: run + off)

    def test_a_non_holder_takes_a_pass_from_a_file(self):
        self._fails("is_holder", lambda self, d: True)

    def test_the_holder_does_not_judge_step_6(self):
        """Control draft 108: y, of the epoch before r1, held at alpha."""
        self._fails("step6", lambda self, d, b: None)

    def test_list_emptied_at_a_re_root(self):
        """§10 step 8: the holder's list of pass ids seen is since its last re-root. A pass of r1's epoch whose id it saw
        before r1 is taken after it; with the list kept across the re-root it is refused at step 8."""
        from k5pref.cplane import objects as O, entry as E
        from k5pref.cplane.tier2 import World2
        g, _out = gen()

        def run():
            W = World2(g, 1, 2)
            site = P.PassSite()
            log = []
            kd = P._machines(W, ["bravo"], site, log)["bravo"]
            holder = P.Holder("bravo", W.pids["bravo"], W.network_id, log, lambda s, b, label: None, kd)
            first = P._pass(W, g, 0x91, "bravo", ["alpha"])
            assert holder.take_file(first, "p"), log
            rr = P._reroot(W)
            kd.give_entry(rr.encode(), "r1")
            assert kd.reroot_epoch == P.R1_EPOCH, log
            holder.accept_reroot("r1")
            rid = E.entry_id(rr.body.encode())
            hb = O.heartbeat(g.w.hybrids["signer_active"], W.network_id, W.state1.signer_gen, P.TOP + 300, P.R1_EPOCH, rid)
            again = O.make_pass(W.state1, [g.w.tokens["tokA"], g.w.tokens["tokB"]], network_id=W.network_id,
                                pass_id=bytes([0x91]) * 8, epoch=P.R1_EPOCH, head=rid, holder=W.pids["bravo"], dur=3600,
                                targets=[W.pids["alpha"]], hb=hb)[0]
            return holder.take_file(again, "p again"), log
        took, log = run()
        self.assertTrue(took, log[-3:])
        from k5pref.cplane.machine import Machine
        real = Machine._apply_reroot

        def keeps(self, se, rr, label):
            kept = set(self.pass_seen)
            real(self, se, rr, label)
            self.pass_seen = kept
        Machine._apply_reroot = keeps
        try:
            took, log = run()
            self.assertFalse(took)
            self.assertIn("step 8", log[-1])
        finally:
            Machine._apply_reroot = real

    def test_one_list_for_both_sides(self):
        """the authors' ruling on draft 108: ONE list of pass ids per machine, the target side's and the holder side's; its
        1,024 counts both. bravo accepts a pass as a target (1), its list is filled to 1,023, and it takes one as holder
        (1,024): a further file and a further PASS are both refused at step 8. An id seen on one side is seen
        on the other. With two lists, the holder takes the further file."""
        from k5pref.cplane.tier2 import World2

        def run():
            W = World2(g, 1, 2)
            log = []
            kd = P._machines(W, ["bravo"], P.PassSite(), log)["bravo"]
            holder = P.Holder("bravo", W.pids["bravo"], W.network_id, log, lambda s, b, label: None, kd)
            alpha = W.pids["alpha"]
            kd.give_pass(P._pass(W, g, 0xA1, "alpha", ["bravo"]), alpha, "t1")
            assert "> PASSED bravo t1" in log, log
            same_id = holder.take_file(P._pass(W, g, 0xA1, "bravo", ["alpha"]), "h0")
            kd.pass_seen |= {bytes([0xE0, i >> 8, i & 0xFF]) + bytes(5) for i in range(1022)}
            took = holder.take_file(P._pass(W, g, 0xA2, "bravo", ["alpha"]), "h1")
            n = len(kd.pass_seen)
            over_h = holder.take_file(P._pass(W, g, 0xA3, "bravo", ["alpha"]), "h2")
            kd.give_pass(P._pass(W, g, 0xA4, "alpha", ["bravo"]), alpha, "t2")
            return same_id, took, n, over_h, log
        g, _out = gen()
        same_id, took, n, over_h, log = run()
        self.assertFalse(same_id)
        self.assertTrue(took)
        self.assertEqual(n, 1024)
        self.assertFalse(over_h)
        self.assertIn("> REFUSE FILE bravo h2 (§10 step 8: its pass_id is in bravo's list of pass ids seen, or the list "
                      "is full)", log)
        self.assertIn("> REFUSE bravo t2", log)
        own = {}
        old = (P.Holder.seen_list, P.Holder.add_seen)
        P.Holder.seen_list = lambda self: own.setdefault(id(self), set())
        P.Holder.add_seen = lambda self, pid: own.setdefault(id(self), set()).add(pid)
        try:
            same_id, took, n, over_h, log = run()
            self.assertTrue(same_id and over_h)
        finally:
            P.Holder.seen_list, P.Holder.add_seen = old

    def test_no_16_pass_limit(self):
        self._fails("step8", lambda self, d, b: None)


if __name__ == "__main__":
    unittest.main()
