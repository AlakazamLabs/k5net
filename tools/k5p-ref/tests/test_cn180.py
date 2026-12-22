"""Control drafts 123, 125 and 127: CN180 (a frozen machine restarts, §4.2 "A freeze is saved"), with mutations."""

import unittest

from k5pref.cplane import machine as MC
from k5pref.cplane import cn180 as C

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def node_with(**attrs):
    return type("MutantNode", (C.Node,), attrs)


def fails(test, node_cls):
    with test.assertRaises((AssertionError, C.NotStarted)):
        C.check(C.run(world(), node_cls), world())


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn180()
        self.assertEqual(rec["record"], "node-frozen-restart")
        self.assertEqual(rec["case"]["saved at the freeze"]["kept above B"], ["F1", "F2"])

    def test_halves_on_e5(self):
        w = world()
        for n in ("F1", "F2", "O"):
            b = C.E.SignedEntry.decode(w.objs[n]).body
            self.assertEqual((b.prev, b.epoch), (w.e5_id, 6))
        self.assertEqual(len({w.id_of(n) for n in ("F1", "F2", "O")}), 3)


class TestMutants(unittest.TestCase):
    def test_saves_the_entries_not_the_freeze(self):
        # the row: 'the first applies the ordinary entry'
        x = C.run(world(), node_with(SAVES_FREEZE=False))
        self.assertIn("> ACCEPT M O", [r for r in x["trace"] if r["t"] == 3][0]["lines"])
        fails(self, node_with(SAVES_FREEZE=False))

    def test_saves_the_freeze_not_the_entries(self):
        # the row: 'the second cannot start'
        with self.assertRaises(C.NotStarted):
            C.run(world(), node_with(SAVES_ENTRIES=False))

    def test_saved_after_it_acts(self):
        # §4.2: saved before it acts on the freeze
        def fork_proof(self, a, b, frm):
            save, self.save_freeze = self.save_freeze, lambda proof: None
            C.Node.fork_proof(self, a, b, frm)
            self.save_freeze = save
            save([a, b])
        fails(self, node_with(fork_proof=fork_proof))

    def test_no_proof_to_the_new_session(self):
        def session(self, peer):
            self.emit("SESSION M %s" % peer)
            self.sessions.append(peer)
            self.send(peer, "HEAD", "5", "E5", "frozen=%d" % (1 if self.m.frozen else 0))
        fails(self, node_with(session=session))

    def test_no_alarm_after_the_restart(self):
        orig = C.Node.status

        def status(self):
            s = orig(self)
            if self.t >= 1:
                s["alarm"] = None
            return s
        fails(self, node_with(status=status))

    def test_carried_removals_lost(self):
        # a restart that keeps the freeze but not F1's carried removal
        def restart(self):
            C.Node.restart(self)
            self.m.carried -= {self.W.charlie2}
        fails(self, node_with(restart=restart))

    def test_reroot_does_not_end_it(self):
        def give(self, name):
            C.Node.give(self, name)
            if name == "RR":
                self.m.frozen = True
        fails(self, node_with(give=give))

    def test_freeze_kept_on_disk_after_the_reroot(self):
        # draft 125: a restart after the re-root shows no alarm; a disk that kept the freeze does not replay to it
        fails(self, node_with(SAVES_REROOT_ENDS_FREEZE=False))

    def test_alarm_stays_after_the_reroot(self):
        # draft 125, §4.2: shown while frozen and no longer
        orig = C.Node.status

        def status(self):
            s = orig(self)
            if self.t >= 4:
                s["alarm"] = "fork (a proof on E5)"
            return s
        fails(self, node_with(status=status))

    def test_replay_to_another_freeze_refused(self):
        # a disk whose freeze names a B that is not the head it replays to: not started from
        def save_freeze(self, proof):
            C.Node.save_freeze(self, proof)
            self.disk["freeze"]["B"] = self.W.chain[4][0]
        with self.assertRaises(C.NotStarted):
            C.run(world(), node_with(save_freeze=save_freeze))

    def test_the_chain_entry_counts(self):
        # §4.1: on a position below the head, the chain's own entry is one of the two bodies. M accepts F1 (its head is
        # then F1), keeps F2 (a second body on E5: frozen), and refuses O, a third
        log = []
        m = C.Node(world(), log).m
        for n in ("F1", "F2", "O"):
            m.give_entry(world().objs[n], n)
        self.assertEqual(log, ["> ACCEPT M F1", "> KEPT M F2", "> FREEZE M E5", "> REFUSE M O"])
        self.assertEqual(sorted(m.label_of[i] for i in m.held_beside), ["F2"])

    def test_the_chain_entry_not_counted(self):
        # the mutant: only bodies kept beside the chain count, so O is kept as a second beside F1
        old = MC.Machine._bodies_at
        MC.Machine._bodies_at = lambda self, prev: sum(1 for s_, _st, _ep in self.held_beside.values() if s_.body.prev == prev)
        try:
            log = []
            m = C.Node(world(), log).m
            for n in ("F1", "F2", "O"):
                m.give_entry(world().objs[n], n)
            self.assertIn("O", [m.label_of[i] for i in m.held_beside])
        finally:
            MC.Machine._bodies_at = old

    def test_keeps_a_third_body(self):
        # control draft 127: a machine with no limit per position keeps O beside the chain
        old = MC.Machine.BODIES_KEPT
        MC.Machine.BODIES_KEPT = 3
        try:
            fails(self, C.Node)
        finally:
            MC.Machine.BODIES_KEPT = old


if __name__ == "__main__":
    unittest.main()
