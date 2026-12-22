"""Job 80 part 2: control group C, the machine side, as records (C4.6, C4.9, CN103, CN38's first part, C3.15, CN79, and
CN39's node-fetch-300k), with a mutation aimed at each rule."""

import unittest

from k5pref.cplane import groupc80b as M, joinfetch as JF, logcase as LC, nodesync as NS, rerootcase as RC
from k5pref.cplane import negbytes as NB
from k5pref.cplane import entry as E


class TestRecords(unittest.TestCase):
    def test_each(self):
        for f in M.RECORDS:
            f()

    def test_the_file(self):
        import os
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            M.main(d)
            with open(os.path.join(d, "audit80-machine.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "audit80-machine.json")) as b:
                self.assertEqual(a.read(), b.read())


def cn39():
    from k5pref.cplane.join import World, honest_run
    from k5pref.cplane.tier1 import Gen
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    g = Gen(os.path.join(here, "cases", "control"))
    W = World(g, g.run())
    comp = honest_run(W)[4]
    return JF.node_fetch(W, comp, big=True, lose=(), numbers=JF.HUGE_NUMBERS)


class TestCN39(unittest.TestCase):
    def test_the_record(self):
        r = cn39()
        self.assertEqual(r["record"], "node-fetch-300k")
        import os
        import json
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "vectors", "control", "node", "node-fetch-300k.json")) as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(r)))

    def test_a_large_entry_sent_whole(self):
        """Mutation: the hub sends the 300 KB re-root as one ENTRY on the join session, not announced and fetched."""
        orig = JF.FetchHub._send_entry

        def whole(self, name):
            b = dict(self.chain)[name]
            self.site.send("hub", "joiner", "ENTRY", name, b)
        JF.FetchHub._send_entry = whole
        try:
            with self.assertRaises(AssertionError):
                cn39()
        finally:
            JF.FetchHub._send_entry = orig


class TestMutants(unittest.TestCase):
    def _fails(self, patches, record):
        old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
        for obj, attr, new in patches:
            setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            for obj, attr, v in old:
                setattr(obj, attr, v)

    # C4.6
    def test_a_heartbeat_that_starts_no_walk(self):
        def epoch_only(self, x, frm, epoch, head):
            if x.sync != "Frozen" and epoch > x.epoch:
                self.on_epoch(x, frm, epoch, head, "a heartbeat")
        self._fails([(NS.Site, "on_HEARTBEAT", epoch_only)], M.c4_6_heartbeat_walk)

    # C4.9
    def test_a_walk_that_goes_below_the_last_reroot(self):
        self._fails([(LC.LogMachine, "_walk_above_reroot", lambda self, se: True)], M.c4_9_walk_end)

    def test_a_walk_that_ends_and_keeps_its_entries(self):
        def keeps(self, why, dropped):
            self.emit("WALKEND", self.name, "(%s)" % why, "dropped=" + (",".join(dropped) or "-"))
        self._fails([(LC.LogMachine, "_walk_dropped", keeps)], M.c4_9_walk_end)

    def test_a_walk_idle_a_second_too_long(self):
        self._fails([(LC.WalkLimits, "IDLE", 601)], M.c4_9_walk_end)

    def test_a_walk_that_outlives_its_session(self):
        self._fails([(LC.LogMachine, "session_end", lambda self, peer="peer": None)], M.c4_9_walk_end)

    # CN103
    def _head_frame(self, skip):
        def head_frame(self, name, fetched):
            if not self._holds_bytes(name):
                if not fetched:
                    self.unfetched[name] = self.unfetched.get(name, 0) + 1
                    self.emit("UNFETCHED", self.name, name)
                    if skip == "unfetched":
                        self.emit("ALARM", self.name, "conflict", name)
                    return
                if name != self.head and name not in self.held:
                    self.deliver(name)
            if (self._holds_bytes(name) and name != self.base_name
                    and (skip == "had_last" or name not in self.had_last)
                    and (skip == "held" or name not in self.held)
                    and (skip == "alarmed" or name not in self.alarmed)):
                self.alarmed.add(name)
                self.emit("ALARM", self.name, "conflict", name)
        return head_frame

    def test_a_head_naming_a_held_reroot_alarms(self):
        self._fails([(RC.Machine, "head_frame", self._head_frame("held"))], M.cn103_heads)

    def test_a_reroot_it_went_through_alarms(self):
        self._fails([(RC.Machine, "head_frame", self._head_frame("had_last"))], M.cn103_heads)

    def test_the_alarm_twice(self):
        self._fails([(RC.Machine, "head_frame", self._head_frame("alarmed"))], M.cn103_heads)

    def test_an_undelivered_reroot_alarms(self):
        self._fails([(RC.Machine, "head_frame", self._head_frame("unfetched"))], M.cn103_heads)

    # CN38 (C8.11)
    def test_a_fetch_tied_to_the_wrong_entry(self):
        """The brief's: the fetch is tied to the first announcer's session, so a second announcer of the same entry_id
        is not remembered, and the fetch is given up when the first is slow."""
        orig = NB.Fetcher.announce

        def tied(self, sender, entry_id, length, reroot_above_head=False):
            if entry_id in self.fetching:
                return None
            return orig(self, sender, entry_id, length, reroot_above_head)
        self._fails([(NB.Fetcher, "announce", tied)], M.cn38_slow_announcer)

    def test_waiting_on_a_slow_announcer(self):
        self._fails([(NB.Fetcher, "change_peer", lambda self, eid: None)], M.cn38_slow_announcer)

    # C3.15
    def test_a_machine_back_after_a_rotation_that_never_catches_up(self):
        """The brief's: it keeps addressing the rotated hub and tries no other."""
        self._fails([(M.Away, "next_hubs", lambda self, failed: [h for h in self.order[:1] if h not in failed])],
                    M.c3_15_hub_rotation)

    def test_the_old_key_kept_for_ever(self):
        self._fails([(M, "OLD_KEY_S", 10 ** 9)], M.c3_15_hub_rotation)

    # CN79
    def test_the_veto_back_to_its_sender(self):
        def everyone(self, vb, came_on):
            for s in self.sessions:
                self.send("hub", s, "OBJECTION (the veto)", 0x1A, vb)
        self._fails([(M.DoorHub, "pass_on", everyone)], M.cn79_approver_door)

    def test_the_veto_kept_and_not_passed_on(self):
        self._fails([(M.DoorHub, "pass_on", lambda self, vb, came_on: None)], M.cn79_approver_door)

    def test_get_held_without_the_held_reroot(self):
        def bare(self, nonce):
            body = RC.held_end(nonce, self.m.base_id, [], [], [])
            self.send("hub", "alpha (the door)", "HELD_END", 0x2B, body)
            return body
        self._fails([(M.DoorHub, "answer_get_held", bare)], M.cn79_approver_door)

    def test_a_submit_taken_on_the_door(self):
        self._fails([(M, "door_in_takes", lambda ctype, body: True)], M.cn79_approver_door)

    # C3.7 (draft 93)
    def test_a_reroots_gen_held_to_its_base(self):
        """Mutation: the check job 78 removed (T2-KB-12): a re-root's gen must be its base's."""
        orig = E.accept_reroot

        def held(base, held_max, network_id, se, *a, **kw):
            rr, form = orig(base, held_max, network_id, se, *a, **kw)
            if rr.state.signer_gen != base.signer_gen:
                raise E.Rejected("gen")
            return rr, form
        self._fails([(E, "accept_reroot", held)], M.c3_7_gen)

    def test_entry_0s_gen_not_judged(self):
        orig = E.decode_state

        def one(b):
            st = orig(b)
            st.signer_gen = 1
            return st
        self._fails([(E, "decode_state", one)], M.c3_7_gen)


if __name__ == "__main__":
    unittest.main()
