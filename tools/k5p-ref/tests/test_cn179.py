"""Control drafts 121 and 122: CN179 (a heartbeat that comes before its entry is kept, §6.2), with mutations."""

import unittest

from k5pref.cplane import cn179 as C, objects as O, timecase as T

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def fails(test, patches, fn=None):
    fn = fn or (lambda: C.check(C.run(world())))
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


TM = T.TimeMachine


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn179()
        self.assertEqual([k for k in rec["cases"]], ["(a)", "(b)", "(c)", "(d)", "(e)", "(f)", "(g)"])


class TestMutants(unittest.TestCase):
    """Each mutant breaks the case named; the whole record's check fails."""

    def run_one(self, key, sub, *evs):
        r = C.Run(world())
        for e in evs:
            r.at(*e)
        return r.result()

    def test_no_slot(self):
        # draft 120's machine: refused at step 3 and lost; (a) needs a second heartbeat
        fails(self, [(TM, "_may_keep", lambda self, h, held, i: False)])
        orig = TM._may_keep
        TM._may_keep = lambda self, h, held, i: False
        try:
            x = self.run_one("(a)", None, (0, "give", "B1"), (0.2, "give", "R"))
        finally:
            TM._may_keep = orig
        end = x["trace"][-1]
        self.assertEqual((end["top"], end["a heartbeat accepted since the start or the last re-root"], end["direct lease holds"]),
                         (10000, False, False))

    def test_any_takes_the_slot(self):
        # (b): B1 at 2 s would take the slot from B2
        def keep(self, b, label, via, i):
            self.kept = None
            self.kept = (bytes(b), via, self._t(), i, label)
            self.emit("KEEP M", label)
        fails(self, [(TM, "_keep", keep)])

    def test_expiry_at_150(self):
        fails(self, [(T, "KEEP_FOR", 149)])          # (c) R at 150 s: B1 already gone

    def test_expiry_after_151(self):
        fails(self, [(T, "KEEP_FOR", 151)])          # (c) R at 151 s: B1 still kept

    def test_restart_keeps_it(self):
        orig = TM.restart

        def restart(self):
            k = self.kept
            self.kept = None
            orig(self)
            self.kept = k
        fails(self, [(TM, "restart", restart)])     # (d)

    def test_restart_keeps_sync(self):
        # draft 122, §8.2: Synced or Behind is not saved; a machine kept Behind across the restart fails (d)
        orig = TM.restart

        def restart(self):
            s = (self.sync, self.shown_max, set(self.asked))
            orig(self)
            self.sync, self.shown_max, self.asked = s
        fails(self, [(TM, "restart", restart)])

    def test_head_for_a_reroot(self):
        # draft 122, §8.2: a re-root makes the machine Synced by its own row and no HEAD is sent; one sent fails (a)
        orig = TM.give_reroot

        def give_reroot(self, b, label):
            was = self.sync
            orig(self, b, label)
            if was == "Behind":
                self.heads_sent.append(self._t())
        fails(self, [(TM, "give_reroot", give_reroot)])

    def test_e5_adds_the_second_hub(self):
        # K5net, on the replay: M's hub list [ha, hb] is E5's state; a chain on CV2's e5 has one hub
        w = world()
        self.assertEqual(sorted(h.peer_id for h in w.st5.hubs), sorted([w.ha_pid, w.hb_rec.peer_id]))
        self.assertEqual(len(w.g.chain["e5"][1].hubs), 1)
        self.assertEqual(w.ids[5], C.E.entry_id(w.e5.body.encode()))
        self.assertEqual((w.e5.body.epoch, w.e5.body.change_type, w.e5.body.prev), (5, 0x05, w.ids[4]))
        rec = C.cn179()
        self.assertEqual(rec["M's hubs (E5's state)"]["hb"], w.hb_rec.peer_id.hex())
        self.assertEqual(rec["objects"]["E5"]["entry_id"], w.ids[5].hex())

    def test_judged_again_kept_whatever(self):
        # (e): B1, refused at step 2 after R', stays in the slot
        orig = TM._rejudge

        def rejudge(self):
            k = self.kept
            orig(self)
            if k is not None and self.kept is None and self.last_hb_at is None:
                self.kept = k
        fails(self, [(TM, "_rejudge", rejudge)])

    def test_judged_again_dropped_when_still_not_held(self):
        # (f): B3, judged again after E6, dropped instead of staying
        orig = TM._judge

        def judge(self, b, label, via, again):
            r = orig(self, b, label, via, again)
            return None if r == "stays" else r
        fails(self, [(TM, "_judge", judge)])

    def test_not_judged_after_an_ordinary_entry(self):
        # (f): only a re-root makes it judged again
        orig = TM.give_entry

        def give_entry(self, b, label):
            self._rejudge = lambda: None
            try:
                orig(self, b, label)
            finally:
                del self._rejudge
        fails(self, [(TM, "give_entry", give_entry)])

    def test_kept_before_the_signature(self):
        # (g) first: step 2 not asked at arrival, so B1 with a changed bit is kept
        orig = O.heartbeat_check

        def check(hb, nid, gen, active):
            r = orig(hb, nid, gen, active)
            return r if r is not None else O.heartbeat_step1(hb, nid)
        fails(self, [(O, "heartbeat_check", check)])

    def test_signature_before_the_issued(self):
        # (g) second: the signature verified before the drop for its issued (draft 120's literal order)
        fails(self, [(TM, "_cheap_drop", lambda self, i, via, label: False)])

    def test_kept_whatever_its_issued(self):
        fails(self, [(TM, "_cheap_drop", lambda self, i, via, label: False),
                     (TM, "_may_keep", lambda self, h, held, i: not held and h["epoch"] > self.head_epoch)])

    def test_kept_at_an_epoch_not_above(self):
        # (g) third: kept although its epoch is not above the head's
        fails(self, [(TM, "_may_keep", lambda self, h, held, i: not held and h["epoch"] >= self.head_epoch and i > self.top)])

    def test_kept_counted_as_accepted(self):
        # (a): kept, it moves top
        orig = TM._keep

        def keep(self, b, label, via, i):
            orig(self, b, label, via, i)
            self.top = i
        fails(self, [(TM, "_keep", keep)])

    def test_shown_only_when_not_dropped(self):
        # (g) second: a heartbeat dropped for its issued shows its epoch all the same (§8.2, draft 121)
        orig = TM._shown
        fails(self, [(TM, "_shown", lambda self, h, via: orig(self, h, via) if h["issued"] > self.top else None)])

    def test_never_shown(self):
        fails(self, [(TM, "_shown", lambda self, h, via: None)])

    def test_q_cn179_1_other_reading(self):
        """Control draft 122 (§6.2: judged again it shows nothing again): shown again when judged again, B1 after R' (in (e)) names R, a head M does not hold, at
        M's own epoch 6: a walk would start with ha. The record reads it the other way."""
        orig = TM._judge

        def judge(self, b, label, via, again):
            if again:
                h = O.heartbeat_step1(b, self.network_id)
                if h is not None:
                    self._shown(h, via)
            return orig(self, b, label, via, again)
        TM._judge = judge
        try:
            x = self.run_one("(e)", None, (0, "give", "B1"), (0.2, "give", "R'"), (1, "give", "E7'"))
        finally:
            TM._judge = orig
        self.assertEqual([w[2] for w in x["walks started (t, head, with)"]], ["ha"])
        fails(self, [(TM, "_judge", judge)])


class TestSlot(unittest.TestCase):
    """The parts of the rule no case of the row shows."""

    def fresh(self):
        r = C.Run(world())
        return r, r.m

    def test_newer_accepted_empties_it(self):
        r, m = self.fresh()
        r.at(0, "give", "B1")
        self.assertEqual(m.kept[4], "B1")
        hb = O.heartbeat(world().k1, world().nid, 1, 10100, 5, world().ids[5])
        m.give_heartbeat(hb, "Hnew", via="ha")
        self.assertIsNone(m.kept)
        self.assertEqual(r.log[-2:], ["> ACCEPT M Hnew", "> EMPTIED M B1"])

    def test_older_accepted_leaves_it(self):
        r, m = self.fresh()
        r.at(0, "give", "B1")
        hb = O.heartbeat(world().k1, world().nid, 1, 9500, 5, world().ids[5])
        m.give_heartbeat(hb, "Hold", via="ha")
        self.assertEqual((m.top, m.kept[4]), (9500, "B1"))

    def test_kept_is_not_handed_nor_counted(self):
        r, m = self.fresh()
        before = (m.top, m.est, m.saved_est, m.last_hb_at)
        r.at(0, "give", "B1")
        self.assertEqual(m.hand(), world().objs["H0"][1])
        self.assertEqual((m.handed, m.rearmed), ({}, False))
        self.assertEqual((m.top, m.est, m.saved_est, m.last_hb_at), before)

    def test_kc_reasons_kept(self):
        # the cost order keeps rule 7's own reasons, in the old order, for one equal to top it does not count
        r, m = self.fresh()
        hb = O.heartbeat(world().k1, world().nid, 1, 9000, 5, world().ids[5])
        m.give_heartbeat(hb, "Heq", via="ha")
        self.assertEqual([w for _o, w in m.why], [
            "§6.3 rule 7: no re-arm now (a heartbeat accepted or a re-root applied since the start)",
            "§6.2 step 4: issued not above top"])
        self.assertEqual((m.verified, m.unverified), ([], ["Heq"]))


if __name__ == "__main__":
    unittest.main()
