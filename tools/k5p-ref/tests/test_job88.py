"""Job 88: the makers' resends (node-makers) and GET_HELD at a hold's end on a clock (node-held-clocked), with the
mutations aimed at each harm."""

import unittest

from k5pref.cplane import heldcase as HC, heldclock as H, makers as M, signer as SG


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestRecords(unittest.TestCase):
    def test_makers(self):
        for f in (M.case_submit_result_lost, M.case_submit_signer_out_of_reach, M.case_submit_lost_twice_on_the_way,
                  M.case_invite_sign_result_lost):
            f()

    def test_held(self):
        H.held_clocked()
        H.held_heads()


class TestCommitted(unittest.TestCase):
    def test_the_files(self):
        import os
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            M.main(d)
            H.main(d)
            for name in ("node-makers.json", "node-held-clocked.json", "node-held-heads.json"):
                with open(os.path.join(d, name)) as a, open(os.path.join(here, "vectors", "control", "node", name)) as b:
                    self.assertEqual(a.read(), b.read(), name)


class TestMakersMutants(unittest.TestCase):
    def test_no_resend(self):
        fails(self, [(M.Maker, "tick", lambda self, t, send: None)], M.case_submit_result_lost)

    def test_never_abandoned(self):
        orig = M.Maker.tick

        def forever(self, t, send):
            for k, v in self.out.items():
                if v[1] is None:
                    v[1] = t
                    v[2] = [4]
            return orig(self, t, send)
        fails(self, [(M.Maker, "tick", forever)], M.case_submit_signer_out_of_reach)

    def test_the_carrier_resends(self):
        orig = M.Net.send_from_maker

        def also(self, t, kind, rid, body):
            orig(self, t, kind, rid, body)
            if kind != "INVITE_END" and self.s_up(t):
                self.emit(t, "SEND H S %s (the hub on its own)" % kind)      # a carrier that sends it again itself
                self.at_signer.append((t, kind))
                self.signer_answer(kind, body)
        fails(self, [(M.Net, "send_from_maker", also)], M.case_submit_result_lost)

    def test_a_repeat_not_given_the_same_answer(self):
        orig = SG.Signer.submit

        def forgets(self, name, se, via):
            self.cosigned = {}                       # the stored co-signature not used for a body submitted again
            return orig(self, name, se, via)
        fails(self, [(SG.Signer, "submit", forgets)], M.case_submit_result_lost)


class TestHeldMutants(unittest.TestCase):
    def test_no_resend(self):
        def once(self, hub, why):
            self.ask(hub, why)
            self.series[hub] = [None, []]
        fails(self, [(H.ClockedHeld, "start_series", once)], H.held_clocked)

    def test_the_same_nonce_again(self):
        orig = HC.Machine.ask

        def same(self, hub, send):
            if hub in self.nonce:
                self.nonce[hub] -= 1                 # a resend under the nonce it sent before
            return orig(self, hub, send)
        fails(self, [(HC.Machine, "ask", same)], H.held_clocked)

    def test_no_head_round_trigger(self):
        orig = H.ClockedHeld.__init__

        def no_heads(self, hubs, lost_until, silent, heads, log):
            orig(self, hubs, lost_until, silent, [], log)
        fails(self, [(H.ClockedHeld, "__init__", no_heads)], H.held_clocked)

    def test_asked_after_applied(self):
        fails(self, [(H.ClockedHeld, "waits_for", lambda self, hub: hub not in self.m.counts.get("R", set()))],
              H.held_clocked)

    def test_a_head_within_7_s_of_the_last_ask_starts_one(self):
        """Control draft 102 (CN170 (b)): HEADs at 103, 110 and 114 s would each start a series."""
        fails(self, [(H.ClockedHeld, "head_starts", lambda self, hub: self.waits_for(hub))], H.cn170_b)

    def test_a_head_during_the_repeats_starts_one_only_after(self):
        """A HEAD that waits only for the repeats to end (the draft-97 reading): 110 and 114 s would start one."""
        fails(self, [(H.ClockedHeld, "head_starts",
                      lambda self, hub: self.waits_for(hub) and (hub not in self.series or self.series[hub][0] is None))],
              H.cn170_b)

    def test_asked_by_the_askers_clock(self):
        """Asked again each 60 s of m1's own clock (the other reading of draft 97's row): (c) would ask hb and hc."""
        orig = H.ClockedHeld.second

        def minute(self):
            orig(self)
            if self.t > H.HOLD_END and (self.t - H.HOLD_END) % 60 == 0:
                for hub in self.hubs:
                    if self.waits_for(hub):
                        self.start_series(hub, "m1's own minute")
        fails(self, [(H.ClockedHeld, "second", minute)], H.cn170_c)


if __name__ == "__main__":
    unittest.main()
