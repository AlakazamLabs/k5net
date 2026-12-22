"""Job 78 part 3: control group B as records, and a mutation aimed at each harm."""

import unittest

from k5pref import scenarios as SC
from k5pref.cplane import carriage as CA, groupb78 as M, join as J, logcase as LC, machine as MC, objects as O, rc as RC
from k5pref.cplane import signer as SG, state as ST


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
            with open(os.path.join(d, "audit78-group-b.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "audit78-group-b.json")) as b:
                self.assertEqual(a.read(), b.read())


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

    def test_a_walk_past_64_steps(self):
        self._fails([(LC.WalkLimits, "STEPS", 66)], M.cn122_branch)

    def test_a_walk_that_keeps_everything(self):
        self._fails([(LC.WalkLimits, "arrive", lambda self, peer, eid: True)], M.cn28_invented)

    def test_a_walk_with_no_rounds(self):
        self._fails([(LC.WalkLimits, "ROUND", 0)], M.cn28_invented)

    def test_no_verification_budget(self):
        self._fails([(MC.Machine, "take_verification", lambda self, session: True)], M.c8_17_verifications)

    def test_signatures_before_the_cheap_tests(self):
        self._fails([(MC.Machine, "cheap_refusal", lambda self, b: None)], M.c8_17_verifications)

    def test_a_65th_live_invite_held(self):
        self._fails([(J.HubJoin, "full", lambda self, live: False)], M.cn15b_invites)

    def test_a_lease_out_of_range_taken(self):
        self._fails([(ST, "LEASE_MIN", 0), (ST, "LEASE_MAX", 1 << 31)], M.c3_16_leases)

    def test_a_result_that_keeps_its_pairs(self):
        orig = CA.Carriage.result

        def keeps(self, rid, frm, now):
            saved = dict(self.pairs)
            out = orig(self, rid, frm, now)
            self.pairs.update(saved)
            return out
        self._fails([(CA.Carriage, "result", keeps)], M.cn142_one_body_two_members)

    def test_bindings_without_a_limit(self):
        self._fails([(SG, "BINDING_EVERY", 0)], M.cn45_bindings)

    def test_a_door_open_to_everything(self):
        self._fails([(SC, "door_in_takes", lambda ct, body: True)], M.c7_5_door)

    def test_a_door_that_drops_held_end(self):
        self._fails([(SC, "door_from_hub_takes", lambda ct, body: ct in SC.DOOR_FROM_HUB and ct != 0x2B
                      and not (ct == 0x27 and body[:1] != b"\x01"))], M.c7_5_door)

    def test_every_frame_on_a_restricted_session(self):
        self._fails([(RC, "carried", lambda ct, kind: True)], M.c8_1_rc)

    def test_a_fork_proof_in_any_order(self):
        def lax(b):
            r = ST.Reader(b)
            return r.take(r.u(4)), r.take(r.u(4))
        self._fails([(O, "fork_proof_decode", lax)], M.c8_5_fork_proof_order)

    def test_one_peer_filling_the_slots(self):
        self._fails([(M.LargeFetch, "may_start", lambda self, peer: len(self.fetching) < 4)], M.cn38_slots)


if __name__ == "__main__":
    unittest.main()
