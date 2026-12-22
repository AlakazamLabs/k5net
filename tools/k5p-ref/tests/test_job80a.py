"""Job 80 part 1: control group C (the signer's start and records) and D as records, with a mutation aimed at each
stall or lost recovery."""

import unittest

from k5pref.cplane import groupc80 as M, machine as MC, noderecs3 as N3, results as R, signer as SG
from k5pref.cplane.state import Malformed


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
            with open(os.path.join(d, "audit80-signer.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "audit80-signer.json")) as b:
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

    def test_a_head_named_but_never_fetched(self):
        """The brief's: the signer takes a hub's HEAD and waits for nothing it names."""
        orig = N3.NodeSigner.on_head

        def no_wait(self, hub, epoch, head_id):
            out = orig(self, hub, epoch, head_id)
            self.pending.pop(head_id, None)
            self._check_caught_up()
            return out
        self._fails([(N3.NodeSigner, "on_head", no_wait)], M.cn48_invented_heads)
        self._fails([(N3.NodeSigner, "on_head", no_wait)], M.cn59_heads_and_parts)

    def test_a_signer_that_cannot_use_its_key_but_carries_on(self):
        """The brief's: its heartbeats signed, and its submissions co-signed, while its key cannot be used."""
        orig_sign, orig_submit = N3.NodeSigner._sign, SG.Signer.submit

        def sign(self):
            k, self.key_ok = self.key_ok, True
            try:
                return orig_sign(self)
            finally:
                self.key_ok = k
        self._fails([(N3.NodeSigner, "_sign", sign)], M.c5_5_key_unusable)

        def submit(self, name, se, via):
            k, self.key_ok = self.key_ok, True
            try:
                return orig_submit(self, name, se, via)
            finally:
                self.key_ok = k
        self._fails([(SG.Signer, "submit", submit)], M.c5_5_key_unusable)

    def test_positions_not_kept(self):
        orig = SG.Signer.submit

        def forgets(self, name, se, via):
            r = orig(self, name, se, via)
            self.positions = {}
            return r
        self._fails([(SG.Signer, "submit", forgets)], M.cn102_records)

    def test_a_veto_that_voids_nothing(self):
        self._fails([(SG.Signer, "give_veto", lambda self, vb, rec: None)], M.cn74_thief)

    def test_the_heartbeat_at_once_at_time(self):
        orig = SG.Signer._submit_reroot

        def at_time(self, name, se):
            r = orig(self, name, se)
            if getattr(self, "hb_issued", None) is not None:
                self.hb_issued -= 1
            return r
        self._fails([(SG.Signer, "_submit_reroot", at_time)], M.c6_13_heartbeat_at_once)

    def test_a_members_head_waited_for(self):
        orig = N3.NodeSigner.on_head

        def any_sender(self, hub, epoch, head_id):
            if hub not in self.hubs:
                self.hubs = list(self.hubs) + [hub]
            return orig(self, hub, epoch, head_id)
        self._fails([(N3.NodeSigner, "on_head", any_sender)], M.cn48_invented_heads)

    def test_a_failing_hub_never_ignored(self):
        self._fails([(N3, "FAILS", 99)], M.cn59_heads_and_parts) if hasattr(N3, "FAILS") else \
            self._fails([(SG, "FAILS", 99)], M.cn59_heads_and_parts)

    def test_the_other_branch_holding_it_up(self):
        orig = N3.NodeSigner.on_entry

        def not_next(self, hub, name, se, new):
            if se.body.prev != self.head[1]:
                return "not next"
            return orig(self, hub, name, se, new)
        self._fails([(N3.NodeSigner, "on_entry", not_next)], M.cn49_frozen_fleet)

    def test_a_heartbeat_before_any_hub(self):
        self._fails([(N3.NodeSigner, "may_sign_heartbeat", lambda self: True)], M.c5_12_no_hub)

    def test_a_status_without_its_keys(self):
        orig = MC.Machine.suspensions_status
        self._fails([(MC.Machine, "suspensions_status", lambda self: [(a, b, "", d) for a, b, _c, d in orig(self)])],
                    M.c7_10_status)

    def test_an_unlisted_code_malformed(self):
        orig = R.decode

        def strict(frame, body):
            r = orig(frame, body)
            if not r.listed:
                raise Malformed("unlisted code")
            return r
        self._fails([(R, "decode", strict)], M.c8_3_result_codes)


if __name__ == "__main__":
    unittest.main()
