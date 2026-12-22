"""Job 78 part 2: control group A as records, and a mutation aimed at each harm."""

import unittest

from k5pref.cplane import entry as E, groupa78 as M, keys as K, machine as MC, objects as O, signer as SG, state as ST
from k5pref.primitives import p256


class TestRecords(unittest.TestCase):
    def test_each(self):
        for f in M.RECORDS:
            f()


class TestCommitted(unittest.TestCase):
    def test_the_file(self):
        import os
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            M.main(d)
            with open(os.path.join(d, "audit78-group-a.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "audit78-group-a.json")) as b:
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

    def test_a_high_s_p256_signature_accepted(self):
        orig = p256.verify

        def lax(pk, digest, sig):
            if len(sig) == 64:
                s = int.from_bytes(sig[32:], "big")
                if s > p256.HALF_N:
                    sig = sig[:32] + (p256.n - s).to_bytes(32, "big")
            return orig(pk, digest, sig)
        self._fails([(p256, "verify", lax)], M.c1_signature_edges)

    def test_a_hybrid_with_one_bad_half_accepted(self):
        from k5pref.primitives import ed25519, mldsa

        def either(public, label, obj, sig):
            m = label + obj
            return ed25519.verify(public[:32], m, sig[:64]) or mldsa.verify(public[32:], m, sig[64:], b"")
        self._fails([(K, "hybrid_verify", either), (E, "hybrid_verify", either), (O, "hybrid_verify", either)],
                    M.c1_2_hybrid_halves)

    def test_a_malformed_state_taken(self):
        self._fails([(ST, "check_well_formed", lambda s: s), (E, "check_well_formed", lambda s: s),
                     (M, "check_well_formed", lambda s: s)], M.c3_malformed_states)

    def test_a_notice_dropped_across_a_held_reroot(self):
        self._fails([(MC.Machine, "_notice_survives", lambda self, n, epoch, rr: n["epoch"] == epoch)],
                    M.cn36_notice_across_a_held_reroot)

    def test_a_pass_honoured_before_its_catch_up(self):
        """The mutant takes the pass's head as held without fetching it, and judges against the state it has."""
        self._fails([(MC.Machine, "catch_up_for_pass", lambda self, head, fetch, label: self.chain.__setitem__(head, 0))],
                    M.cn56_pass_catch_up)

    def test_a_signer_still_signing_after_a_reroot_drops_its_key(self):
        orig = SG.Signer.give_reroot

        def keeps(self, se, name):
            r = orig(self, se, name)
            self.not_signer = False
            return r
        self._fails([(SG.Signer, "give_reroot", keeps)], M.c5_18_not_the_signer)

    def test_a_pass_kept_after_a_restart_or_reroot(self):
        self._fails([(MC.Machine, "_end_all_passes", lambda self: None)], M.cn121_pass_and_notice_at_restart)

    def test_counts_from_the_entrys_own_state(self):
        orig = E.required_tokens

        def from_new(parent, ct, ch):
            try:
                return orig(ST.apply_change(parent, ct, ch), ct, ch)
            except (ST.Rejected, ST.Malformed):
                return orig(parent, ct, ch)
        self._fails([(E, "required_tokens", from_new)], M.c2_17_counts_from_the_parent)

    def test_any_binding_counter(self):
        self._fails([(ST, "binding_counter_ok", lambda cur, c: True)], M.c2_24_binding_counter)

    def test_erased_before_saved(self):
        def wrong_order(self, se, new, old):
            self.erase_removed([p for p in new.removed if p not in old.removed])
            self._advance(se, new)
            self.save_head()
        self._fails([(MC.Machine, "_commit", wrong_order)], M.cn26_crash)

    def test_an_entry_before_its_parent_refused(self):
        self._fails([(MC.Machine, "wait_for_parent", lambda self, se, label: False)], M.cn117_cn118_orders)

    def test_a_reroot_leaving_out_a_lifted_id_cosigned(self):
        orig = SG.Signer._submit_reroot

        def no_lifted(self, name, se):
            self.state.lifted = []
            return orig(self, name, se)
        self._fails([(SG.Signer, "_submit_reroot", no_lifted)], M.cn119_lifted)

    def test_a_reroot_with_another_base_epoch_cosigned(self):
        orig = SG.Signer._submit_reroot

        def any_base(self, name, se):
            from k5pref.cplane.entry import Reroot
            self.base_epoch = Reroot.decode(se.body.change).base_epoch
            return orig(self, name, se)
        self._fails([(SG.Signer, "_submit_reroot", any_base)], M.cn93_cn52_signer_reroots)

    def test_the_standby_signing_twice_for_one_prev(self):
        def unbound(self, se):
            msg = E.cosign_message(se.body.encode(), se.approvals_bytes(), len(se.approvals), None)
            return self.key.sign(b"k5r cosign", msg)
        self._fails([(SG.StandbyMedium, "cosign", unbound)], M.cn93_cn52_signer_reroots)

    def test_a_malformed_veto_list_taken(self):
        orig = E.Reroot.decode.__func__

        def lax(cls, b):
            from k5pref.cplane.state import Reader, decode_state
            r = Reader(b)
            flags, time, base_epoch, n = r.u(1), r.u(8), r.u(8), r.u(1)
            pairs = [(r.take(34), r.take(34)) for _ in range(n)]
            return E.Reroot(flags, time, base_epoch, decode_state(b[18 + 68 * n:]), pairs)
        self._fails([(E.Reroot, "decode", classmethod(lax))], M.cn114_veto_lists)

    def test_an_invite_cosigned_before_catch_up(self):
        orig = SG.Signer.invite_sign

        def eager(self, b):
            self.caught_up = True
            return orig(self, b)
        self._fails([(SG.Signer, "invite_sign", eager)], M.c9_2_invite_conditions)

    def test_a_malformed_reroot_raises_no_alarm(self):
        """Control draft 94: the conflict alarm raised for a re-root refused for its keys, its form or step 1, and not for
        one refused for its state at step 4 (not well formed, a bad veto list)."""
        def keys_only(self, se, label):
            held_max = max([(ep, i) for i, ep in self.chain.items()]
                           + [(ep, i) for i, (_s, _st, ep) in self.held_beside.items() if ep is not None])
            try:
                rr = E.accept_reroot_two_tokens(self.base, held_max, self.network_id, se)
            except ST.Malformed as e:
                self.emit("REFUSE", label, "§4.3: %s" % e)
                return
            except ST.Rejected as e:
                self.emit("REFUSE", label, "§4.3: %s" % e)
                self._conflict_alarm(se, label)
                return
            self._apply_reroot(se, rr, label)
        self._fails([(MC.Machine, "_reroot", keys_only)], M.c3_malformed_states)
        self._fails([(MC.Machine, "_reroot", keys_only)], M.cn114_veto_lists)

    def test_the_alarm_twice_for_one_reroot(self):
        orig = MC.Machine._conflict_alarm

        def twice(self, se, label):
            orig(self, se, label)
            self.alarmed = []
            orig(self, se, label)
        self._fails([(MC.Machine, "_conflict_alarm", twice)], M.cn114_veto_lists)


if __name__ == "__main__":
    unittest.main()
