"""Control draft 79, §5.2 L355: a signer whose working state no longer names its key as active is no longer the signer
(it signs nothing; SUBMIT_RESULT 8, INVITE_SIGNED 1, the alarm), and the backstop: every signature its key makes is
verified under the working state's active key before it is used. Each rule by itself, and the mutations."""

import unittest

from k5pref.cplane import entry as E, noderecs3 as N3, signer as SG
from k5pref.cplane.keys import Hybrid
from k5pref.cplane.tier1 import sign_entry

_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def running(key=None):
    W, chain, st, _p = N3.world(gen())
    S = N3.new_signer(W, chain, st, 1000, [])
    if key is not None:
        S.me = key
    N3.running(S)
    p0_se, p0_st = W.entries[W.p0]
    return W, S, p0_se, p0_st


def standby_switch(W, p0_se, p0_st):
    """§5.3: a two-token re-root on p0 whose state names the standby s2 active (a new standby, the key of seed 45), co-signed
    by s2 itself (the base's standby: §4.3 step 3)."""
    s2 = W.w.hybrids["signer_standby"]
    st = p0_st.copy()
    st.active, st.standby = s2.public, Hybrid(bytes([0x45]) * 32).public
    st.signer_gen += 1
    st.normalise()
    rr = E.Reroot(0, 1200, 0, st, [])
    body = E.Body(W.network_id, (1 << 40) + 1, E.entry_id(p0_se.body.encode()), E.REROOT, rr.encode(), st.hash())
    se, _rec = sign_entry(W.w, p0_st, body, ["tokA", "tokB"])
    msg = E.cosign_message(body.encode(), se.approvals_bytes(), len(se.approvals), None)
    se.cosign_key, se.cosign = 1, s2.sign(b"k5r cosign", msg)
    return E.SignedEntry.decode(se.encode())


class TestNoLongerTheSigner(unittest.TestCase):
    def test_the_standby_switch(self):
        W, S, p0_se, p0_st = running()
        n = S.signatures_made
        self.assertTrue(S.give_reroot(standby_switch(W, p0_se, p0_st), "switch"))
        self.assertTrue(S.not_signer)
        self.assertEqual([a for a, _w in S.alarms], ["not the signer"])
        for _ in range(130):
            self.assertEqual(S.tick([]), [])            # no heartbeat
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        self.assertEqual(N3_code(S, x1), 8)
        self.assertEqual(S.signatures_made, n)           # it signed nothing from the switch on


def N3_code(S, body, via="net"):
    k = len(S.codes)
    S.submit("x", E.SignedEntry.decode(body.encode()), via)
    return S.codes[-1][1] if len(S.codes) > k else 0


class TestBackstop(unittest.TestCase):
    def test_a_co_signature_that_does_not_verify(self):
        """Started with the standby key while its state names s1: the co-signature is not saved, 8, and it stops."""
        W, S, p0_se, p0_st = running(key=gen().w.hybrids["signer_standby"])
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        self.assertEqual(N3_code(S, x1), 8)
        self.assertEqual(S.cosigned, {})
        self.assertTrue(S.not_signer)

    def test_a_start_with_a_key_not_active_signs_no_heartbeat(self):
        W, chain, st, _p = N3.world(gen())
        S = N3.new_signer(W, chain, st, 1000, [])
        S.me = gen().w.hybrids["signer_standby"]
        S.start(False)
        S.on_head("hub", chain[-1][1], chain[-1][0])
        S.on_held_end("hub")
        S.time_done = True
        out = []
        for _ in range(5):
            out += S.tick(["hub"])
        self.assertEqual(out, [])
        self.assertEqual(S.signed, [])
        self.assertTrue(S.not_signer)


class TestMutants(unittest.TestCase):
    def _fails(self, cls, attr, new, row):
        old = getattr(cls, attr)
        setattr(cls, attr, new)
        try:
            with self.assertRaises(AssertionError):
                row()
        finally:
            setattr(cls, attr, old)

    def test_old_signer_keeps_heartbeating(self):
        """Mutant: the old signer keeps heartbeating after the standby's switch (no comparison at the re-root)."""
        orig = SG.Signer.give_reroot

        def no_compare(self, se, name):
            r = orig(self, se, name)
            self.not_signer = False
            self.alarms = [a for a in self.alarms if a[0] != "not the signer"]
            return r
        self._fails(SG.Signer, "give_reroot", no_compare,
                    TestNoLongerTheSigner("test_the_standby_switch").test_the_standby_switch)

    def test_unverified_co_signature_saved(self):
        """Mutant: a signature that does not verify is saved as the stored co-signature."""
        def unchecked(self, se):
            msg = E.cosign_message(se.body.encode(), se.approvals_bytes(), len(se.approvals), se.device_sig)
            se.cosign_key, se.cosign = 1, self.me.sign(b"k5r cosign", msg)
            self.cosigned[E.entry_id(se.body.encode())] = se.cosign
            return True
        self._fails(SG.Signer, "_cosign", unchecked,
                    TestBackstop("test_a_co_signature_that_does_not_verify").test_a_co_signature_that_does_not_verify)

    def test_a_start_with_a_key_not_active_signs(self):
        """Mutant: no backstop on heartbeats: a signer started with a key that is not active signs."""
        from k5pref.cplane import objects as O

        def unchecked(self):
            self.since_hb = self.time
            hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, self.time, self.head[0], self.head[1])
            self.signed.append((self.time, hb))
            return hb
        self._fails(N3.NodeSigner, "_sign", unchecked,
                    TestBackstop("test_a_start_with_a_key_not_active_signs_no_heartbeat")
                    .test_a_start_with_a_key_not_active_signs_no_heartbeat)


if __name__ == "__main__":
    unittest.main()
