"""The node records node-submission, node-signer-restart and node-signer-fork (CN151, control draft 68): each as committed,
and mutations of the spec that fail it; and control draft 68's rule at the signer by itself (§5.1 L332: code 10, its
place among the checks, heartbeats going on, the healing re-root)."""

import json
import os
import unittest

from k5pref.cplane import carriage as CA, entry as E, noderecs3 as N, signer as SG

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N._gen()[0])
    return _G[0]


class TestRecords(unittest.TestCase):
    def test_committed(self):
        g = gen()
        for name, fn in (("node-submission", N.node_submission), ("node-signer-restart", N.node_signer_restart),
                         ("node-signer-fork", N.node_signer_fork), ("node-signer-time", N.node_signer_time)):
            with self.subTest(name), open(os.path.join(NODE, name + ".json")) as f:
                self.assertEqual(json.load(f), json.loads(json.dumps(fn(g))))


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, run):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                run()
        finally:
            setattr(obj, attr, old)

    def test_submission(self):
        g = gen()
        # a result given to every session of the hub (before draft 62): charlie and S are sent it too
        self._fails(CA.Carriage, "result", lambda self, rid, frm, now: sorted(self.sessions - {frm}),
                    lambda: N.node_submission(g))
        # a hub that takes a result from any peer: charlie's false refusal reaches alpha and takes the pair
        self._fails(CA.Carriage, "takes_from", lambda self, frm: True, lambda: N.node_submission(g))

    def test_signer_restart(self):
        g = gen()
        # signs before the catch-up gate (L337): a heartbeat in the five seconds with no hub
        self._fails(N.NodeSigner, "may_sign_heartbeat", lambda self: True, lambda: N.node_signer_restart(g))
        # heartbeats waiting for the evaluation (draft 68's L354): no heartbeat at 1006
        self._fails(N.NodeSigner, "may_sign_heartbeat", lambda self: self.caught_up and self.time_done,
                    lambda: N.node_signer_restart(g))

    def test_signer_time(self):
        """CN152 (control draft 69)."""
        g = gen()
        # heartbeats waiting for the evaluation: (ii)'s first heartbeat comes at 1010, not 1001
        self._fails(N.NodeSigner, "may_sign_heartbeat", lambda self: self.caught_up and self.time_done,
                    lambda: N.node_signer_time(g))
        # the evaluation always waits the 10 s: (i) signs 1001 from the saved time, then moves at 1010
        orig_report = N.NodeSigner.on_report

        def no_early(self, hub, hb, est):
            self.report(hub, hb, est)
            if self.round_at is not None and hub not in self.round_answers:
                self.round_answers.append(hub)
            return None
        self._fails(N.NodeSigner, "on_report", no_early, lambda: N.node_signer_time(g))
        # no heartbeat at once when an evaluation moves the time: (i)'s first is 1991
        orig_eval = N.NodeSigner._evaluate

        def no_at_once(self):
            moved = self.caught_up
            self.caught_up = False
            try:
                return orig_eval(self)
            finally:
                self.caught_up = moved
        self._fails(N.NodeSigner, "_evaluate", no_at_once, lambda: N.node_signer_time(g))
        # asking again 60 s after the first ask (not after the evaluation): (ii)'s asks move to 1060 and 1130
        orig_ev2 = N.NodeSigner._evaluate

        def from_first_ask(self):
            first = self.round_at
            r = orig_ev2(self)
            if self.next_ask is not None and first is not None:
                self.next_ask = first + N.REASK
            return r
        self._fails(N.NodeSigner, "_evaluate", from_first_ask, lambda: N.node_signer_time(g))

    def test_signer_fork(self):
        g = gen()
        # a frozen signer that co-signs (draft 67's signer: no code 10)
        orig = SG.Signer.submit

        def cosigns(self, name, se, via):
            p, self.proof = self.proof, None
            try:
                return orig(self, name, se, via)
            finally:
                self.proof = self.proof if self.proof is not None else p
        self._fails(SG.Signer, "submit", cosigns, lambda: N.node_signer_fork(g))
        # a frozen signer that stops its heartbeats
        self._fails(N.NodeSigner, "may_sign_heartbeat", lambda self: self.caught_up and self.time_done and self.proof is None,
                    lambda: N.node_signer_fork(g))


class TestCode10(unittest.TestCase):
    """§5.1 L332 (control draft 68): code 10 after 0-again, 4 and 8, before 1."""

    def setUp(self):
        g = gen()
        self.W, chain, st, _pids = N.world(g)
        self.log = []
        self.S = N.new_signer(self.W, chain, st, 1000, self.log)
        N.running(self.S)
        p0_se, p0_st = self.W.entries[self.W.p0]
        self.x1, self.x1_st = N.ord_body(self.W, p0_se, p0_st, 1)
        self.x1b, _ = N.ord_body(self.W, p0_se, p0_st, 2)
        self.S.submit("x1", E.SignedEntry.decode(self.x1.encode()), "net")
        cosigned = N.x1_signed(self.S, self.x1)
        msg = E.cosign_message(self.x1b.body.encode(), self.x1b.approvals_bytes(), len(self.x1b.approvals),
                               self.x1b.device_sig)
        other = E.SignedEntry.decode(self.x1b.encode())
        other.cosign_key, other.cosign = 1, self.W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        self.assertTrue(self.S.give_fork_proof(cosigned, other, "p"))

    def code(self, name, se, via="net"):
        n = len(self.S.codes)
        self.S.submit(name, E.SignedEntry.decode(se.encode()), via)
        return self.S.codes[-1][1] if len(self.S.codes) > n else 0

    def test_again_comes_first(self):
        self.assertEqual(self.code("x1", self.x1), 0)
        self.assertEqual(self.log[-1], "> AGAIN S x1")

    def test_position_signed_comes_before(self):
        self.assertEqual(self.code("x1b", self.x1b), 4)

    def test_not_caught_up_comes_before(self):
        self.S.last_head_at = self.S.time - 151                # §5.1 L341 (draft 72): 150 s
        y1, _ = N.ord_body(self.W, self.x1, self.x1_st, 3)
        self.assertEqual(self.code("y1", y1), 8)

    def test_ten_before_not_next(self):
        p0_se, p0_st = self.W.entries[self.W.p0]
        stale, _ = N.ord_body(self.W, p0_se, p0_st, 5)            # on p0, not next after the head x1 (1 without the proof)
        self.S.positions.pop(stale.body.prev, None)
        self.assertEqual(self.code("stale", stale), 10)

    def test_nothing_saved(self):
        y1, _ = N.ord_body(self.W, self.x1, self.x1_st, 3)
        self.assertEqual(self.code("y1", y1), 10)
        self.assertNotIn(y1.body.prev, self.S.positions)

    def test_console_too(self):
        y1, _ = N.ord_body(self.W, self.x1, self.x1_st, 3)
        self.assertEqual(self.code("y1", y1, via="console"), 10)

    def test_heartbeats_go_on(self):
        for _ in range(60):
            self.S.tick()
        self.assertEqual([t for t, _b in self.S.signed], [1060])

    def test_proof_below_the_last_reroot_changes_nothing(self):
        S = self.S
        S.proof = None
        S.base_epoch = 10 ** 6
        cosigned = N.x1_signed(S, self.x1)
        msg = E.cosign_message(self.x1b.body.encode(), self.x1b.approvals_bytes(), len(self.x1b.approvals),
                               self.x1b.device_sig)
        other = E.SignedEntry.decode(self.x1b.encode())
        other.cosign_key, other.cosign = 1, self.W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        self.assertFalse(S.give_fork_proof(cosigned, other, "q"))
        self.assertIsNone(S.proof)

    def test_a_half_at_another_epoch_counts(self):
        """L212: step 1's epoch rule is not asked of a half."""
        S = self.S
        S.proof = None
        p0_se, p0_st = self.W.entries[self.W.p0]
        far, _ = N.ord_body(self.W, p0_se, p0_st, 6, epoch_add=5)
        msg = E.cosign_message(far.body.encode(), far.approvals_bytes(), len(far.approvals), far.device_sig)
        other = E.SignedEntry.decode(far.encode())
        other.cosign_key, other.cosign = 1, self.W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        self.assertTrue(S.give_fork_proof(N.x1_signed(S, self.x1), other, "s"))

    def test_a_half_that_does_not_verify(self):
        S = self.S
        S.proof = None
        other = E.SignedEntry.decode(self.x1b.encode())
        other.cosign_key, other.cosign = 1, bytes(len(S.cosigned[E.entry_id(self.x1.body.encode())]))
        self.assertFalse(S.give_fork_proof(N.x1_signed(S, self.x1), other, "r"))
        self.assertIsNone(S.proof)


if __name__ == "__main__":
    unittest.main()
