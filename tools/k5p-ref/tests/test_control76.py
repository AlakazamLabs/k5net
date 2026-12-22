"""Control draft 76 (reference job 44): (B) L332, the same body again sends the stored entry to every hub, then the
SUBMIT_RESULT; (C) L353, a re-root's heartbeat is sent to every hub after the re-root's entry and its SUBMIT_RESULT;
(A) L222, a signer that takes a FORK_PROOF passes it on to every peer, the sender too. noderecs3.NodeSigner.answer_submit
and on_fork_proof; the records that use them as committed; and the mutations."""

import json
import os
import unittest

from k5pref.cplane import entry as E, noderecs2 as N2, noderecs3 as N3
from k5pref.cplane.tier1 import sign_entry

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def running_signer():
    W, chain, st, _p = N3.world(gen())
    S = N3.new_signer(W, chain, st, 1000, [])
    N3.running(S)
    return W, st, S


def kinds(out):
    return [(f, p) for f, p, _b in out]


class TestAgain(unittest.TestCase):
    """(B) L332."""

    def test_entry_then_result(self):
        W, _st, S = running_signer()
        p0_se, p0_st = W.entries[W.p0]
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        code, out = S.answer_submit("x1", E.SignedEntry.decode(x1.encode()), "net", ["hub", "h2"])
        self.assertEqual((code, kinds(out)), (0, [("ENTRY", "h2"), ("ENTRY", "hub"), ("SUBMIT_RESULT", None)]))
        first = out[0][2]
        code, out = S.answer_submit("x1", E.SignedEntry.decode(x1.encode()), "net", ["hub", "h2"])
        self.assertEqual((code, kinds(out)), (0, [("ENTRY", "h2"), ("ENTRY", "hub"), ("SUBMIT_RESULT", None)]))
        self.assertEqual(out[0][2], first)                       # the stored entry, byte for byte
        self.assertEqual(len(out[2][2]), 33)                     # L538: an entry_id and a code

    def test_a_refusal_sends_only_the_result(self):
        W, _st, S = running_signer()
        S.last_head_at = S.time - 151
        p0_se, p0_st = W.entries[W.p0]
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        code, out = S.answer_submit("x1", E.SignedEntry.decode(x1.encode()), "net", ["hub"])
        self.assertEqual((code, kinds(out)), (8, [("SUBMIT_RESULT", None)]))


class TestRerootHeartbeat(unittest.TestCase):
    """(C) L353."""

    def test_after_entry_and_result(self):
        W, st, S = running_signer()
        p0_se, p0_st = W.entries[W.p0]
        rr = E.Reroot(0, 1200, 0, p0_st.copy(), [])
        body = E.Body(W.network_id, (1 << 40) + 1, E.entry_id(p0_se.body.encode()), E.REROOT, rr.encode(), rr.state.hash())
        se, _rec = sign_entry(W.w, p0_st, body, ["tokA", "tokB"])
        bare = E.SignedEntry.decode(E.SignedEntry(se.body, se.approvals, se.device_sig, 0, None).encode())
        code, out = S.answer_submit("rr", bare, "net", ["hub", "h2"])
        self.assertEqual(code, 0)
        self.assertEqual(kinds(out), [("ENTRY", "h2"), ("ENTRY", "hub"), ("SUBMIT_RESULT", None),
                                      ("HEARTBEAT", "h2"), ("HEARTBEAT", "hub")])
        self.assertEqual(out[3][2][0], 1201)


class TestProofPassedOn(unittest.TestCase):
    """(A) L222 (§4.1 step 6)."""

    def test_to_every_peer_the_sender_too(self):
        W, _st, S = running_signer()
        p0_se, p0_st = W.entries[W.p0]
        x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
        x1b, _ = N3.ord_body(W, p0_se, p0_st, 2)
        S.submit("x1", E.SignedEntry.decode(x1.encode()), "net")
        msg = E.cosign_message(x1b.body.encode(), x1b.approvals_bytes(), len(x1b.approvals), x1b.device_sig)
        other = E.SignedEntry.decode(x1b.encode())
        other.cosign_key, other.cosign = 1, W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        self.assertEqual(S.on_fork_proof(N3.x1_signed(S, x1), other, "p", ["hub", "h2"]), ["h2", "hub"])
        self.assertEqual(S.on_fork_proof(N3.x1_signed(S, x1), other, "p", ["hub", "h2"]), [])   # held already: once


class TestNoEcho(unittest.TestCase):
    """§8.2 L585 (control draft 77): an entry, a held re-root, a veto, an objection and a notice are passed on to every
    session but the one they came on; a proof and a hub's heartbeat keep their own rules."""

    def test_rule(self):
        self.assertEqual(N2.pass_on_targets(["alpha", "charlie", "S"], "S"), ["alpha", "charlie"])

    def test_records(self):
        g = gen()
        for fn in (N3.node_submission, N2.node_notice):
            with self.subTest(fn.__name__):
                N2.assert_no_echo(fn(g)["log"])

    def test_proof_and_heartbeat_keep_theirs(self):
        log = N3.node_signer_fork(gen())["log"]
        self.assertIn("> SEND f5 S hub FORK_PROOF x1,x1b", log)            # L222: back to its sender too


class TestRecords(unittest.TestCase):
    def test_committed(self):
        for name, fn in (("node-signer-fork", N3.node_signer_fork), ("node-submission", N3.node_submission),
                         ("node-notice", N2.node_notice)):
            with self.subTest(name), open(os.path.join(NODE, name + ".json")) as f:
                self.assertEqual(json.load(f), json.loads(json.dumps(fn(gen()))))


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, *rows):
        old = getattr(N3.NodeSigner, attr)
        setattr(N3.NodeSigner, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=getattr(row, "__name__", repr(row))):
                    row()
        finally:
            setattr(N3.NodeSigner, attr, old)

    def _wrapped(self, change):
        orig = N3.NodeSigner.answer_submit

        def f(self, name, se, via, hubs, reply=True):
            n = len(self.log)
            code, out = orig(self, name, se, via, hubs, reply)
            return code, change(self.log[n:], name, out)
        return f

    def test_again_sends_only_the_result(self):
        """Mutant (draft 75's L332 as built): the same body again sends only the SUBMIT_RESULT."""
        m = self._wrapped(lambda new, name, out: [o for o in out if o[0] != "ENTRY"] if "> AGAIN S %s" % name in new else out)
        self._fails("answer_submit", m, TestAgain("test_entry_then_result").test_entry_then_result,
                    lambda: N3.node_signer_fork(gen()))

    def test_reroot_heartbeat_not_sent(self):
        """Mutant (draft 75's L353): the re-root's heartbeat signed and not sent."""
        m = self._wrapped(lambda new, name, out: [o for o in out if o[0] != "HEARTBEAT"])
        self._fails("answer_submit", m, TestRerootHeartbeat("test_after_entry_and_result").test_after_entry_and_result,
                    lambda: N3.node_signer_fork(gen()))

    def test_reroot_heartbeat_before_the_entry(self):
        """Mutant: the re-root's heartbeat sent before its entry."""
        m = self._wrapped(lambda new, name, out: [o for o in out if o[0] == "HEARTBEAT"] +
                          [o for o in out if o[0] != "HEARTBEAT"])
        self._fails("answer_submit", m, TestRerootHeartbeat("test_after_entry_and_result").test_after_entry_and_result,
                    lambda: N3.node_signer_fork(gen()))

    def test_entry_echoed_to_its_sender(self):
        """Mutant (before control draft 77): passed on to every session, the one it came on too."""
        old = N2.pass_on_targets
        N2.pass_on_targets = lambda peers, came_from: sorted(peers)
        try:
            for row in (lambda: N3.node_submission(gen()), lambda: N2.node_notice(gen()),
                        TestNoEcho("test_rule").test_rule):
                with self.assertRaises(AssertionError):
                    row()
        finally:
            N2.pass_on_targets = old

    def test_proof_not_passed_on(self):
        """Mutant (the record before job 44): the signer takes a proof and passes it to nobody."""
        orig = N3.NodeSigner.on_fork_proof

        def none(self, a, b, label, peers):
            orig(self, a, b, label, peers)
            return []
        self._fails("on_fork_proof", none, TestProofPassedOn("test_to_every_peer_the_sender_too").test_to_every_peer_the_sender_too,
                    lambda: N3.node_signer_fork(gen()))


if __name__ == "__main__":
    unittest.main()
