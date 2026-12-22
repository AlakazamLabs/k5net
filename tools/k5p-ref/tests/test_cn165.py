"""Control draft 95: CN165, a pass that waits for its entries (§10 step 2), with the mutations aimed at each harm."""

import os
import tempfile
import unittest

from k5pref.cplane import cn165 as C, machine as MC


class TestRecord(unittest.TestCase):
    def test_record(self):
        C.cn165()

    def test_the_file(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            C.main(d)
            with open(os.path.join(d, "node-pass-waits.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-pass-waits.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def _fails(self, patches, case):
        old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
        for obj, attr, new in patches:
            setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                case(C.setup())
        finally:
            for obj, attr, v in old:
                setattr(obj, attr, v)

    def test_judged_before_its_head(self):
        """A pass judged at once, its head missing (one implementation refused such a pass at once)."""
        def at_once(self, b, pass_id, head, session_peer, label):
            self.emit("REFUSE", label, "§10 step 2: head not on the chain")
        self._fails([(MC.Machine, "_wait_pass", at_once)], C.case_a)

    def test_two_kept(self):
        """A second pass on the session kept beside the first, not in its place."""
        def both(self, b, pass_id, head, session_peer, label):
            self.waiting_passes[(session_peer, pass_id)] = dict(b=b, label=label, at=self.now, head=head, pass_id=pass_id,
                                                                 peer=session_peer)
            self.emit("WAIT", label)
        self._fails([(MC.Machine, "_wait_pass", both)], C.case_b)

    def test_no_retry(self):
        """§8 (L514): a GET_ENTRIES with no answer is resent after 1, 2 and 4 s; a machine that asks once."""
        self._fails([(MC.Machine, "resend_fetches", lambda self: None)], C.case_a)

    def test_retries_never_abandoned(self):
        """...then abandoned until the next trigger; a machine that resends every 4 s for as long as the pass waits."""
        orig = MC.Machine.resend_fetches

        def forever(self):
            for peer in list(self.pass_fetch):
                nxt, gaps = self.pass_fetch[peer]
                if not gaps and nxt is not None:
                    self.pass_fetch[peer] = [nxt, [4]]
            return orig(self)
        self._fails([(MC.Machine, "resend_fetches", forever)], C.case_e)

    def test_no_600_second_end(self):
        self._fails([(MC, "PASS_WAIT_SECONDS", 10 ** 9)], C.case_e)

    def test_the_id_saved_for_a_refused_pass(self):
        orig = MC.Machine._refuse_waiting

        def saves(self, key, why):
            self.pass_seen.add(self.waiting_passes[key]["pass_id"])
            return orig(self, key, why)
        for case in (C.case_c, C.case_d, C.case_e):
            with self.subTest(case=case.__name__):
                self._fails([(MC.Machine, "_refuse_waiting", saves)], case)

    def test_a_seen_id_waits(self):
        """Step 8's first check moved after the wait: a pass whose id M has seen, with a head M lacks, waits."""
        orig = MC.Machine.give_pass

        def late_step8(self, b, session_peer, label, fetch=None):
            from k5pref.cplane import objects as O
            p = O.pass_decode(b)
            if p["head"] not in self.chain and session_peer == p["holder"] and fetch is None:
                return self._wait_pass(b, p["pass_id"], p["head"], session_peer, label)
            return orig(self, b, session_peer, label, fetch)
        self._fails([(MC.Machine, "give_pass", late_step8)], C.case_f)

    def test_asks_anew(self):
        """Control draft 142: a refused pass ends its catch-up, so the same pass again asks anew (the old reading)."""
        self._fails([(MC.Machine, "catchup_ends_with_pass", lambda self: True)], C.case_c)

    def test_any_entry_answers(self):
        """Control draft 142: a refused entry (or one held, or kept beside the chain) taken as an answer to the catch-up."""
        self._fails([(MC.Machine, "answers_catchup", lambda self, before: True)], C.case_c)



class TestSignerTimeInARound(unittest.TestCase):
    """Control draft 96, §8 and §5.2: the signer's TIME has its own rounds, and nothing is resent inside one."""

    def test_record(self):
        from k5pref.cplane import noderecs3 as N3
        N3.node_signer_restart(N3._gen()[0])

    def test_time_resent_inside_a_round(self):
        from k5pref.cplane import noderecs3 as N3
        orig = N3.NodeSigner.tick

        def resends(self, sessions=()):
            out = orig(self, sessions)
            if self.round_at is not None and self.time - self.round_at in (1, 3, 7):
                out += [("TIME", h) for h in sorted(sessions) if h not in self.round_answers]
            return out
        N3.NodeSigner.tick = resends
        try:
            with self.assertRaises(AssertionError):
                N3.node_signer_restart(N3._gen()[0])
        finally:
            N3.NodeSigner.tick = orig


if __name__ == "__main__":
    unittest.main()
