"""Draft 36: a dead normal session doesn't count for §8.4's tests, and a restricted
completion counts as a give-up for §9.1's back-off. Each rule is checked by itself,
then through the clocked runs N34 (d), N34b, N47, N48 and N59."""

import unittest

from k5pref import deadsession as D
from k5pref import pairkey as PKM
from k5pref import scenarios as S


class Sess:
    def __init__(self, kind, dead=False, erased=False):
        self.kind, self.dead_fired, self.erased = kind, dead, erased


class TestCounts(unittest.TestCase):
    def test_which_sessions_count(self):
        self.assertTrue(PKM.counts(Sess("normal")))
        self.assertFalse(PKM.counts(Sess("normal", dead=True)))
        self.assertFalse(PKM.counts(Sess("normal", erased=True)))
        self.assertTrue(PKM.counts(Sess("control-only")))
        self.assertFalse(PKM.counts(Sess("restricted")))

    def test_O_takes_a_PK1_on_a_restricted_session_once_the_normal_one_is_dead(self):
        A, B, net = S.v1_v8()
        A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
        net.run("A", A.initiate(2, 1.0), 1.0)
        imp = S.Impostor(B.me, A.me)
        sess, _f = imp.handshake(A, 3, 5.0, ex=S.ex_inputs(2))
        r = A.sessions[S.hs_inputs(3)["index_r"]]
        body = S.ex_inputs(2)["xid"] + bytes(1088)
        self.assertEqual(A.pk.on_frame(r, PKM.PK1, body, 5.0), ([], "ignored"))
        A.current.dead_fired = True                       # DEAD_AFTER has fired, nothing since
        frames, verdict = A.pk.on_frame(r, PKM.PK1, body, 5.1)
        self.assertIsNone(verdict)
        self.assertEqual(frames[0][1], PKM.PK2)

    def test_R_passes_over_a_dead_normal_session(self):
        A, B, net = S.v1_v8()
        A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
        net.run("A", A.initiate(2, 1.0), 1.0)
        imp = S.Impostor(A.me, B.me)
        imp.handshake(B, 3, 5.0)
        r = B.sessions[S.hs_inputs(3)["index_r"]]
        self.assertIs(B.pk._exchange_session(), B.current)
        B.current.dead_fired = True
        self.assertIs(B.pk._exchange_session(), r)
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        frames, verdict = B.pk.on_frame(r, PKM.PK_REQ, b"", 100.0)          # no longer ignored: a trigger
        self.assertIsNone(verdict)
        self.assertEqual([(f[0], f[1]) for f in frames], [(r, PKM.PK1)])


class TestNamedKey(unittest.TestCase):
    def test_R_in_Done_names_the_new_key_after_a_restricted_commit(self):
        A, B, net = S.v1_v8()                 # V8 committed on V1's restricted session; B has no previous
        A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
        net.run("A", A.initiate(2, 1.0), 1.0)
        A.set_inputs(ex=S.ex_inputs(2)); B.set_inputs(ex=S.ex_inputs(2))
        net.run("B", B._send(B.pk.trigger(2.0), 2.0), 2.0, lose=lambda s, d: d == "PK3")
        self.assertEqual(B.pk.state, "Done")                       # committed on a normal session
        self.assertEqual(B.pk.named_key(), B.store.previous)
        r = Sess("restricted")                                     # as if it had committed on a restricted one:
        B.pk.committed_on = r
        self.assertEqual(B.pk.named_key(), B.store.previous)       # the peer's, or a first contact's (no key named)
        r.init_named = bytes(8)
        self.assertEqual(B.pk.named_key(), B.store.previous)
        r.init_named = B.store.previous[1]                         # R's own INIT named a key (draft 38)
        self.assertEqual(B.pk.named_key(), B.store.current)
        B.pk.state = "Idle"
        self.assertEqual(B.pk.named_key(), B.store.current)


class TestClocked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = D.dead_session()

    def test_n48_waits(self):
        starts = [t for t, _k, _r in self.d["N48"]["A's handshakes (t, handshake, why)"] if t >= 25.0]
        self.assertEqual(starts, [25.0, 26.0, 28.0, 32.0, 40.0, 56.0, 88.0, 148.0])

    def test_n47_commit_handshake_not_held(self):
        self.assertIn("not held by the back-off", self.d["N47"]["observed"])
        n = self.d["N47"]["keys named by B's handshakes from 35 s"]
        self.assertEqual(len(n), 2)
        self.assertNotEqual(n[0], n[1])

    def test_n49_every_handshake_in_done_names_the_new_key(self):
        n = self.d["N49"]["keys named by B's handshakes from 35 s"]
        self.assertEqual(len(n), 3)
        self.assertEqual(n[1], n[2])
        self.assertNotEqual(n[0], n[1])

    def test_n34d_four_rounds(self):
        rounds = self.d["N34 (d)"]["impostor rounds"]
        self.assertEqual([r["answered PK1 with"] for r in rounds], [["PK2"]] * 4)


class TestNoSessionBackoff(unittest.TestCase):
    """Draft 39 (§9.1): with no session at all the waits stop at 8 s; a longer one running when the
    last session is erased is cut to 8 s; the give-up count is kept. N50 runs them on the clock."""

    @classmethod
    def setUpClass(cls):
        cls.n50 = D.n50()

    def test_waits(self):
        for m in ("A", "B"):
            r = self.n50["per machine"][m]
            w = [x[2] for x in r["waits (give-up, next start, wait)"]]
            self.assertEqual(w[:6], [1.0, 2.0, 4.0, 8.0, 16.0, 32.0])
            self.assertTrue(all(x == 8.0 for x in w[7:]), w)
            self.assertEqual(r["REJECT_AFTER erasures"], [180.0])
            self.assertLessEqual(r["first normal session Established after 400 s"], 414.0)

    def test_the_cut(self):
        self.assertEqual(self.n50["per machine"]["A"]["the cut"],
                         ["t=180 the last session is erased: the wait until t=233 is cut to t=188"])

    def test_nothing_on_a_session_at_reject_after(self):
        """Draft 40: at age >= REJECT_AFTER nothing is sent or accepted, before the timer pass."""
        tr = self.n50["trace"]
        self.assertFalse(any(e["t"] == 180.0 and e["from"] == "A" and e["what"] == "IP packet" for e in tr))
        self.assertTrue(any(e["t"] == 179.0 and e["from"] == "A" and e["what"] == "IP packet" for e in tr))

    def test_standing_want(self):
        """Draft 41 (§9.1): something to send with no session is a standing want, given once; the
        machine starts each attempt itself when the wait ends. A hand-given start sets none."""
        from k5pref.clock import Sim
        sim = Sim()
        A = sim.A
        A.start_hs(0.0, "by hand")
        self.assertFalse(A.want)
        A.hs = None
        A.not_before = 10.0
        self.assertEqual(A.send_ip(2.0), [])                  # held by the back-off, but the want is set
        self.assertTrue(A.want)
        self.assertEqual(A.next_deadline(), 10.0)
        out = A.due(10.0)                                     # no packet given at 10 s: the want starts it
        self.assertTrue(out and out[0][0].startswith("INIT"))
        self.assertEqual(A.hs.reason, "standing want")
        b = self.n50["per machine"]["B"]["handshakes (t, handshake, why)"]
        self.assertEqual([t for t, _k, w in b if w == "standing want"][:3], [188.0, 201.0, 214.0])

    def test_cap_and_count(self):
        from k5pref.clock import Sim
        sim = Sim()
        A = sim.A
        A.backoff = 32.0
        A.hs = None

        class HS:
            dead_sess = None
            reason = "something to send, no session"
        self.assertEqual(A._back_off(10.0, HS()), 8.0)       # no session: at most 8 s
        self.assertEqual(A.not_before, 18.0)
        self.assertEqual(A.backoff, 60.0)                     # the count goes on
        for reason in ("§8.5", "by hand"):                    # draft 40: these change no count
            HS.reason = reason
            A.backoff = 4.0
            self.assertEqual(A._back_off(20.0, HS()), 4.0)
            self.assertEqual(A.backoff, 4.0)
        HS.reason = "something to send, no session"
        A.backoff, A.not_before = 32.0, 18.0
        self.assertFalse(A._backoff_allows(17.999))
        self.assertTrue(A._backoff_allows(18.0))
        self.assertEqual(A.send_ip(12.0), [])                 # dropped, held by the back-off
        self.assertTrue(A.send_ip(18.0)[0][0].startswith("INIT"))


if __name__ == "__main__":
    unittest.main()
