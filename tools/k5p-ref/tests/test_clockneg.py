"""K5P drafts 52 and 53, §10: N34 (a), N42, N43 and N44 are clocked records, and every machine that starts again in a
vector is a new process (bk 5C..., rk 5B..., biscuit_no from 1), a reimage included. Each record by itself, then
mutations: the old stepped rows (no §5 timer between instants) where they now fail, draft 52's reading of N42, and a
reimage that keeps the first process's bk and rk."""

import unittest

from k5pref import clock as CK
from k5pref import clockneg as C
from k5pref import deadsession as D
from k5pref import fixtures as F
from k5pref import pairkey as PKM
from k5pref.clock import Sim, start_v1
from k5pref.handshake import open_biscuit
from k5pref.wire import Drop


REIMAGED = (D.n34b, D.n47, D.n48, D.n49, D.n59a, D.n59b)
# the records whose trace holds something the new process made (a biscuit or a cookie reply). N59 has none under K5P
# draft 91: every INIT B sends is lost, so A answers none, and the cookie reply of draft 90's run (to B's DEAD_AFTER
# handshake, now erased) is gone
WITH_NEW_BYTES = (D.n34b, D.n47, D.n48, D.n49)


class TestRecords(unittest.TestCase):
    def test_n34a(self):
        r = C.n34a()
        self.assertEqual([e[0] for e in r["PK_PING"]], [10.0, 30.0])

    def test_n44(self):
        r = C.n44()
        self.assertEqual([e[0] for e in r["PK_PING"]], [10.0])

    def test_n43(self):
        r = C.n43()
        self.assertEqual(r["PK2 sent by O (t)"][-1], 33.5)

    def test_n42(self):
        r = C.n42()
        end = r["keys as they moved (pair_key_id, first 8 bytes)"][-1]
        self.assertEqual((end["by t"], end["B (R) state"], end["A (O) state"]), (93.0, "Idle", "Idle"))
        self.assertEqual(end["B current"], end["A current"])

    def test_stepping_the_clock_changes_nothing(self):
        """N42 reads its keys by running the clock in steps of 0.5 s: the trace is that of one run."""
        def run(steps):
            sim = Sim()
            start_v1(sim)
            sim.at(2.0, "B", lambda t: sim.B._send(sim.B.pk.trigger(t), t))
            sim.lose = lambda t, frm, d: frm == "B" and d.startswith("PK3") and 2.0 <= t < 102.0
            att = C.Attacker(sim, sim.A.me, sim.B)
            sim.at(33.0, "B", lambda t: (att.open(t), [])[1])
            if steps:
                x = 0.0
                while x < 120.0:
                    x = round(x + 0.5, 3)
                    sim.run(x)
            else:
                sim.run(120.0)
            return [(e["t"], e["from"], e["to"], e["what"], e["packet"]) for e in sim.trace]
        self.assertEqual(run(True), run(False))


class TestAttackerRouting(unittest.TestCase):
    def test_packets_on_the_attackers_session_go_to_it(self):
        sim = Sim()
        start_v1(sim)
        sim.run(1.0)
        att = C.Attacker(sim, sim.A.me, sim.B)
        sim.at(2.0, "B", lambda t: (att.open(t), [])[1])
        sim.run(2.0)
        acks = [e for e in sim.trace if e["what"] == "ACK" and e["t"] == 2.0]
        self.assertEqual([(e["from"], e["to"]) for e in acks], [("B", "impostor")])
        self.assertEqual([e for e in sim.trace if "dropped at the receiver" in e and e["t"] == 2.0], [])


class TestNewProcess(unittest.TestCase):
    def test_reimage_takes_the_restart_values(self):
        sim = Sim()
        start_v1(sim)
        sim.run(5.0)
        B = D.reimage(sim, "B")
        self.assertEqual((B.resp.bk, B.resp.rk, B.resp.biscuit_counter), ((F.restart_bk, 1), F.restart_rk, 1))
        self.assertIsNone(B.resp.bk_prev)
        self.assertIsNone(B.resp.rk_prev)

    def test_every_reimage_record_checks_its_bytes(self):
        for f in REIMAGED:
            with self.subTest(f.__name__):
                f()                                      # check_new_process runs inside each

    def test_first_machines_keep_the_fixture_values(self):
        sim = Sim()
        self.assertEqual((sim.A.resp.bk[0], sim.A.resp.rk), (F.bk, F.rk))
        self.assertEqual((sim.B.resp.bk[0], sim.B.resp.rk), (F.bk, F.rk))

    def test_check_new_process_reads_the_wire(self):
        r = D.n34b()
        confs = [e["packet"] for e in r["trace"] if e["to"] == "B" and e["packet"][0] == 0x04 and e["t"] >= 5.0
                 and not e["lost"]]
        self.assertTrue(confs)
        for c in confs:
            self.assertIsNotNone(open_biscuit(F.restart_bk, c[1], c[16:168]))


class TestMutants(unittest.TestCase):
    def _fails(self, rows, patch, unpatch):
        patch()
        try:
            for row in rows:
                with self.assertRaises((AssertionError, Drop), msg=row.__name__):
                    row()
        finally:
            unpatch()

    def _const(self, name, value, *rows):
        old = getattr(CK, name)
        self._fails(rows, lambda: setattr(CK, name, value), lambda: setattr(CK, name, old))

    def test_no_keepalive_between_instants(self):
        """Mutant (the stepped N34 (a) and N44 of draft 51): no KEEPALIVE_AFTER runs. Nothing answers the PK_PING, the
        normal session is dead 15 s later, and the attacker's frames are taken (N34 (a)) or start an exchange (N44)."""
        self._const("KEEPALIVE_AFTER", 1e6, C.n34a, C.n44)

    def test_no_dead_after_between_instants(self):
        """Mutant (draft 51's stepped N42): no DEAD_AFTER runs, so R's normal session counts throughout."""
        self._const("DEAD_AFTER", 1e6, C.n42)

    def test_no_reject_after_between_instants(self):
        """Mutant (draft 51's stepped N43): sessions don't end at REJECT_AFTER, so V2's session is still there at 310 s."""
        self._const("REJECT_AFTER", 1e6, C.n43)

    def test_draft_52s_n42(self):
        """Mutant (draft 52's row for N42): R in Done is not taken out by the trigger's second form."""
        old = PKM.Refresher.counting_lost

        def done_holds(self, now):
            return [] if self.state == "Done" else old(self, now)
        self._fails([C.n42], lambda: setattr(PKM.Refresher, "counting_lost", done_holds),
                    lambda: setattr(PKM.Refresher, "counting_lost", old))

    def test_the_session_whose_change_was_the_trigger(self):
        """Mutant (before draft 55's L532): R starts on the restricted session whose change caused the trigger (at 93 s the
        attacker's new one) instead of the one Established first among those it holds (its own, from 92.5 s). N42 fails."""
        old = PKM.Refresher._start_session
        self._fails([C.n42], lambda: setattr(PKM.Refresher, "_start_session", lambda self, changed: changed),
                    lambda: setattr(PKM.Refresher, "_start_session", old))

    def test_reimage_keeps_the_first_process_values(self):
        """Mutant (before draft 52): a reimaged machine keeps bk 12... and rk 13.... Every reimage record whose trace holds the new process's
        bytes fails."""
        old = D.reimage

        def first_values(sim, name):
            m = sim.m[name]
            new = CK.TMachine(name, m.me, m.peer, m.resp.roster, addr=m.addr, sim=sim)
            new.peer_addr = m.peer_addr
            sim.m[name] = new
            setattr(sim, name, new)
            sim.queue = [q for q in sim.queue if q[2] != name]
            return new
        self._fails(WITH_NEW_BYTES, lambda: setattr(D, "reimage", first_values), lambda: setattr(D, "reimage", old))


if __name__ == "__main__":
    unittest.main()
