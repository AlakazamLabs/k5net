"""K5P draft 94 (§5 KEEP_PREVIOUS and DEAD_AFTER): the rows N94 to N97, and mutations, each of which their checks must
refuse."""

import unittest

from k5pref import clock as CK
from k5pref import n94n97 as N


class Flag:
    def __init__(self, name, value):
        self.name, self.value = name, value

    def __enter__(self):
        self.old = getattr(CK, self.name)
        setattr(CK, self.name, self.value)

    def __exit__(self, *a):
        setattr(CK, self.name, self.old)


class TestRows(unittest.TestCase):
    def test_n94(self):
        N.check_n94(N.n94_run())

    def test_n95(self):
        N.check_n95a(N.n95_run("a"))
        N.check_n95b(N.n95_run("b"))
        N.check_n95c(N.n95_run("c"))

    def test_n96(self):
        N.check_n96(N.n96_run())

    def test_n97(self):
        N.check_n97(N.n97_run("B"), N.n97_run("AB"))

    def test_records(self):
        for f in (N.n94, N.n95, N.n96, N.n97):
            f()


class TestMutants(unittest.TestCase):
    def test_no_wait_loses_the_crossed_pair(self):
        # draft 94's rule left out: the row's last sentence, and the check refuses it
        with Flag("KEEP_WAITS", False):
            x = N.n94_run()
            self.assertRaises(AssertionError, N.check_n94, x)
            for me in ("A", "B"):
                ends = x["%s's ends and DEAD_AFTER (t, what)" % me]
                self.assertEqual([t for t, w in ends if "KEEP_PREVIOUS" in w][:1], [11.01])
                self.assertEqual([t for t, w in ends if "DEAD_AFTER on" in w][:1], [16.0])
            self.assertEqual(x["INITs (t, by)"][2:4], [[16.0, "A"], [16.0, "B"]])          # both again, and they cross
            drops = [e for e in x[N.SENT] if e[2] == "0x25" and e[0] in (60.0, 100.0)]
            self.assertTrue(len(drops) == 4 and all(e[-1].startswith("dropped: 4.5/no-session") for e in drops), drops)
        with Flag("KEEP_WAITS", False):
            # N95 (c) is the row that fails without the rule (draft 97): B ends S1 at 146.004 s, not 150.001 s
            c = N.n95_run("c")
            self.assertRaises(AssertionError, N.check_n95c, c)
            self.assertEqual([t for t, w in c["B's ends and DEAD_AFTER (t, what)"] if "KEEP_PREVIOUS" in w], [146.004])

    def test_empty_packet_counts_as_use(self):
        # the peer's keepalive (empty) taken as its use of a newer session: the crossed pair is lost again
        real = CK.TMachine._seen_newer

        def seen(self, sess, kind, now):
            return real(self, sess, "ip" if kind == "empty" else kind, now)
        CK.TMachine._seen_newer = seen
        try:
            self.assertRaises(AssertionError, N.check_n94, N.n94_run())
        finally:
            CK.TMachine._seen_newer = real

    def test_any_newer_use_ignored(self):
        # the waiting session never released: N95 (b)'s S1 kept at B past 150 s
        real = CK.TMachine._seen_newer
        CK.TMachine._seen_newer = lambda self, sess, kind, now: None
        try:
            self.assertRaises(AssertionError, N.check_n95b, N.n95_run("b"))
        finally:
            CK.TMachine._seen_newer = real

    def test_hub_starts_toward_a_member(self):
        with Flag("HUB_DEAD_QUIET", False):
            a = N.n97_run("B")
            self.assertEqual([t for t, w in a["INITs (t, by)"] if w == "B"][:1], [35.0])
            self.assertRaises(AssertionError, N.check_n97, a, N.n97_run("AB"))

    def test_hub_run_over(self):
        # K5P draft 97: the hub's DEAD_AFTER ends the run; a non-empty packet the hub sends on the dead session later
        # begins a new one (15 s from it), and nothing is due before
        sim, M, H = N.world(0.001, hubs="B")
        sim.at(0.0, "A", lambda t: M.start_hs(t, "by hand"))
        sim.lose = lambda t, frm, desc: frm == "A" and t >= 10.0
        sim.at(20.0, "B", lambda t: H.send_control([(N.FRAME, b"")], t))
        sim.at(50.0, "B", lambda t: H.send_control([(N.FRAME, b"")], t))
        sim.run(70.0)
        self.assertEqual([t for t, w in H.fired if "DEAD_AFTER on" in w], [35.0, 65.0])
        self.assertEqual([t for t, w in H.fired if "starts no handshake" in w], [35.0, 65.0])
        self.assertFalse([e for e in sim.trace if e["from"] == "B" and e["what"].startswith("INIT")])

    def test_hub_run_not_over(self):
        # the run left open at the hub: its send of 50 s begins no new run, so the check above fails
        real = CK.TMachine._hub_toward_member
        with Flag("HUB_DEAD_QUIET", True):
            sim, M, H = N.world(0.001, hubs="B")
            orig_fire = H.fire

            def fire(now, what):
                orig_fire(now, what)
                if "starts no handshake" in what:
                    H.current.dead_over = False
            H.fire = fire
            sim.at(0.0, "A", lambda t: M.start_hs(t, "by hand"))
            sim.lose = lambda t, frm, desc: frm == "A" and t >= 10.0
            sim.at(20.0, "B", lambda t: H.send_control([(N.FRAME, b"")], t))
            sim.at(50.0, "B", lambda t: H.send_control([(N.FRAME, b"")], t))
            sim.run(70.0)
            self.assertEqual([t for t, w in H.fired if "DEAD_AFTER on" in w], [35.0])
        self.assertIs(CK.TMachine._hub_toward_member, real)

    def test_hub_starts_toward_no_hub(self):
        # the rule taken too far: a hub's DEAD_AFTER starts nothing toward another hub either
        real = CK.TMachine._hub_toward_member
        CK.TMachine._hub_toward_member = lambda self: bool(self.resp.is_hub)
        try:
            self.assertRaises(AssertionError, N.check_n97, N.n97_run("B"), N.n97_run("AB"))
        finally:
            CK.TMachine._hub_toward_member = real


if __name__ == "__main__":
    unittest.main()
