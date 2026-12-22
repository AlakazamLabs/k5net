"""K5P draft 103 (§8.5 L609, §5 DEAD_AFTER L432): a restricted session that is a machine's only session with the peer is
erased 15 s after the first non-empty packet sent on it since a packet last authenticated there; the run is dropped when
a normal or control-only session counts again. N60 (rewritten), N101 and N48, with mutations. And K5P draft 104 (§8.6
L619): the address a session the machine began counts against is the RESP's source, with a mutation."""

import unittest

from k5pref import clock as CK, deadsession as D, n101 as N, scenarios as SC
from k5pref import fixtures as F
from k5pref.wire import parse_addr


def fails(test, attr, fn):
    old = getattr(CK, attr)
    setattr(CK, attr, not old)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(CK, attr, old)


def n101_all():
    for case in ("a", "b", "c", "d"):
        sim, _did = N.run(case)
        N.check(case, sim)


def dropped_run():
    """N60 (a)'s world. O's run on its restricted only-session begins with the PK2 of 7.5 s. From 10 s to 12 s a normal
    session with R counts at O (stated: the counting test reads true then, as when a packet authenticates on a dead
    normal session), so the run is dropped; once none counts the next non-empty packet O sends there, its PK2 resend of
    15.5 s, begins a new run: O erases at 30.5 s, not 22.5 s."""
    sim = D.Sim()
    pre = D.Sim()
    D.start_v1(pre)
    pre.run(1.0)
    A = D.reimage(sim, "A")
    B = D.reimage(sim, "B", kept_key=pre.B.store.current)
    sim.lose = lambda t, frm, d: d.startswith("PK2") and t < 40.0
    counting = []
    orig = A.counts_any
    A.counts_any = lambda: bool(counting) or orig()

    def on(t):
        counting.append(t)
        A._track_counting(t)
        return []

    def off(t):
        counting.clear()
        A._track_counting(t)
        return []
    sim.at(10.0, "A", on)
    sim.at(12.0, "A", off)
    sim.at(0.0, "A", lambda t: A.send_ip(t))
    sim.run(35.0)
    assert counting == [] and A._counted is False
    erased = D.n60_erased(A)
    assert erased[:1] == [30.5], A.fired


def began_src():
    """A stepped pair: A begins a handshake; B's RESP reaches A from another address than the one A sent its INIT to
    (B's 198.18.0.2:40000). The session A began counts against the RESP's source (§8.6, draft 104)."""
    A, B, net = SC.pair()
    other = (parse_addr("198.18.0.77"), 40001)
    A.set_inputs(SC.hs_inputs(1), SC.ex_inputs(1))
    B.set_inputs(SC.hs_inputs(1), SC.ex_inputs(1))
    (d, init), = A.initiate(1, 0.0)
    (d, resp), = B.receive("INIT", init, 0.0, src=A.addr)
    (d, conf), = A.receive("RESP", resp, 0.0, src=other)
    out = B.receive("CONF", conf, 0.0, src=A.addr)
    A.receive("ACK", out[0][1], 0.0, src=other)
    s = A.sessions[F.index_i]
    assert s.src == other and s.src != A.peer_addr, s.src


class TestK103(unittest.TestCase):
    def test_n60(self):
        D.n60()

    def test_n101(self):
        N.n101()

    def test_n48(self):
        D.n48()

    def test_run_dropped(self):
        dropped_run()

    def test_began_src(self):
        began_src()


class TestMutants(unittest.TestCase):
    def test_rule_absent(self):
        """Without the 15 s on a restricted only-session, N60 and N101 fail."""
        fails(self, "RESTRICTED_DEAD", lambda: D._n60("a"))
        fails(self, "RESTRICTED_DEAD", lambda: D._n60("b"))
        fails(self, "RESTRICTED_DEAD", n101_all)
        fails(self, "RESTRICTED_DEAD", D.n48)

    def test_run_not_dropped(self):
        """A run not dropped when a normal session counts again erases at the old run's 15 s."""
        fails(self, "RUN_DROPPED", dropped_run)

    def test_began_src_is_the_init_destination(self):
        """The mutation: a session this machine began counts against the address its INIT went to."""
        old = SC.Machine.began_src
        SC.Machine.began_src = lambda self, hs: self.peer_addr
        try:
            with self.assertRaises(AssertionError):
                began_src()
        finally:
            SC.Machine.began_src = old


if __name__ == "__main__":
    unittest.main()
