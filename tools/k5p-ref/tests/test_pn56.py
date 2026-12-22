"""Paths draft 27's PN56 (§9: which relayed path a handshake's INITs go on): the ranking, the router told by cause, the
record, and mutations the record's check or the row's own words refuse."""

import unittest

from k5pref import pn56 as P
from k5pref.wire import T_INIT, T_COOKIE_REQ

INIT = bytes([T_INIT]) + bytes(3)
COOKIE = bytes([T_COOKIE_REQ]) + bytes(3)


class FakePaths:
    def __init__(self, states):
        self.hist = [(0, tuple(states), states[0][0], None)]
        self.times = [0]


def rank_three(t, rank=P.rank):
    states = [("P1", "Probing"), ("P2", "Validated"), ("P3", "Probing"), ("P4", "Suspect")]
    t.assertEqual(rank(states, lambda p: p == "P3"), ["P2", "P4", "P3", "P1"])


def by_cause(t, router_cls=P.Router):
    r = router_cls(FakePaths([(P.H1, "Validated"), (P.H2, "Validated")]))
    t.assertEqual(r.route("A", "INIT (handshake 1)", INIT, 0, None, None), [P.H1])
    # the INIT that answers a cookie reply goes where the reply came from, though 600 ms after the transmission
    t.assertEqual(r.route("A", "INIT with mac2 (handshake 1)", INIT, 600, P.H1, 1), [P.H1])
    # the timer's resend at 1 s goes on the next path, though 400 ms after the INIT before it
    t.assertEqual(r.route("A", "INIT resend (handshake 1)", INIT, 1000, None, 1), [P.H2])
    t.assertEqual(r.route("A", "cookie request (handshake 1)", COOKIE, 1000, None, 1), [P.H2])
    t.assertEqual(r.route("A", "INIT resend (handshake 1)", INIT, 3000, None, 1), [P.H1])      # wrapping round
    t.assertEqual(r.route("B", "RESP", INIT, 3001, P.H1, None), [P.H1])


class ByClock(P.Router):
    """The reading draft 27 rules out: a handshake datagram within 500 ms of the transmission before it is part of
    it; one later is a resend, on the next path."""

    def route(self, frm, desc, pkt, t_ms, incoming, k_now):
        if frm == "A" and (desc.startswith("INIT") or desc.startswith("cookie request")):
            k = int(desc.rsplit(" ", 1)[1].rstrip(")"))
            if k not in self.hs:
                self.last = t_ms
                return self.first(k, t_ms)
            if t_ms - self.last <= 500:
                return self.with_resend(k)
            self.last = t_ms
            return self.resend(k, t_ms)
        return super().route(frm, desc, pkt, t_ms, incoming, k_now)


class FirstHeld(P.Router):
    """Every INIT on the first relayed path it holds, whatever its state."""

    def first(self, k, t_ms):
        super().first(k, t_ms)
        self.hs[k]["on"] = P.ORDER[0]
        return [P.ORDER[0]]

    def resend(self, k, t_ms):
        super().resend(k, t_ms)
        self.hs[k]["on"] = P.ORDER[0]
        return [P.ORDER[0]]


class NoMove(P.Router):
    """Ranks, and sends every INIT of a handshake on the first of the ranking."""

    def resend(self, k, t_ms):
        super().resend(k, t_ms)
        self.hs[k]["on"] = self.hs[k]["ranking"][0]
        return [self.hs[k]["on"]]


class ConfFirst(P.Router):
    """The CONF on the first path of the ranking, not the RESP's."""

    def conf_path(self, k, incoming):
        super().conf_path(k, incoming)
        self.hs[k]["resp"] = self.hs[k]["ranking"][0]
        return [self.hs[k]["ranking"][0]]


class TestRule(unittest.TestCase):
    def test_three_ranks(self):
        rank_three(self)

    def test_by_cause(self):
        by_cause(self)


class TestRecord(unittest.TestCase):
    def test_pn56(self):
        P.pn56()


class TestMutants(unittest.TestCase):
    def test_no_hub_rank(self):
        def two(states, hub_live):
            first = [p for p, st in states if st in P.FIRST_RANK]
            return first + [p for p, _st in states if p not in first]
        with self.assertRaises(AssertionError):
            rank_three(self, two)

    def test_by_clock(self):
        with self.assertRaises(AssertionError):
            by_cause(self, ByClock)

    def test_first_held(self):
        x = P.run("a", FirstHeld)
        with self.assertRaises(AssertionError):
            P.check("a", x)
        # the row: every INIT of every attempt from 120 s on H1's path, and at 180 s no session with B
        late = [r for r in P.inits(x) if r[0] >= 120]
        self.assertTrue(late and all(r[3] == P.H1 for r in late), late)
        self.assertEqual(
            x["at 180 s (after every step of that instant): A's sessions for data with B, not at REJECT_AFTER"], [])

    def test_no_move(self):
        x = P.run("b", NoMove)
        with self.assertRaises(AssertionError):
            P.check("b", x)
        # the row: the INITs of 120, 121 and 123 s all on H1's path, nothing Established before the give-up at 125 s
        first = [r for r in P.inits(x) if 120 <= r[0] < 125]
        self.assertEqual([(r[0], r[3]) for r in first], [(120.0, P.H1), (121.0, P.H1), (123.0, P.H1)])
        made = x["the first session made after 0 s: Established at A (s)"]
        self.assertTrue(made is None or made >= 125, made)

    def test_conf_on_the_first(self):
        x = P.run("b", ConfFirst)
        with self.assertRaises(AssertionError):
            P.check("b", x)

    def test_probes_not_counted(self):
        # a probe not counted as an empty packet by K5P's timers: in (a) nothing authenticates at A after H1 stops
        # until a keepalive, and DEAD_AFTER starts a handshake long before REKEY_AFTER
        old = P.Sim.probe
        P.Sim.probe = lambda self, t_ms, pid: None
        try:
            x = P.run("a")
            with self.assertRaises(AssertionError):
                P.check("a", x)
        finally:
            P.Sim.probe = old


if __name__ == "__main__":
    unittest.main()
