"""Control draft 89, §9.2 step 8 (L661): a joiner that hears nothing. CN162 (node-join-silent), and the three mutations."""

import unittest

from k5pref.cplane import joinwait as J
from k5pref.cplane import noderecs2 as N

_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


class TestSilent(unittest.TestCase):
    def test_cn162(self):
        g, out = gen()
        r = J.cn162(g, out)
        self.assertEqual([v["wait from"] for v in r["cases"].values()], [100, 630, 100, None, 200])
        self.assertEqual([v["result"].split(" at ")[0] for v in r["cases"].values()],
                         ["joined", "joined", "no member: the 600 further seconds ran out",
                          "the join stopped before J_REVEAL: no wait, no member's handshake", "joined"])

    def test_the_schedule(self):
        self.assertEqual(J.attempt_times(0, 70), [0, 6, 13, 22, 35, 48, 61])


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new):
        g, out = gen()
        old = getattr(J.JoinWait, attr)
        setattr(J.JoinWait, attr, new)
        try:
            with self.assertRaises(AssertionError):
                J.cn162(g, out)
        finally:
            setattr(J.JoinWait, attr, old)

    def test_silence_before_reveal_starts_the_wait(self):
        self._fails("ends_before_reveal_waits", lambda self: True)

    def test_600_s_from_the_sessions_start(self):
        self._fails("silence_from", lambda self: self.session_start + J.SILENCE_S)

    def test_the_wait_asks_on_the_join_session(self):
        def on_join_session(self, t):
            self.emit(t, "ASK joiner hub GET_ENTRIES on the join session")
            return False
        self._fails("ask", on_join_session)

    def test_the_join_session_kept_in_the_wait(self):
        """The authors' ruling: the wait begins with the join principal forgotten and a join session still up
        ended. Mutation: the session kept (the line said, nothing done)."""
        def kept(self, t):
            self.emit(t, "FORGET joiner the join principal (no join handshake on this invite again; from now it asks only "
                         "on a member's session)")
        self._fails("forget_join", kept)

    def test_the_join_principal_never_forgotten(self):
        self._fails("forget_join", lambda self, t: None)


if __name__ == "__main__":
    unittest.main()


class TestUnanswered(unittest.TestCase):
    """Control draft 90, §9.2 step 1: a joiner that is never answered stops 600 s after its first J_HELLO (CN163)."""

    def test_cn163(self):
        r = J.cn163()
        self.assertEqual([v["J_HELLO sent"] for v in r["cases"].values()],
                         ["600, at 0 to 599", "600, at 0 to 599", "600, at 1 to 600"])

    def _fails(self, attr, new):
        old = getattr(J.HelloPhase, attr)
        setattr(J.HelloPhase, attr, new)
        try:
            with self.assertRaises(AssertionError):
                J.cn163()
        finally:
            setattr(J.HelloPhase, attr, old)

    def test_hello_forever(self):
        self._fails("hello_limit", lambda self: None)

    def test_stops_at_599(self):
        self._fails("hello_limit", lambda self: 599)

    def test_counted_from_the_sessions_start(self):
        """The same second in the first two cases; the third (the session up at 1) tells them apart."""
        self._fails("hello_anchor", lambda self: self.session_start)

    def test_a_stopped_join_begins_the_wait(self):
        def waits(self, t):
            self.begin_wait(t, "the join stopped")
            self.run(t + 700)
        self._fails("after_stop", waits)
