"""Control draft 144, §9.2 step 8: a joiner's member session is restricted, and the joiner asks for the log and takes
it on that session. Rows CN162 (node-join-silent) and CN164 (node-join-past-done), with their mutations."""

import unittest

from k5pref import joinpast as JP
from k5pref.cplane import joinwait as JW
from k5pref.cplane import noderecs2 as N

_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


def cn162():
    g, out = gen()
    return JW.cn162(g, out)


class TestKind(unittest.TestCase):
    def test_a_joiner_is_behind(self):
        self.assertEqual(JW.member_session_kind(JW.NO_ROSTER_EPOCH, 9, False), "restricted")
        self.assertTrue(JW.fetches_on("restricted"))

    def test_the_lines(self):
        line = "HANDSHAKE joiner hub as a member: answered; a restricted session (the joiner is behind: K5P §8.4)"
        for rec in (cn162(), JP.cn164()):
            got = [l.split(" > ", 1)[1] for c in rec["cases"].values() for l in c["log"] if "as a member: answered" in l]
            self.assertTrue(got)
            self.assertEqual(set(got), {line})


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new):
        old = getattr(JW, attr)
        setattr(JW, attr, new)
        try:
            with self.assertRaises(AssertionError):
                cn162()
            with self.assertRaises(AssertionError):
                JP.cn164()
        finally:
            setattr(JW, attr, old)

    def test_a_joiner_that_takes_only_a_normal_session(self):
        """It waits for a normal session, which never comes while it is behind: both rows fail."""
        self._fails("fetches_on", lambda kind: kind in ("normal", "control-only"))

    def test_the_member_session_said_normal(self):
        self._fails("member_session_kind", lambda own, peer, held: "normal")


if __name__ == "__main__":
    unittest.main()
