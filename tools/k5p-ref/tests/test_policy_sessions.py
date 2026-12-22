"""Reference job 58: every SESSION between two members in every record is one may_talk allows in that record's state
(policy §2: a pass never opens a session the policy forbids). The remade node-pass, its negative case,
and the mutation 'a pass opens a session between members no rule connects'."""

import os
import unittest

from k5pref.cplane import noderecs2 as N
from k5pref.policy import sessions as S

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


class TestSessions(unittest.TestCase):
    def test_every_record(self):
        g, _out = gen()
        flags = {k: v for k, v in S.check_dir(NODE, g).items() if v}
        self.assertEqual(flags, {})

    def test_no_exemption(self):
        """No record is exempt. A record whose machines its state doesn't name is flagged."""
        self.assertFalse(hasattr(S, "EXEMPT"))
        g, _out = gen()
        self.assertEqual(S.check("node-notice", {"log": ["SESSION P M"]}, g),
                         [("P", "M", "not judged: no state in the record names its members")])

    def test_every_machine_is_admitted(self):
        """node-fork's machines in its state: a label its state does not name, or a hub label naming a member, is flagged."""
        g, _out = gen()
        self.assertEqual(S.check("node-fork", {"log": ["SESSION ha M", "SESSION hx M"]}, g)[0],
                         ("hx", None, "not judged: not named in the record's state"))

    def test_every_record_with_sessions_is_registered(self):
        """A record with SESSION lines that the registry does not name is a flag of its own."""
        self.assertEqual(S.check("node-new", {"log": ["SESSION hub x"]}, None)[0][2],
                         "a record with SESSION lines that the registry does not name")

    def test_a_forbidden_session_is_flagged(self):
        g, _out = gen()
        self.assertEqual(S.check("node-pass", {"log": ["SESSION bravo alpha", "SESSION bravo charlie"]}, g),
                         [("bravo", "charlie", "may_talk false: no rule connects them")])

    def test_node_pass_as_built(self):
        g, _out = gen()
        rec = N.node_pass(g)
        self.assertEqual(S.check("node-pass", rec, g), [])
        log = rec["log"]
        self.assertIn("SESSION bravo alpha", log)
        self.assertNotIn("SESSION bravo charlie", log)
        self.assertIn("> PASSED alpha p1", log)
        self.assertFalse([l for l in log if l.startswith("> SEND") and " PASS p2" in l])    # draft 88: targets only
        self.assertIn("> ADMIT charlie bravo no (policy §2: any other member (no rule connects the two))", log)
        self.assertEqual(rec["at the end"]["charlie"]["passes"], [])


class TestMutant(unittest.TestCase):
    def test_a_pass_opens_a_session(self):
        """Mutant: the holder opens a session to each target it has none with, and presents the pass there."""
        old = N.present_to
        N.present_to = lambda site, holder, targets, talk: sorted(set(site.peers(holder)) | set(targets))
        try:
            g, _out = gen()
            with self.assertRaises(AssertionError):
                N.node_pass(g)
        finally:
            N.present_to = old


if __name__ == "__main__":
    unittest.main()
