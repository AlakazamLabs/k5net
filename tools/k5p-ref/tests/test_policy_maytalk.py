"""Policy draft 6, §1 and §2: may_talk and which sessions exist, each rule by itself, the AV5 vector, and the mutations."""

import unittest
from collections import OrderedDict

from k5pref.cplane.state import Rule
from k5pref.policy import maytalk as M

P = M.PID


def w(extra_rules=(), extra_members=(), carried=()):
    rules = M.av5_rules()
    for k, r in extra_rules:
        rules[k] = (r, k)
    if extra_members:
        P["F"] = bytes([0xF6]) * 16
    try:
        return M.make_world(rules, extra_members, carried)
    finally:
        P.pop("F", None)


class TestRules(unittest.TestCase):
    def test_av5_answers(self):
        W = w()
        for a in "ABCDE":
            for b in "ABCDE":
                want = a != b and frozenset((a, b)) in M.AV5_TRUE
                self.assertEqual(M.may_talk(W, P[a], P[b])[0], want, (a, b))

    def test_either_direction(self):
        """R2 is role 4 -> role 2 only: B (role 2) and C (role 4) may talk, asked either way."""
        W = M.make_world(OrderedDict([("R2", M.av5_rules()["R2"])]))
        self.assertTrue(M.may_talk(W, P["C"], P["B"])[0])
        self.assertTrue(M.may_talk(W, P["B"], P["C"])[0])

    def test_the_signer_never(self):
        """AN20's rule any -> any: every pair of different members talks, but none with D."""
        W = M.make_world(OrderedDict([("R9", (Rule(0, M.ANY, 0, M.ANY, 0, 0, 65535), "any"))]))
        for x in "ABCE":
            self.assertFalse(M.may_talk(W, P[x], P["D"])[0])
            self.assertFalse(M.may_talk(W, P["D"], P[x])[0])
        self.assertTrue(M.may_talk(W, P["B"], P["E"])[0])

    def test_a_hub_never(self):
        W = M.make_world(OrderedDict([("R9", (Rule(0, M.ANY, 0, M.ANY, 0, 0, 65535), "any")),
                                      ("R8", (Rule(2, P["H"], 2, P["E"], 6, 1, 1), "hub"))]))
        for x in "ABCE":
            self.assertFalse(M.may_talk(W, P[x], P["H"])[0])
            self.assertFalse(M.may_talk(W, P["H"], P[x])[0])
        self.assertFalse(M.part_matches(0, M.ANY, W, P["H"]))
        self.assertFalse(M.part_matches(2, P["H"], W, P["H"]))

    def test_itself_never(self):
        W = w()
        for x in "ABCDEH":
            self.assertEqual(M.may_talk(W, P[x], P[x]), (False, ["the same machine"]))

    def test_a_carried_removal_never(self):
        """F, role 1, still listed in the state, is on the carried-removal list: R1 (role 1 -> any) does not reach it."""
        W = w(extra_members=[("F", 1)], carried=[bytes([0xF6]) * 16])
        F = bytes([0xF6]) * 16
        for x in "ABCE":
            self.assertFalse(M.may_talk(W, F, P[x])[0])
            self.assertFalse(M.may_talk(W, P[x], F)[0])
        self.assertIn("carried-removal", M.may_talk(W, F, P["B"])[1][0])

    def test_kind_2_naming_no_member_matches_nothing(self):
        """AN17's three: a peer_id that is not a member, the signer's machine, a hub; E stays unconnected to B."""
        X = bytes([0x58]) * 16
        W = w(extra_rules=[("R6", Rule(2, X, 2, P["E"], 6, 1, 1)), ("R7", Rule(2, P["D"], 2, P["E"], 6, 1, 1)),
                           ("R8", Rule(2, P["H"], 2, P["E"], 6, 1, 1))])
        self.assertFalse(M.part_matches(2, X, W, X))
        self.assertFalse(M.part_matches(2, P["D"], W, P["D"]))
        self.assertFalse(M.part_matches(2, P["H"], W, P["H"]))
        self.assertEqual(M.may_talk(W, P["E"], P["B"]), (False, ["no rule connects them"]))

    def test_kind_1_can_not_name_role_5(self):
        """A kind-1 part with role 5 (malformed by Control §3.6, so forced here) matches nothing."""
        W = w()
        self.assertFalse(Rule(1, M.role(5), 0, M.ANY, 6, 22, 22).well_formed())
        self.assertFalse(M.part_matches(1, M.role(5), W, P["D"]))
        self.assertTrue(M.part_matches(1, M.role(1), W, P["A"]))

    def test_section_2_rows(self):
        W = w()
        self.assertEqual(M.admit_at_most(W, P["A"], P["H"])[1], "yes")
        self.assertEqual(M.admit_at_most(W, P["D"], P["H"])[1], "yes")
        self.assertEqual(M.admit_at_most(W, P["A"], P["B"])[1], "yes")
        self.assertEqual(M.admit_at_most(W, P["A"], P["D"])[1], "no")
        self.assertEqual(M.admit_at_most(W, P["D"], P["A"])[1], "no")
        self.assertEqual(M.admit_at_most(W, P["B"], P["E"]), ("any other member (no rule connects the two)", "no"))
        self.assertIsNone(M.admit_at_most(W, P["H"], P["A"])[1])

    def test_the_vector(self):
        M.av5()


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, *rows):
        old = getattr(M, attr)
        setattr(M, attr, new)
        try:
            with self.assertRaises(AssertionError):
                M.av5()
            for row in rows:
                with self.assertRaises(AssertionError):
                    row()
        finally:
            setattr(M, attr, old)

    def test_one_direction_only(self):
        self._fails("orders", lambda a, b: ((a, b),),
                    TestRules("test_either_direction").test_either_direction)

    def test_the_signer_can_talk(self):
        self._fails("is_signer", lambda W, pid: False, TestRules("test_the_signer_never").test_the_signer_never)

    def test_a_hub_can_be_f_or_t(self):
        self._fails("is_member", lambda W, pid: (pid in W.members and pid not in W.carried) or pid in W.hubs,
                    TestRules("test_a_hub_never").test_a_hub_never)

    def test_a_carried_removal_still_talks(self):
        self._fails("is_member", lambda W, pid: pid in W.members,
                    TestRules("test_a_carried_removal_never").test_a_carried_removal_never)

    def test_kind_1_matches_role_5(self):
        """Mutant: kind 1 compares the byte with the role, with no range. Caught by the part test only: a kind-1 rule
        naming role 5 is malformed (Control §3.6), so no world of AV5 holds one, and may_talk refuses D by itself."""
        old = M.part_matches

        def mutant(kind, v, W, pid):
            if kind == 1:
                return M.is_member(W, pid) and W.members.get(pid) == v[0]
            return old(kind, v, W, pid)
        M.part_matches = mutant
        try:
            with self.assertRaises(AssertionError):
                TestRules("test_kind_1_can_not_name_role_5").test_kind_1_can_not_name_role_5()
            M.av5()                                    # AV5 does not move under it
        finally:
            M.part_matches = old


if __name__ == "__main__":
    unittest.main()
