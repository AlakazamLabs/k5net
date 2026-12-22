"""Reference job 59 (revised): the session check judges every tier 2 case, no part exempt. The peers each
part names for a session are pinned; KD's sessions with named members are judged with may_talk in the case's state (with
its RULE lines' entry, README). Since the regeneration (a rule connecting every pass holder) there is no flag.
A new part, a new peer or a new flag fails."""

import os
import unittest

from k5pref.cplane import noderecs2 as N
from k5pref.policy import sessions as S

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")


class TestTier2(unittest.TestCase):
    def test_every_part_is_declared(self):
        parts = sorted({c["id"][3:5] for c in S.tier2_cases(CASES)})
        self.assertEqual(parts, ["KA", "KB", "KC", "KD", "KH", "KS"])
        self.assertEqual(list(S.TIER2_PARTS), parts)
        self.assertEqual(sum(1 for _ in S.tier2_cases(CASES)), 167)

    def test_the_peers_each_part_names(self):
        self.assertEqual(dict(S.tier2_peers(CASES)), {
            "KA": [], "KB": ["h2", "h3"], "KC": ["ha", "hb", "hc"],
            "KD": ["alpha", "bravo", "hub", "s1", "s2", "s3", "s4", "s5"],
            "KH": ["h1", "h2", "h3", "m1", "sn2", "sn3"],
            "KS": ["console", "force", "h1", "h2", "h3", "hf", "net"]})

    def test_kh_every_pair_has_a_hub(self):
        for c in S.tier2_cases(CASES):
            if c["id"][3:5] == "KH":
                for a, b in S.tier2_sessions(c):
                    self.assertTrue(a in ("h1", "h2", "h3") or b in ("h1", "h2", "h3"), (c["id"], a, b))

    def test_rule_ignored_flags_the_four(self):
        """Mutant: the RULE lines' entry is not built: the pass cases with a RULE line are flagged again (T2-KD-42 has
        one too: bravo presents its pass to charlie; and the holder's cases with a session with bravo, T2-KD-43, 49 and
        52; 50 and 51 have a RULE line and no such session)."""
        from k5pref.cplane import tier2 as T2
        g, _out = N._gen()
        old = T2.add_rules
        T2.add_rules = lambda W, pairs: None
        try:
            self.assertEqual([f[0] for f in S.tier2_flags(g, CASES)],
                             ["T2-KD-17", "T2-KD-18", "T2-KD-23", "T2-KD-37", "T2-KD-42", "T2-KD-43", "T2-KD-49",
                              "T2-KD-52"])
        finally:
            T2.add_rules = old

    def test_the_flags(self):
        g, _out = N._gen()
        self.assertEqual(S.tier2_flags(g, CASES), PENDING)


# The regeneration (main: RULE bravo charlie in T2-KD-17, 18, 23 and 37) is in: no flag.
PENDING = []


if __name__ == "__main__":
    unittest.main()
