"""Job 75: the rest of group C (paths §6 keepalives, §7.2-§7.3 tags, reports and pacing, §8 PMTU and the relayed sizes,
§9 roaming and the hint; policy §4.1's lifetimes) and group D (policy §6, paths §7.3's record semantics), as clocked
records, with seven mutations aimed at the harm."""

import unittest

from k5pref import pathsrest as PR, pathsrestvec as PRV
from k5pref.policy import engine as EN, policyvec as PV


class TestRecords(unittest.TestCase):
    def test_records(self):
        for f in PRV.RECORDS:
            f()

    def test_policy_records(self):
        PV.s4_lifetimes(), PV.s6_rules_in_words(), PV.an25()

    def test_report_bounds(self):
        tags = [bytes([0, 0, 0, i + 1]) for i in range(16)]
        b = PR.report_body([(t, i, i, i) for i, t in enumerate(tags)], [])
        self.assertEqual(len(b), 4 + 24 * 16)
        self.assertEqual(len(PR.report_parse(b)[0]), 16)

    def test_zero_tag_never_ok(self):
        self.assertFalse(PR.tag_ok(PR.ZERO_TAG, set()))


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, record):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(obj, attr, old)

    def test_a_keepalive_where_no_nat_may_be(self):
        self._fails(PR.Keepalives, "needs", lambda self, p: True, PRV.k1_keepalives)

    def test_a_tag_of_zero_accepted(self):
        self._fails(PR, "tag_ok", lambda tag, used: tag not in used, PRV.r1_tags_reports)

    def test_a_report_naming_more_than_16(self):
        self._fails(PR, "report_limit", lambda: 17, PRV.r1_tags_reports)

    def test_the_pmtu_block_not_kept_for_10_minutes(self):
        self._fails(PR.Pmtu, "block_ms", lambda self: 60000, PRV.m1_pmtu)

    def test_small_path_never_cleared(self):
        self._fails(PR.Pmtu, "clears_small", lambda self, size: False, PRV.m2_small_path)

    def test_the_hint_written_at_the_step_to_suspect(self):
        self._fails(PR.Hint, "writes_on", lambda self, old, new: (old == "Probing" and new == "Validated") or
                    (old == "Validated" and new == "Suspect") or
                    (old in ("Validated", "Suspect") and new in ("Probing", "erased")), PRV.h1_hint_writes)

    def test_a_refusal_log_over_its_per_peer_cap(self):
        self._fails(EN, "LOG_PER_PEER", 33, PV.an25)


if __name__ == "__main__":
    unittest.main()
