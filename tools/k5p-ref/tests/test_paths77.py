"""Job 77: paths group C (liveness, failover and interoperability) as clocked records, with a mutation aimed at each
harm: a stall, a flap, a lost recovery, or two implementations that disagree."""

import unittest

from k5pref import paths77 as M, pathsclock as C, pathsm as PM


class TestRecords(unittest.TestCase):
    def test_each(self):
        for f in M.RECORDS:
            f()


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, record):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(obj, attr, old)

    def test_a_hub_that_sends_a_list(self):
        self._fails(M.Role, "sends_list", lambda self: True, M.pa1_6_hub)

    def test_relayed_ranked_first(self):
        self._fails(M, "rank_of", lambda kind, rk=None: 1 if kind == "relayed" else (1 if rk == "host" else 2), M.pa1_8_ranks)

    def test_probing_without_traffic(self):
        self._fails(M.Gated, "probing_allowed", lambda self, peer, t: True, M.pa3_4_probing_gate)

    def test_the_relayed_path_not_kept_warm(self):
        self._fails(M.Warm, "needs_open", lambda self, t: False, M.pa5_6_warm)

    def test_a_relayed_lane_above_the_hubs_count_on_its_own_socket(self):
        old = M.lane_send
        self._fails(M, "lane_send", lambda l, o, k, h, a: old(l, o, k, 99, a), M.pa5_7_lanes)

    def test_sending_on_with_no_path(self):
        self._fails(M.DeadSim, "send_data", lambda self, t: self.data.append((t, ["d"])) if t % 100 == 0 else None,
                    M.pa5_10_sending_stops)

    def test_a_receiver_that_takes_only_validated_paths(self):
        self._fails(M, "accepts", lambda state: state == "Validated", M.pa5_11_any_path)

    def test_a_silent_path_trusted(self):
        self._fails(M.Restart, "trusted", lambda self, t, path: True, M.pa6_6_traffic_again)

    def test_a_member_size_probing_its_hub(self):
        self._fails(M, "size_probes", lambda h, ph, tr: True, M.pa6_7_hub_size_probes)

    def test_one_peers_address_listed_to_another(self):
        self._fails(M.Lists, "one_peer_records", lambda self, peer, table, hub: list(self.observed.values()), M.pa7_4_one_peer)

    def test_a_list_resent_every_minute_without_traffic(self):
        old = M.CandSender.resend_due

        def no_gate(self, t):
            tr, self.traffic = self.traffic, True
            try:
                return old(self, t)
            finally:
                self.traffic = tr
        self._fails(M.CandSender, "resend_due", no_gate, M.pa7_6_cand_sending)

    def test_a_hub_taking_a_path_from_a_source(self):
        self._fails(PM.Machine, "path_from_source",
                    lambda self, t, peer, src, table: self.create(t, peer, table, "direct", src, 0, "its source"),
                    M.pa7_8_hub_learns_nat)

    def test_a_report_that_makes_a_path_suspect(self):
        old = M.ReportEffect.on_report

        def suspect(self, t, path, s, r):
            path["state"] = "Suspect"
            return old(self, t, path, s, r)
        self._fails(M.ReportEffect, "on_report", suspect, M.pa7_23_report_no_state)

    def test_reports_once_a_second(self):
        self._fails(M.ReportClock, "every_ms", lambda self: 1000, M.pa7_17_reports_twice)

    def test_counters_noted_every_300_ms(self):
        self._fails(M.LaneNoter, "every_ms", lambda self: 300, M.pa7_19_settled)

    def test_a_report_on_a_limited_session_taken(self):
        self._fails(M, "report_on", lambda kind: [], M.pa7_28_reports_not_acked)

    def test_an_outer_icmp_message_that_lowers_the_size(self):
        self._fails(M.Watched, "on_outer_icmp", lambda self, t, mtu: setattr(self, "size", 1232), M.pa8_3_df_and_icmp)

    def test_one_miss_drops_the_size(self):
        self._fails(M.SizeWatch, "misses_to_drop", lambda self: 1, M.pa8_4_watching)

    def test_the_hint_kept_after_the_peer_leaves(self):
        self._fails(M.HintStore, "peer_left_roster", lambda self, t, peer: None, M.pa9_4_hint_store)


if __name__ == "__main__":
    unittest.main()
