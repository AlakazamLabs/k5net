"""Job 77: relay group C (liveness and recovery) as records, EN29 and EN30 among them, with a mutation aimed at each
stall or lost recovery."""

import unittest

from k5pref import clock as K, relay as RL, relay77 as M, relayclock as RC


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

    def test_en29s_open_never_coming_after_the_second_crash(self):
        """The brief's: §3's second-case open on the new session never sent, so no new set through hub 1."""
        self._fails(M.TwoHubs, "opens_on_new_session", lambda self, peer: False, M.en29)

    def test_dead_after_shortened(self):
        self._fails(M, "DEAD_AFTER_MS", 5000, M.en30)

    def test_a_pair_with_no_traffic_measured(self):
        self._fails(M.TwoHubs, "traffic_for", lambda self, peer, t: True, M.r7_12_no_traffic)

    def test_the_10_s_counted_while_the_hub_path_is_down(self):
        self._fails(RC.Driver, "hub_counts", lambda self, t: None, M.r3_11_ten_seconds_both_hold)

    def test_an_old_grant_arriving_late_taken(self):
        """The brief's."""
        self._fails(RL.RelayPeer, "late_grant", lambda self, held, got: False, M.r3_32_late_old_grant)

    def test_a_duplicate_charged_twice(self):
        """The brief's."""
        self._fails(RL.Hub, "charge_copy", lambda self, ps, sender, n, now: self.bucket_allows(ps, sender, n, now),
                    M.r4_5_copy_charged_once)

    def test_the_hubs_figure_used_alone(self):
        self._fails(RL.RelayPeer, "path_size", lambda self, h, o: self.sets[(h, o)]["size"], M.r5_12_smaller_size)

    def test_frames_on_a_previous_session(self):
        self._fails(RL.RelayPeer, "frame_session", lambda self, h: next(x for x in self.hub_sessions[h]
                                                                         if x["kind"] == "normal" and x["alive"]),
                    M.r3_3_current_session)

    def test_a_close_with_another_set_no_taken(self):
        self._fails(RL.Hub, "close_applies", lambda self, ps, set_no: ps is not None, M.r3_35_close_with_another_set_no)

    def test_a_hub_that_follows_a_datagrams_source(self):
        old = RL.Hub.receive

        def follows(self, d, src, now):
            e = self.table.get(d[2:10])
            if e is not None:
                self.peers[e[0]].paths[0] = [src, "Validated"]
            return old(self, d, src, now)
        self._fails(RL.Hub, "receive", follows, M.r4_18_hub_follows_a_roam)

    def test_a_cookie_keyed_by_the_pair_not_the_path(self):
        old = K.TMachine.cookie_for

        def by_pair(self, addr, now):
            for a, c in self.cookies.items():
                if a[0][:8] == addr[0][:8]:
                    return c[0]
            return old(self, addr, now)
        self._fails(K.TMachine, "cookie_for", by_pair, M.r5_2_sender_names)

    def test_the_doubling_reset_by_a_grant_that_is_then_closed(self):
        """K5net's, relay draft 13: the doubling goes back to 10 s only when a set has stood 10 s."""
        def resets(self, key):
            self.waits.pop(key, None)
            self.wait_base.pop(key, None)
        self._fails(RL.RelayPeer, "grant_ends_waits", resets, M.en33)

    def test_no_open_when_the_lease_is_back(self):
        """Relay draft 14: B, which closed grants only for its lease, opens when the lease holds again; draft 13's B
        does not, and A opens at 73 s at the end of its wait."""
        self._fails(RL.RelayPeer, "lease_holds_again", lambda self, other, now, req, normal_with=None, lanes=1: [],
                    M.en33)

    def test_a_young_close_with_no_wait(self):
        self._fails(RL.RelayPeer, "closed_young", lambda self, life: False, M.en33)

    def test_an_old_close_that_makes_the_asker_wait(self):
        self._fails(RL.RelayPeer, "closed_young", lambda self, life: True, M.en34)

    def test_a_hub_that_does_not_size_probe(self):
        from k5pref import pathsrest as PR
        self._fails(PR.Pmtu, "tick", lambda self, t: None, M.r5_11_hub_size_probes)


if __name__ == "__main__":
    unittest.main()
