"""Job 76 part 2: the relay rows the audit found unexercised (group A, and nine rows of group B), each a record, and a
mutation aimed at each harm."""

import unittest
from collections import OrderedDict

from k5pref import relay as RL, relay76 as M, relayclock as RC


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

    # group A
    def test_a_hub_that_reads_a_byte_past_10(self):
        old = RL.Hub.receive

        def reads(self, d, src, now):
            if d[10] != 0x04:                    # it looks at the inner packet's type
                return self._drop("the inner packet is not a transport packet")
            return old(self, d, src, now)
        self._fails(RL.Hub, "receive", reads, M.r0_1_hub_reads_nothing)

    def test_a_hub_that_changes_a_byte_past_10(self):
        old = RL.Hub.receive

        def changes(self, d, src, now):
            r = old(self, d, src, now)
            if r[0] == "queued":
                ps, dd, to, addr, note = self.queues[r[1]][-1]
                self.queues[r[1]][-1] = (ps, dd[:-1] + bytes([dd[-1] ^ 1]), to, addr, note)
            return r
        self._fails(RL.Hub, "receive", changes, M.r0_1_hub_reads_nothing)

    def test_a_set_kept_after_its_peers_device_key_is_replaced(self):
        self._fails(RL.Hub, "key_replaced", lambda self, old, hp, now: (self.add_peer(hp), [])[1],
                    M.r2_6_device_key_replaced)

    def test_data_passed_on_a_relayed_path_with_the_lease_out(self):
        self._fails(RL.RelayPeer, "lease_allows_data", lambda self, other: True, M.r4_17_data_with_lease_out)

    def test_an_unused_ctype_taken(self):
        self._fails(RL, "PEER_TAKES", RL.PEER_TAKES + (0x3D, 0x3E, 0x3F), M.r8_2_unused_ctypes)

    def test_a_grant_delivered_on_a_non_normal_session(self):
        self._fails(RL.RelayPeer, "session_ok", lambda self, kind: True, M.r3_1_normal_sessions_only)

    def test_an_open_from_a_peer_not_admitted(self):
        self._fails(RL.Hub, "opener_ok", lambda self, A, session: session is not None and session.get("kind") == "normal",
                    M.r3_19_open_from_unadmitted)

    def test_a_grant_kept_after_a_start(self):
        self._fails(RL.RelayPeer, "started", lambda self, now: None, M.r3_30_grants_after_a_start)

    def test_a_set_kept_when_its_own_state_stops_admitting(self):
        self._fails(RL.RelayPeer, "state_changed", lambda self, now: [], M.r7_8_own_state_erases)

    def test_a_set_erased_without_its_close(self):
        """Relay draft 12, §7: the erase on its own state sends RELAY_CLOSE for the set to the hub."""
        old = RL.RelayPeer.state_changed

        def silent(self, now):
            old(self, now)
            return []
        self._fails(RL.RelayPeer, "state_changed", silent, M.r7_8_own_state_erases)

    def test_a_peer_taking_sub_01(self):
        self._fails(RL.RelayPeer, "sub_ok", lambda self, sub: True, M.r8_1_peer_drops_sub)

    # group B
    def test_a_new_id_equal_to_a_live_one(self):
        self._fails(RL.Hub, "_new_id", lambda self: self._ids.pop(0), M.r2_4_fresh_ids)

    def test_grants_repeated_without_limit(self):
        self._fails(RL, "REPEAT_EVERY", 0.0, M.r3_24_one_repeat_a_second)

    def test_forwarded_with_no_validated_path_to_the_receiver(self):
        self._fails(RL.Hub, "path_to", lambda self, R, lane: R.paths.get(lane) or R.paths.get(0) or [None, "none"],
                    M.r4_6_no_path_to_receiver)

    def test_the_byte_bucket_not_enforced(self):
        self._fails(RL.Hub, "bucket_allows", lambda self, ps, sender, n, now: True, M.r6_1_byte_bucket)

    def test_an_open_within_10_s_after_refuse_3_or_4(self):
        self._fails(RL.RelayPeer, "refuse_wait", lambda self, prev: 0.0, M.r3_18_refusal_waits)

    def test_opens_not_capped_at_one_in_10_s(self):
        self._fails(RC, "OPEN_CAP", 0, M.r3_13_open_cap)

    def test_b_equal_to_a_accepted(self):
        self._fails(RL.Hub, "named_ok", lambda self, a, B, b: B is not None and B.member and B.admit == "yes",
                    M.r3_20_b_equal_a)

    def test_bs_per_peer_limit_not_checked(self):
        self._fails(RL.Hub, "limit_reached", lambda self, a, b: sum(1 for k in self.sets if a in k) >= self.per_peer
                    or len(self.sets) >= self.total, M.r3_26_limits)

    def test_the_hubs_total_not_checked(self):
        self._fails(RL.Hub, "limit_reached", lambda self, a, b: any(sum(1 for k in self.sets if x in k) >= self.per_peer
                                                                     for x in (a, b)), M.r3_26_limits)

    def test_a_name_whose_prefixes_name_the_hub(self):
        old = RL.source_name

        def wide(hub_pid, peer_pid, path_id):
            addr, port = old(hub_pid, peer_pid, path_id)
            return addr[:1] + RL.HASH(b"hub", hub_pid)[:5] + addr[6:], port   # /32 and /48 shared by every pair at a hub
        self._fails(RL, "source_name", wide, M.r5_6_prefix_buckets)


if __name__ == "__main__":
    unittest.main()
