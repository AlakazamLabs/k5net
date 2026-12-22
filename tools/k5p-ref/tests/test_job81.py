"""Job 81 part 2: K5P's group A and group B rows as records (k5pref/groupa81.py), each with a mutation aimed at its harm.
The committed files are checked by tests/test_vectors (every set of vectors.all_sets)."""

import unittest

from k5pref import budgets as B, clock as CK, control as CT, fragments as FR, groupa81 as G, keyupdate as KU
from k5pref import pairkey as PKM, responder as RS, scenarios as SC, transport as TR
from k5pref.handshake import Initiator
from k5pref.wire import Z32


class TestRecords(unittest.TestCase):
    def test_each(self):
        for f in G.GROUP_A + G.GROUP_B:
            f()


class TestMutants(unittest.TestCase):
    def _fails(self, patches, record):
        old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
        for obj, attr, new in patches:
            setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            for obj, attr, v in old:
                setattr(obj, attr, v)

    # ---- the ten K5net named
    def test_a_late_resp_for_an_abandoned_handshake_taken(self):
        orig = Initiator.process_resp

        def any_state(self, pkt, trace=None, expect=None, now=None):
            self.state = "AwaitResp"
            return orig(self, pkt, trace, expect, now)
        self._fails([(Initiator, "process_resp", any_state)], G.k4_3_3_late_resp)

    def test_counter_0_of_lane_0_reused_for_data(self):
        orig = TR.Session.__init__

        def reuse(self, *a, **kw):
            orig(self, *a, **kw)
            if self.role == "i":
                self.tx[0].counter = 0
            else:
                self.rx[0].hi, self.rx[0].window = -1, 0
        self._fails([(TR.Session, "__init__", reuse)], G.k4_5_4_counter0)

    def test_a_conf_for_another_sessions_index_taken(self):
        self._fails([(RS.Responder, "conf_index_taken", lambda self, idx: False)], G.k4_5_10_conf_index)

    def test_class_1_or_3_decrypted(self):
        self._fails([(TR.Session, "class_refused", lambda self, cls: False)], G.k6_6_class13)

    def test_ip_on_a_hub_session_passed(self):
        self._fails([(TR.Session, "no_ip_with_hub", lambda self: False)], G.k6_8_hub_ip)

    def test_ip_passed_at_the_hubs_end(self):
        self._fails([(TR.Session, "no_ip_with_hub", lambda self: self.peer_is_hub)], G.k6_8_hub_ip)

    def test_the_integrity_limit_never_reached(self):
        def count_only(self):
            self.failures += 1
        self._fails([(TR.Session, "_fail", count_only)], G.k7_10_integrity)

    def test_a_key_kept_that_should_be_erased(self):
        """The handshake's ck and k kept after the keys are derived (§4.5)."""
        orig = Initiator.process_resp

        def keeps(self, pkt, trace=None, expect=None, now=None):
            saved = self.state_after_init
            out = orig(self, pkt, trace, expect, now)
            self.state_after_init = saved
            return out
        self._fails([(Initiator, "process_resp", keeps)], G.k4_5_2_erasures)

    def test_the_previous_phase_key_kept(self):
        self._fails([(KU, "PREV_KEY_PACKETS", 1 << 20)], G.k7_6_previous_by_count)

    def test_the_old_ls_kept_by_the_sender(self):
        orig = KU.LaneSender.advance

        def keeps(self):
            old = self.ls
            orig(self)
            self.ls = old
        self._fails([(KU.LaneSender, "advance", keeps)], G.k4_5_2_erasures)

    def test_a_pk2_with_another_xid_taken(self):
        self._fails([(PKM.Refresher, "_pk2_matches", lambda self, sess, xid: self.state == "AwaitPK2"
                      and sess is self.x["sess"])], G.k8_4_7_r_awaitpk2)

    def test_more_than_4_immediate_init_resends(self):
        self._fails([(CK, "IMMEDIATE_RESENDS", 6)], G.k4_6_6_immediate_resends)

    def test_the_verified_table_unbounded(self):
        self._fails([(B, "VERIFIED_MAX", 1 << 20), (B, "VERIFIED_PER_PRINCIPAL", 1 << 20)], G.k4_6_13_verified_table)

    # ---- one for each other rule
    def test_a_pk2_on_another_session_taken(self):
        self._fails([(PKM.Refresher, "_pk2_matches", lambda self, sess, xid: self.state == "AwaitPK2"
                      and xid == self.x["xid"])], G.k8_4_7_r_awaitpk2)

    def test_a_restricted_join_resp_taken(self):
        self._fails([(Initiator, "join_refuses_restricted", lambda self, r: False)], G.k4_3_5_join_restricted)

    def test_o_answers_a_pk2_in_idle(self):
        orig = PKM.Other.on_frame

        def answers(self, sess, ctype, body, now):
            if ctype == PKM.PK2:
                return [(sess, PKM.PK_REQ, b"")], None
            return orig(self, sess, ctype, body, now)
        self._fails([(PKM.Other, "on_frame", answers)], G.k8_4_29_o_idle_pk2)

    def test_the_handshake_kept_when_admit_is_no(self):
        self._fails([(SC.Machine, "_erase_handshake", lambda self, now, why: None)], G.k9_1_14_admit_no)

    def test_control_only_admit_ignored(self):
        self._fails([(TR.Session, "limited", lambda self: self.kind in ("restricted", "control-only", "join"))],
                    G.k9_3_3_admit_control_only)

    def test_conf_sent_after_the_old_key_ended(self):
        self._fails([(Initiator, "key_end", lambda self, now: False)], G.k2_10_old_key_conf)

    def test_an_init_index_in_use_taken(self):
        self._fails([(SC, "initiator_index", lambda draws, in_use: draws[0])], G.k4_1_2_index)

    def test_a_resp_index_in_use_taken(self):
        self._fails([(RS.Responder, "index_in_use", lambda self, idx: False)], G.k4_1_2_index)

    def test_any_suite_taken(self):
        self._fails([(RS.Responder, "suite_listed", lambda self, s: True)], G.k4_1_6_suite)

    def test_any_lanes_offered_taken(self):
        self._fails([(RS.Responder, "payload1_ok", lambda self, p1: True)], G.k4_1_12_lanes_offered)

    def test_an_invite_id_without_the_join_flag_taken(self):
        self._fails([(RS.Responder, "member_invite_ok", lambda self, p1: True)], G.k4_1_13_invite_without_join)

    def test_a_join_at_a_member_taken(self):
        self._fails([(RS.Responder, "takes_joins", lambda self: True)], G.k4_1_14_join_rules)

    def test_a_join_naming_a_pair_key_taken(self):
        self._fails([(RS.Responder, "join_pkid_ok", lambda self, p1: True)], G.k4_1_14_join_rules)

    def test_the_same_e_i_with_other_bytes_taken_as_new(self):
        self._fails([(B.DuplicateFilter, "get", lambda self, E_i, now: None)], G.k4_1_16_same_e_i)

    def test_zero_psk_when_no_key_is_named(self):
        orig = Initiator.psk_for

        def zeros(self, restricted):
            try:
                return orig(self, restricted)
            except Exception:
                return Z32
        self._fails([(Initiator, "psk_for", zeros)], G.k4_3_7_no_psk)

    def test_any_lanes_agreed_taken(self):
        self._fails([(Initiator, "payload2_ok", lambda self, p2: True)], G.k4_3_8_lanes_agreed)

    def test_a_fragment_of_another_total_stored(self):
        self._fails([(FR, "fits", lambda e, index, total: index not in e["parts"])], G.k4_8_9_other_total)

    def test_the_window_marked_before_the_tag(self):
        orig = KU.LaneReceiver.open

        def marks_first(self, phase_byte, counter, aad, sealed, now, on_fail=None):
            if counter > self.hi:
                self._mark(counter)
            return orig(self, phase_byte, counter, aad, sealed, now, on_fail)
        self._fails([(KU.LaneReceiver, "open", marks_first)], G.k6_4_window)

    def test_an_unknown_ctype_handed_up(self):
        self._fails([(CT, "known_ctype", lambda c: True)], G.k8_1_5_unknown_ctype)

    def test_tun_packets_sent_on_the_restricted_session(self):
        def leaky(self, pt, now):
            s = self.live()[0]
            return [("data", s.seal(pt, lane=0, now=now))]
        self._fails([(SC.Machine, "send_data", leaky)], G.k8_5_6_tun_hold)

    def test_pair_keys_kept_after_a_removal(self):
        orig = SC.Machine.peer_suspended

        def keeps(self, now, removed=False):
            keys = (self.store.current, self.store.previous)
            out = orig(self, now, removed)
            self.store.current, self.store.previous = keys
            return out
        self._fails([(SC.Machine, "peer_suspended", keeps)], G.k9_3_7_removal)

    def test_the_queue_not_counted(self):
        self._fails([(RS, "LOAD_QUEUE", 1 << 20)], G.k4_6_20_queue)

    def test_a_reassembly_entry_kept_2_s(self):
        self._fails([(FR, "REASM_SECONDS", 2.0)], G.k4_8_8_entry_second)

    def test_three_resp_entries_kept(self):
        self._fails([(FR, "RESP_ENTRIES", 3)], G.k4_8_12_third_msg_id)

    def test_a_control_message_over_256_kb_kept(self):
        self._fails([(CT, "MAX_MESSAGE", 1 << 30)], G.k8_1_4_control_limits)

    def test_an_unfinished_message_kept_past_5_s(self):
        self._fails([(CT, "UNFINISHED_SECONDS", 10.0)], G.k8_1_4_control_limits)

    # ---- N64 (K5P draft 63)
    def test_the_session_secrets_kept(self):
        """K5net's: c_i2r, c_r2i and the exporter kept by the session after every lane's ls[0] is derived."""
        orig = TR.Session.__init__

        def keeps(self, *a, **kw):
            orig(self, *a, **kw)
            self.__dict__["c_i2r"], self.__dict__["c_r2i"], self.__dict__["exporter"] = TR.session_secrets(kw["ck"], kw["th"])
        self._fails([(TR.Session, "__init__", keeps)], G.n64_held_secrets)
        self._fails([(TR.Session, "__init__", keeps)], G.k4_5_2_erasures)

    def test_a_receiver_keeps_ls_at_its_phase(self):
        orig_init, orig_set = KU.LaneReceiver.__init__, KU.LaneReceiver._set_current

        def init(self, suite, ls0):
            orig_init(self, suite, ls0)
            self.ls[0] = ls0

        def set_current(self, ph, keyiv, ls, now):
            orig_set(self, ph, keyiv, ls, now)
            self.ls[ph] = ls
        self._fails([(KU.LaneReceiver, "__init__", init), (KU.LaneReceiver, "_set_current", set_current)],
                    G.n64_held_secrets)


if __name__ == "__main__":
    unittest.main()
