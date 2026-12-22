"""Job 82: K5P's group C and D rows as records (k5pref/groupc82.py), each with a mutation aimed at a stall or at a key
kept too long. The committed files are checked by tests/test_vectors (every set of vectors.all_sets)."""

import unittest

from k5pref import clock as CK, groupc82 as G, keyupdate as KU, pairkey as PKM, responder as RS, scenarios as SC
from k5pref.handshake import Initiator


class TestRecords(unittest.TestCase):
    def test_each(self):
        for f in G.GROUP_C + G.GROUP_D:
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

    # ---- stalls
    def test_roster_news_never_told(self):
        self._fails([(Initiator, "roster_differs", lambda self, p2: None)], G.k4_3_10_roster_news)

    def test_an_ack_again_counted_as_sent(self):
        def counted(self, now):
            for s in self.live():
                s.ka_from = None
                if s.dead_from is None:
                    s.dead_from = now
        self._fails([(CK.TMachine, "_acked_again", counted)], G.k4_5_13_ack_again)

    def test_the_joiner_never_rekeys_its_join_session(self):
        self._fails([(CK.TMachine, "_rekeyable", lambda self, sess: sess is self.current or sess.kind == "control-only")],
                    G.k4_9_7_join_rekey)

    def test_the_hub_rekeys_a_join_session(self):
        self._fails([(CK.TMachine, "_rekeyable", lambda self, sess: sess is self.current
                      or sess.kind in ("control-only", "join"))], G.k4_9_7_join_rekey)


    def test_never_abandoned(self):
        self._fails([(CK.TMachine, "_abandons", lambda self, sess: False)], G.k5_2_abandonment)

    def test_abandoned_whatever_the_peer_ids(self):
        self._fails([(CK.TMachine, "_abandons", lambda self, sess: self.hs is not None and self.hs.state == "AwaitResp"
                      and sess.kind == "normal")], G.k5_2_abandonment)

    def test_the_exchange_kept_across_a_kem_change(self):
        self._fails([(PKM.Refresher, "kem_changed", lambda self, now: [])], G.k8_2_6_kem_change)

    def test_the_pending_key_kept_across_a_kem_change(self):
        self._fails([(PKM.Other, "kem_changed", lambda self, now: [])], G.k8_2_6_kem_change)

    def test_no_pk_ack_again(self):
        orig = PKM.Other.on_frame

        def req(self, sess, ctype, body, now):
            if ctype == PKM.PK3 and self.state == "Idle" and body[:8] == self.last_committed_xid:
                return [(sess, PKM.PK_REQ, b"")], None
            return orig(self, sess, ctype, body, now)
        self._fails([(PKM.Other, "on_frame", req)], G.k8_4_27_pk_ack_again)

    def test_no_pk_req_after_a_restart(self):
        self._fails([(PKM.Other, "want_req", lambda self, sess, now: [])], G.k8_4_30_o_pk_req)

    def test_initiating_with_the_new_key_before_applying(self):
        orig = RS.Responder.initiating_identity

        def early(self, peer, now, peer_epoch=None):
            return self.me_pending if self.me_pending is not None else orig(self, peer, now, peer_epoch)
        self._fails([(RS.Responder, "initiating_identity", early)], G.k2_5_initiating_key)

    def test_a_cookie_under_the_previous_rk_refused(self):
        orig = RS.Responder.cookies_for
        self._fails([(RS.Responder, "cookies_for", lambda self, src: orig(self, src)[:1])], G.k4_1_8_previous_rk)

    def test_the_cookie_sealed_under_the_current_s_r(self):
        orig = RS.Responder._cookie_reply
        self._fails([(RS.Responder, "_cookie_reply", lambda self, ri, S_r, mac1, src: orig(self, ri, self.me.S, mac1, src))],
                    G.k4_6_3_cookie_seal_key)

    def test_the_reply_address_moved_by_a_packet(self):
        orig = SC.Machine.receive

        def roams(self, desc, pkt, now, src=None, relayed=False, expect=None):
            if src is not None:
                self.peer_addr = src
            return orig(self, desc, pkt, now, src, relayed, expect)
        self._fails([(SC.Machine, "receive", roams)], G.k6_7_lane_byte)

    def test_no_cookie_request_beside_the_1s_resend(self):
        self._fails([(CK.TMachine, "_cookie_request_due", lambda self, hs, which: False)], G.k9_1_6_cookie_request)

    # ---- keys kept too long
    def test_phase_250_reached(self):
        self._fails([(KU, "MAX_PHASE", 256)], G.k7_9_phase_250)

    def test_the_pending_key_kept_past_630_s(self):
        self._fails([(PKM, "O_PENDING", 700.0)], G.k8_4_26_o_630)

    def test_the_responder_never_rekeys(self):
        self._fails([(CK, "REKEY_R", 1e9)], G.k5_8_rekey)

    def test_the_initiator_never_rekeys(self):
        self._fails([(CK, "REKEY_I", 1e9)], G.k5_8_rekey)

    def test_a_phase_kept_past_60_s(self):
        self._fails([(KU, "PHASE_SECONDS", 120)], G.k7_1_phase_moves)

    def test_a_phase_kept_past_2_22_packets(self):
        self._fails([(KU, "PHASE_PACKETS", 1 << 30)], G.k7_1_phase_moves)

    def test_the_pair_key_kept_past_24_hours(self):
        self._fails([(PKM, "AGE_R", 10 ** 9)], G.k8_4_17_age_trigger)

    # ---- status
    def test_the_status_without_the_measured_flag(self):
        self._fails([(RS.Responder, "status", lambda self: {"LOAD_RATE": self.load_rate})], G.k4_6_21_load_rate_status)

    def test_a_handshake_by_hand_held_by_the_back_off(self):
        orig = CK.TMachine.start_hs

        def held(self, now, reason, dead_sess=None):
            if reason.startswith("by hand") and not self._backoff_allows(now):
                return []
            return orig(self, now, reason, dead_sess)
        self._fails([(CK.TMachine, "start_hs", held)], G.k9_1_3_by_hand)

    def test_a_handshake_by_hand_not_counted(self):
        orig = CK.TMachine.start_hs

        def uncounted(self, now, reason, dead_sess=None):
            n = self.hand_handshakes
            out = orig(self, now, reason, dead_sess)
            self.hand_handshakes = n
            return out
        self._fails([(CK.TMachine, "start_hs", uncounted)], G.k9_1_3_by_hand)


if __name__ == "__main__":
    unittest.main()
