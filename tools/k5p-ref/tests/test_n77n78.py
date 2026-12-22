"""K5P drafts 74 and 75: N77, N78, N79 and §6's sender rule (the door's limits on every session the member holds with a hub), and N70's session of
0.006 s erased with the door. With mutations."""

import unittest

from k5pref import clock as CK, n69n70 as N70, n77n78 as N, scenarios as SC


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestDraft109(unittest.TestCase):
    """K5P draft 109: N77 (a) with the CAND and the CAND_ACK, each one way."""

    def test_member_sends_a_cand_ack(self):
        orig = SC.door_member_sends
        fails(self, [(SC, "door_member_sends", lambda ct, body: ct == 0x31 or orig(ct, body))], N.n77)

    def test_member_sends_no_cand(self):
        orig = SC.door_in_takes
        fails(self, [(SC, "door_in_takes", lambda ct, body: ct != 0x30 and orig(ct, body))], N.n77)

    def test_member_takes_no_cand_ack(self):
        orig = SC.door_from_hub_takes
        fails(self, [(SC, "door_from_hub_takes", lambda ct, body: ct != 0x31 and orig(ct, body))], N.n77)


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.set_n77_n78()
        N.n77()
        N.n79()
        N.hub_ip()
        from k5pref import pn54
        pn54.pn54()
        N70.n70_a()
        N70.n70_b()


class TestMutants(unittest.TestCase):
    def test_ip_sealed_to_a_hub(self):
        """§6 (draft 75, L440): IP sealed on a session with a hub at the sender, at either end."""
        fails(self, [(SC.Machine, "hub_ip_refused", lambda self, s, now: False)], N.hub_ip)

    def test_the_older_session_not_under_the_door(self):
        """N77 (a): the door's limits only on the door's own sessions; the older normal one passes all eight frames."""
        orig = SC.Machine._member_door
        fails(self, [(SC.Machine, "_member_door",
                      lambda self, sess: orig(self, sess) and getattr(sess, "by_lease", None) is False)], N.n77)

    def test_n79_sessions_with_p_kept(self):
        def learns(self, now):
            self.self_suspended = True
            if not self.peer_is_a_hub():
                self.erase_pair_keys_for_suspension(now)
            return []
        fails(self, [(SC.Machine, "learns_suspended", learns)], N.n79)

    def test_n79_pair_key_with_p_kept(self):
        fails(self, [(SC.Machine, "erase_pair_keys_for_suspension", lambda self, now: None)], N.n79)

    def test_n79_handshake_with_p_started(self):
        """start_hs's guard gone: the handshake asked for by hand at 6.5 s starts."""
        orig = CK.TMachine.start_hs

        def start(self, now, reason, dead_sess=None):
            was = getattr(self, "self_suspended", False)
            self.self_suspended = False
            try:
                return orig(self, now, reason, dead_sess)
            finally:
                self.self_suspended = was
        fails(self, [(CK.TMachine, "start_hs", start)], N.n79)

    def test_n79_ip_for_p_starts_one(self):
        """send_ip and start_hs both without the rule: the IP packet of 6 s starts a handshake with P."""
        orig_s, orig_i = CK.TMachine.start_hs, CK.TMachine.send_ip

        def unsuspended(orig):
            def f(self, *a, **kw):
                was = getattr(self, "self_suspended", False)
                self.self_suspended = False
                try:
                    return orig(self, *a, **kw)
                finally:
                    self.self_suspended = was
            return f
        fails(self, [(CK.TMachine, "start_hs", unsuspended(orig_s)), (CK.TMachine, "send_ip", unsuspended(orig_i))], N.n79)

    def test_n79_handshake_with_p_answered(self):
        orig = CK.TMachine.receive

        def receive(self, desc, pkt, now, src=None):
            was = getattr(self, "self_suspended", False)
            self.self_suspended = False
            try:
                return orig(self, desc, pkt, now, src)
            finally:
                self.self_suspended = was
        fails(self, [(CK.TMachine, "receive", receive)], N.n79)

    def test_n79_cookie_request_refused(self):
        """N79: a cookie request refused while suspended (it names no principal, §4.7: answered)."""
        from k5pref.wire import T_COOKIE_REQ, T_FRAG, T_INIT
        fails(self, [(CK.TMachine, "refused_while_suspended",
                      lambda self, pkt: pkt[0] in (T_INIT, T_COOKIE_REQ) or (pkt[0] == T_FRAG and pkt[2] == T_INIT))],
              N.n79)

    def test_pn54_ps_hint_kept_at_m(self):
        """Paths draft 22 (PN54): M's hint for P kept when M's own suspension erases its pair key with P."""
        from k5pref import pathsrest as PR, pn54
        fails(self, [(PR.Hint, "self_suspended", lambda self, t, peer_is_hub: None)], pn54.pn54)

    def test_pn54_hs_session_kept_at_the_reinstate(self):
        """M keeps its session with H when the suspension ends: no pair-table erase, no write of H's hint at 360,000 ms."""
        from k5pref import pn54
        fails(self, [(pn54, "suspension_ends", lambda t, sessions, hint, addr: [])], pn54.pn54)

    def test_pn54_no_write_at_the_table_erase(self):
        """The hint is not written when the pair table is erased (only at Probing to Validated)."""
        from k5pref import pathsrest as PR, pn54
        fails(self, [(PR.Hint, "writes_on", lambda self, old, new: old == "Probing" and new == "Validated")], pn54.pn54)

    def test_pn54_hs_hint_erased_at_m(self):
        """PN54: the hint for the hub erased too (it stays, with the pair key the door uses)."""
        from k5pref import pathsrest as PR, pn54
        fails(self, [(PR.Hint, "self_suspended",
                      lambda self, t, peer_is_hub: self.erase(t, "all hints"))], pn54.pn54)

    def test_only_the_door_erased_at_the_end(self):
        def ends(self, now):
            self.self_suspended = False
            for x in sorted(self.live(), key=lambda x: x.local_index):
                if getattr(x, "by_lease", None) is False:
                    self.erase_door(x, now)
            self.previous = [x for x in self.previous if not x.erased]
            return self.member_handshake(now)
        fails(self, [(CK.TMachine, "member_suspension_ended", ends)], N.n78)

    def test_two_inits(self):
        orig = CK.TMachine.member_suspension_ended

        def twice(self, now):
            out = orig(self, now)
            self.hs = None
            return out + self.member_handshake(now)
        fails(self, [(CK.TMachine, "member_suspension_ended", twice)], N.n78)

    def test_n70_the_v2_session_kept(self):
        """N70: only the door erased at A when the suspension ends there; the session of 0.006 s outlives it."""
        def ends(self, now):
            self.self_suspended = False
            for x in sorted(self.live(), key=lambda x: x.local_index):
                if getattr(x, "by_lease", None) is False:
                    self.erase_door(x, now)
            self.previous = [x for x in self.previous if not x.erased]
            return self.member_handshake(now)
        fails(self, [(CK.TMachine, "member_suspension_ended", ends)], N70.n70_a)


if __name__ == "__main__":
    unittest.main()
