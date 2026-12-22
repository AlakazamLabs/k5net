"""K5P draft 60's N61, draft 61's N62 and control draft 91's CN164, with their mutations; and K5P draft 61's §4.2:
a RESP's index unused locally."""

import unittest

from k5pref import control as CF
from k5pref import fixtures as F
from k5pref import joinpast as J
from k5pref import transport as T
from k5pref import vectors as V
from k5pref.handshake import join_keys
from k5pref.responder import Invite, Responder
from k5pref.wire import Drop


def join_session(index_r=None):
    """V3's join handshake at a hub; returns (resp, si, sr, the invite id)."""
    I, R = V.identities()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    resp = V.make_responder(R, V.roster_of(R, hub=R), rand=V.rand_table(index_r=index_r or [F.index_r]), is_hub=True,
                            invites={invite_id: inv})
    ini = V.make_initiator(1, I, R.S, join_code=F.join_code)
    _rec, ini, resp, si, sr = V.run_handshake(1, I, R, responder=resp, initiator=ini)
    assert si.kind == sr.kind == "join"
    return I, R, resp, si, sr


def second_resp_index(index_r):
    I, R, resp, si, sr = join_session(index_r)
    ini = V.make_initiator(1, I, R.S, join_code=F.join_code, e_i=bytes([0x13]) * 32, kem_seed=bytes([0x15]) * 64,
                           sender_index=bytes.fromhex("1A1B1C1D"))
    return sr.local_index, resp.handle_init(ini.init_packet(ini.cookie), F.src, 10.0)[0][0][4:8]


class TestRules(unittest.TestCase):
    def test_a_resp_index_unused_locally(self):
        live, idx = second_resp_index([F.index_r, F.index_r, J.HUB_INDEX_2])
        self.assertEqual(live, F.index_r)
        self.assertEqual(idx, J.HUB_INDEX_2)

    def test_an_index_source_stuck_on_a_live_index_drops_the_init(self):
        """K5P draft 66 (§4): after the first draw and 32 more, all in use, the responder drops the INIT with no answer,
        counts it and raises the broken-source alarm (before draft 66 the reference stopped with an error here)."""
        I, R, resp, si, sr = join_session([F.index_r])
        ini = V.make_initiator(1, I, R.S, join_code=F.join_code, e_i=bytes([0x13]) * 32, kem_seed=bytes([0x15]) * 64,
                               sender_index=bytes.fromhex("1A1B1C1D"))
        with self.assertRaises(Drop) as cm:
            resp.handle_init(ini.init_packet(ini.cookie), F.src, 10.0)
        self.assertEqual(cm.exception.step, "4/index")
        self.assertEqual([a[0] for a in resp.alarms], ["randomness source broken"])
        self.assertEqual(resp.index_redraws, [F.index_r] * 33)
        self.assertFalse(sr.erased)

    def test_an_erased_session_frees_its_index(self):
        I, R, resp, si, sr = join_session([F.index_r])
        sr.erased = True
        self.assertFalse(resp.index_in_use(F.index_r))

    def test_n62_counts_at_both_ends(self):
        """§4.9 (draft 61): a refused frame is counted at the sender and, forced, at the receiver; it takes no counter."""
        si, sr = J.v3_join_session()
        nxt = si.tx[0].counter
        with self.assertRaises(Drop):
            si.seal(CF.frame(0x10, 1, 0, 1, b""), lane=0)
        self.assertEqual(si.counted_drops, [("4.9/ctype-send", 0x10)])
        self.assertEqual(si.tx[0].counter, nxt)
        pkt = si.seal(CF.frame(0x10, 1, 0, 1, b""), lane=0, policy=False)
        with self.assertRaises(Drop):
            sr.open(pkt)
        self.assertEqual(sr.counted_drops, [("4.9/ctype", 0x10)])


class TestRecords(unittest.TestCase):
    def test_n61(self):
        J.n61()

    def test_cn164(self):
        J.cn164()

    def test_committed(self):
        import json
        import os
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        from k5pref import handgiven as HG                  # as main writes them: checked, the stated values in
        for rec, path in ((HG.checked("N61", J.n61), ("vectors", "n61-ended-invite.json")),
                          (HG.checked("N62", J.n62), ("vectors", "n62-join-session-frames.json")),
                          (HG.checked("CN164", J.cn164), ("vectors", "control", "node", "node-join-past-done.json"))):
            with open(os.path.join(here, *path)) as f:
                self.assertEqual(json.dumps(rec, indent=1) + "\n", f.read(), path)


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, record):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(obj, attr, old)

    def test_an_init_on_an_ended_invite_answered(self):
        self._fails(Responder, "invite_usable", lambda self, inv, S_i: inv is not None and
                    (inv.bound_S is None or inv.bound_S == S_i), J.n61)

    def test_the_up_join_session_cut_at_the_invites_end(self):
        def cut(resp, inv, now):
            inv.live = False
            for s in resp.sessions.values():
                if s.kind == "join":
                    s.erased = True
        self._fails(J, "end_invite", cut, J.n61)

    def test_a_joiner_past_j_done_stalls_on_a_session_end(self):
        self._fails(J.PastDone, "on_session_end", lambda self, t: None, J.cn164)

    def test_the_fetch_keeps_its_old_entries(self):
        self._fails(J.PastDone, "fetch_from", lambda self: self.kept, J.cn164)

    def test_the_stop_without_its_record_message(self):
        self._fails(J.PastDone, "stop_message", lambda self: "the join stops", J.cn164)

    def test_the_join_session_kept_in_the_wait(self):
        """The authors' ruling: the wait begins with the join principal forgotten. Mutation: not forgotten."""
        self._fails(J.PastDone, "forget_join", lambda self, t: None, J.cn164)

    def test_the_stop_names_the_seed(self):
        """Control draft 92: the stop names the record by its Ed25519 device PUBLIC key; a seed is a secret."""
        self._fails(J.PastDone, "stop_message", lambda self: "an admin should remove the record '%s' (device key %s)"
                    % (self.name, (bytes([0x71]) * 32).hex()), J.cn164)

    def test_the_responder_reuses_a_live_index(self):
        """K5P draft 61, §4.2: a RESP's sender_index unused locally. N61's second RESP draws the live index first."""
        self._fails(Responder, "index_in_use", lambda self, idx: False, J.n61)

    def test_a_join_session_carries_any_ctype(self):
        """§4.9: a join session carries only its list, each in its direction."""
        self._fails(T.Session, "join_ctype_ok", lambda self, ctype, from_joiner: True, J.n62)

    def test_a_join_session_ignores_direction(self):
        self._fails(T.Session, "join_ctype_ok", lambda self, ctype, from_joiner:
                    ctype in set(T.JOIN_UP) | set(T.JOIN_DOWN) | set(T.JOIN_EITHER), J.n62)

    def test_the_roster_frames_both_ways(self):
        """K5P draft 61: after J_DONE, GET_ENTRIES from the joiner only; ENTRY, ENTRY_BIG, HEARTBEAT from the hub only."""
        roster = set(T.JOIN_UP_AFTER) | set(T.JOIN_DOWN_AFTER) | set(T.JOIN_EITHER_AFTER)
        self._fails(T.Session, "join_ctype_ok", lambda self, ctype, from_joiner:
                    ctype in set(T.JOIN_UP if from_joiner else T.JOIN_DOWN) | set(T.JOIN_EITHER) |
                    (roster if self.join_done else set()), J.n62)

    def test_the_roster_frames_before_j_done(self):
        self._fails(T.Session, "join_ctype_ok", lambda self, ctype, from_joiner:
                    ctype in set(T.JOIN_UP if from_joiner else T.JOIN_DOWN) | set(T.JOIN_EITHER) |
                    set(T.JOIN_UP_AFTER if from_joiner else T.JOIN_DOWN_AFTER) | set(T.JOIN_EITHER_AFTER), J.n62)

    def test_not_refused_at_the_sender(self):
        """§4.9 (draft 61): a frame the session does not carry is not sent."""
        self._fails(T.Session, "join_may_send", lambda self, ctype: True, J.n62)

    def test_the_hub_waits_for_its_j_done_to_arrive(self):
        """'After J_DONE' is each end's own: the hub's starts when it sends one, delivered or not."""
        orig = T.Session.seal

        def seal_(self, plaintext, **kw):
            pkt = orig(self, plaintext, **kw)
            if self.role == "r":
                self.join_done = False
            return pkt
        self._fails(T.Session, "seal", seal_, J.n62)

    def test_the_600_s_from_j_done(self):
        self._fails(J.PastDone, "wait_anchor", lambda self, ended: self.done_at, J.cn164)


if __name__ == "__main__":
    unittest.main()
