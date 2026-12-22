"""K5P draft 64: N65 (a replaced join session is previous) and N66 (no join handshake after J_DONE), with mutations."""

import unittest

from k5pref import clock as CK, n65n66 as N, scenarios as SC, transport as TR


class TestRecords(unittest.TestCase):
    def test_n65(self):
        N.n65()

    def test_n66(self):
        N.n66()


class TestNoSessionCount(unittest.TestCase):
    """§9.3, §4.9 (draft 67): a transport packet for an index with no session is dropped and counted. A and B hold a
    pair key; A starts a handshake at 0 s; at 2 s B's end of the session is erased by hand; at 3 s A sends an IP packet
    on its end."""

    @staticmethod
    def world():
        from k5pref.n69n70 import keyed_sim
        sim, A, B, _I = keyed_sim(latency=0.001)
        sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand"))

        def erase(t):
            for x in B.live():
                x.erased = True
            B.current, B.previous = None, []
            return []
        sim.at(2.0, "B", erase)
        sim.at(3.0, "A", A.send_ip)
        sim.run(4.0)
        return A, B

    def check(self, A, B):
        idx = A.current.remote_index
        assert B.no_session_drops == [(3.001, idx)], B.no_session_drops

    def test_counted(self):
        self.check(*self.world())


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

    def test_a_replaced_join_session_kept_to_reject_after(self):
        orig = SC.Machine._make_previous

        def keeps(self, old, now):
            if old.kind != "join":
                orig(self, old, now)
        self._fails([(SC.Machine, "_make_previous", keeps)], N.n65)

    def test_a_replaced_join_session_renewed(self):
        self._fails([(CK.TMachine, "_joiners_newest", lambda self, sess: getattr(sess, "role", None) == "i"
                      and not self.join_done_delivered())], N.n65)

    def test_a_join_handshake_after_j_done(self):
        self._fails([(SC.Machine, "join_done_delivered", lambda self: False)], N.n66)

    def test_the_hub_sends_on_the_oldest_join_session(self):
        def oldest(self):
            live = [x for x in self.sessions.values() if x.kind == "join" and not x.erased]
            return min(live, key=lambda x: x.established_at) if live else None
        self._fails([(SC.Machine, "join_session", oldest)], N.n66)

    def test_the_hubs_drop_not_counted(self):
        """Draft 67's N65 (draft 90's instants): the joiner's empty packet of 135 s is dropped at the hub AND counted."""
        self._fails([(CK.TMachine, "count_no_session", lambda self, now, idx: None)], N.n65)
        self._fails([(CK.TMachine, "count_no_session", lambda self, now, idx: None)],
                    lambda: TestNoSessionCount.check(self, *TestNoSessionCount.world()))

    def test_the_hub_keeps_its_end_by_the_joiners_packets(self):
        """Draft 67, §4.9: each end keeps the previous session by its own KEEP_PREVIOUS. A hub that counted what it sent
        there as authenticated would keep its end to 140 s, and the 136 s packet would be taken."""
        orig = CK.TMachine._seal

        def touch(self, sess, pt, now, desc):
            out = orig(self, sess, pt, now, desc)
            sess.last_rx = now              # what KEEP_PREVIOUS runs from
            return out
        self._fails([(CK.TMachine, "_seal", touch)], N.n65)

    def test_after_j_done_carried_to_the_other_session(self):
        self._fails([(TR.Session, "join_may_send", lambda self, ctype: True)], N.n66)


if __name__ == "__main__":
    unittest.main()
