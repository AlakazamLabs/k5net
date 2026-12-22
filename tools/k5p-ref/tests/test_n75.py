"""K5P draft 72: N75 (the member's end of the door) and the hub's last HEAD (N70's record), with mutations."""

import unittest

from k5pref import clock as CK, n69n70 as N70, n75 as N, scenarios as SC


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


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.n75_a()
        N.n75_b()
        N70.n70_a()
        N70.n70_b()


class TestMutants(unittest.TestCase):
    def test_the_member_sends_no_get_entries(self):
        fails(self, [(SC, "door_member_sends", lambda ct, body: SC.door_in_takes(ct, body))], N.n75_b)

    def test_the_members_end_not_limited(self):
        fails(self, [(SC.Machine, "_member_door", lambda self, sess: False)], N.n75_b)

    def test_the_hubs_door_takes_get_entries(self):
        orig = SC.door_in_takes
        fails(self, [(SC, "door_in_takes", lambda ct, body: ct == SC.GET_ENTRIES or orig(ct, body))], N.n75_a)

    def test_the_members_end_normal(self):
        orig = CK.TMachine._established

        def est(self, sess, used, now):
            s = self.self_suspended if hasattr(self, "self_suspended") else None
            self.self_suspended = False
            try:
                return orig(self, sess, used, now)
            finally:
                if s is not None:
                    self.self_suspended = s
        fails(self, [(CK.TMachine, "_established", est)], N.n75_a)

    def test_the_hubs_door_takes_no_cand(self):
        """Before K5P draft 109: CAND was outside the door."""
        orig = SC.door_in_takes
        fails(self, [(SC, "door_in_takes", lambda ct, body: ct != 0x30 and orig(ct, body))], N.n75_a)

    def test_the_members_end_takes_no_cand_ack(self):
        orig = SC.door_from_hub_takes
        fails(self, [(SC, "door_from_hub_takes", lambda ct, body: ct != 0x31 and orig(ct, body))], N.n75_a)

    def test_the_members_end_takes_a_cand(self):
        """K5P draft 109: each of the two frames goes one way; a CAND from the hub is dropped at the member."""
        orig = SC.door_from_hub_takes
        fails(self, [(SC, "door_from_hub_takes", lambda ct, body: ct == 0x30 or orig(ct, body))], N.n75_b)

    def test_no_last_head(self):
        fails(self, [(CK.TMachine, "last_head", lambda self, x, head, now: [])], N70.n70_b)


class TestMemberSends(unittest.TestCase):
    """The member's end of the door sends only what the hub's end takes, and GET_ENTRIES: a HEARTBEAT is refused."""

    def door(self):
        from k5pref import vectors as V
        sim = CK.Sim(latency=0.001)
        A, B = sim.A, sim.B
        I, R = V.identities()
        A.resp.roster, B.resp.roster = V.roster_of(I, R, hub=R), V.roster_of(I, R, hub=R)
        B.resp.is_hub = True
        CK.start_v1(sim)
        sim.at(5.0, "B", lambda t: B.peer_suspended(t))
        sim.at(5.0, "A", lambda t: A.learns_suspended(t))
        sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand"))
        sim.run(12.0)
        return A, N70.door_of(A)

    def test_refused(self):
        A, da = self.door()
        before = getattr(A, "door_send_refusals", 0)
        self.assertEqual(A._send([(da, 0x13, b"beat")], 12.0), [])
        self.assertEqual(getattr(A, "door_send_refusals", 0), before + 1)
        self.assertNotEqual(A._send([(da, SC.GET_ENTRIES, bytes(42))], 12.0), [])

    def test_refused_mutant(self):
        old = SC.door_member_sends
        SC.door_member_sends = lambda ct, body: True
        try:
            A, da = self.door()
            self.assertNotEqual(A._send([(da, 0x13, b"beat")], 12.0), [])
        finally:
            SC.door_member_sends = old


if __name__ == "__main__":
    unittest.main()
