"""K5P draft 91: N93 (a handshake a normal session has overtaken is erased, §9.1), with mutations."""

import inspect
import unittest

from k5pref import clock as CK, n93 as N, scenarios as SC
from k5pref.pairkey import pair_key_id
from k5pref.wire import Z8, rep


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


def one(case):
    return lambda: N.check(case, N.run(case))


class TestRecord(unittest.TestCase):
    def test_record(self):
        N.n93()


class TestMutants(unittest.TestCase):
    def test_no_new_row(self):
        # draft 90's machine: R keeps its handshake of 0 s and resends it at 1 s; answered restricted, PK_PING
        fails(self, [(SC.Machine, "overtaken", lambda self, sess, now: False)], one("(a)"))

    def test_before_the_row_as_the_row_says(self):
        """Draft 90's machine gives what N93 (a) says happened before the row: R resent its INIT with a cookie request
        at 1 s, O answered it restricted, each end held a restricted session beside the normal one, and each sent a
        PK_PING."""
        orig = SC.Machine.overtaken
        SC.Machine.overtaken = lambda self, sess, now: False
        try:
            x = N.run("(a)")
        finally:
            SC.Machine.overtaken = orig
        sr = x["handshake datagrams R sent (t, what, lost)"]
        self.assertEqual([(r[0], r[1].split(" (")[0], r[2]) for r in sr if r[0] == 1.0],
                         [(1.0, "INIT resend", False), (1.0, "cookie request", False)])
        self.assertEqual(sorted({p[1] for p in x["PK_PING sent (t, from)"]}), ["A", "B"])

    def test_erased_whatever_the_init_names(self):
        # the key test left out: in (d) R would erase a handshake whose INIT names the key it still names
        orig = SC.Machine.overtaken

        def always(self, sess, now):
            if self.hs is not None and self.hs.state == "AwaitResp" and sess.kind == "normal":
                self.log("t=%g" % now, "erased own handshake %d (mutant)" % self.hs.k)
                self.hs = None
                return True
            return orig(self, sess, now)
        fails(self, [(SC.Machine, "overtaken", always)], one("(d)"))

    def test_only_the_smaller_peer_id_keeps(self):
        # the row read as 'only the greater peer_id erases' (the row above): R, the smaller, keeps its handshake
        orig = SC.Machine.overtaken
        fails(self, [(SC.Machine, "overtaken",
                      lambda self, sess, now: self.me.peer_id > self.peer.peer_id and orig(self, sess, now))], one("(a)"))

    def test_the_stale_key_half_is_n59s(self):
        # only the row's first half (an INIT naming no key): N59's handshake under DEAD_AFTER, whose INIT names the old
        # key, would go on to its resend, cookie request, fragments and give-up (draft 92 names N59 as this case)
        from k5pref import deadsession as D
        orig = SC.Machine.overtaken

        def no_key_only(self, sess, now):
            if self.hs is not None and self.hs.pair_key_id != Z8:
                return False
            return orig(self, sess, now)
        fails(self, [(SC.Machine, "overtaken", no_key_only)], D.n59a)
        fails(self, [(SC.Machine, "overtaken", no_key_only)], D.n59b)

    def test_erasure_counted_as_a_give_up(self):
        # no give-up: the count and the back-off stay as they were
        orig = SC.Machine.overtaken

        def give_up(self, sess, now):
            hs = self.hs
            if orig(self, sess, now):
                self.hs = hs
                self._given_up(now, "overtaken (mutant)")
                return True
            return False
        fails(self, [(SC.Machine, "overtaken", give_up)], one("(a)"))

    def test_start_by_hand_refused_while_overtaken(self):
        # before the row the start by hand of (b) was refused: R's handshake of 0 s was under way
        fails(self, [(SC.Machine, "overtaken", lambda self, sess, now: False)], one("(b)"))


class Fake:
    pass


def handshake(pkid):
    hs = Fake()
    hs.state, hs.pair_key_id, hs.k = "AwaitResp", pkid, 7
    return hs


def normal():
    s = Fake()
    s.kind, s.local_index = "normal", rep(0x11, 4)
    return s


class TestRow(unittest.TestCase):
    def setUp(self):
        self.sim = CK.Sim(latency=0.001)
        self.O = self.sim.A
        self.k1, self.k2 = rep(0x01, 32), rep(0x02, 32)
        self.O.store.current = (self.k1, pair_key_id(self.k1))

    def test_names_no_key(self):
        self.O.hs = handshake(Z8)
        self.assertTrue(self.O.overtaken(normal(), 1.0))
        self.assertIsNone(self.O.hs)

    def test_names_the_key_it_would_name(self):
        self.O.hs = handshake(pair_key_id(self.k1))
        self.assertFalse(self.O.overtaken(normal(), 1.0))
        self.assertIsNotNone(self.O.hs)

    def test_names_another_key(self):
        self.O.hs = handshake(pair_key_id(self.k2))
        self.assertTrue(self.O.overtaken(normal(), 1.0))

    def test_not_in_await_ack(self):
        hs = handshake(Z8)
        hs.state = "AwaitAck"
        self.O.hs = hs
        self.assertFalse(self.O.overtaken(normal(), 1.0))

    def test_not_for_a_restricted_session(self):
        self.O.hs = handshake(Z8)
        s = normal()
        s.kind = "restricted"
        self.assertFalse(self.O.overtaken(s, 1.0))

    def test_no_back_off_no_give_up(self):
        self.O.hs = handshake(Z8)
        b, nb = self.O.backoff, self.O.not_before
        self.O.overtaken(normal(), 1.0)
        self.assertEqual((self.O.backoff, self.O.not_before), (b, nb))
        self.assertEqual([w for _t, w in self.O.fired if "given up" in w], [])

    def test_q_n93_1_reading_a(self):
        """O's INIT names K1, K2 is pending, and the CONF's biscuit commits K2. Read before the
        commit the handshake is kept; after it, erased. Both machines read the row after the commit."""
        self.O.store.pending = (self.k2, pair_key_id(self.k2))
        self.O.pk.state, self.O.pk.x = "AwaitPK3", {"xid": rep(0x33, 8)}
        self.O.hs = handshake(pair_key_id(self.k1))
        self.assertFalse(self.O.overtaken(normal(), 1.0))           # before the commit: K1 is still the one named
        self.O.pk._commit(1.0)
        self.assertTrue(self.O.overtaken(normal(), 1.0))            # after it: K2
        for fn in (CK.TMachine.receive, SC.Machine.receive):
            src = inspect.getsource(fn)
            self.assertLess(src.index("conf_named_pending(sess, now)"), src.index("self.overtaken(sess, now)"))
            self.assertLess(src.index("self._established(sess, sess.pair_key_id, now)"), src.index("self.overtaken(sess, now)"))


if __name__ == "__main__":
    unittest.main()
