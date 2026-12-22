"""K5P drafts 50 and 51: §8.4's restricted-session trigger "whichever happened last" (its second form), §8.4's
AwaitPK2 row for an exchange in a normal session that no longer counts, and §8.5's PK_PING (§8.2's 0x06). Each rule by
itself, then through N34b and N59, with mutations of draft 49's text."""

import unittest

from k5pref import deadsession as D
from k5pref import pairkey as PKM
from k5pref import scenarios as S
from k5pref.control import split


def setup():
    """V1, V8 and V2 (A-B normal); an impostor holding A's X25519 key opens a restricted session at B (R)."""
    A, B, net = S.v1_v8()
    A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    return A, B, net


def open_restricted(A, B, k=3, t=5.0, ex=None):
    imp = S.Impostor(A.me, B.me)
    _sess, frames = imp.handshake(B, k, t, ex=ex)
    return B.sessions[S.hs_inputs(k)["index_r"]], frames


class TestTrigger(unittest.TestCase):
    def test_second_form_idle(self):
        """R Idle, a restricted session Established beside a normal session that counts: nothing; the normal session
        dies: at that moment PK1 goes on the restricted session."""
        A, B, _net = setup()
        r, _f = open_restricted(A, B)
        self.assertEqual(B.pk.state, "Idle")
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        B.current.dead_fired = True
        out = B.sync_counting(20.0)
        self.assertEqual([d for d, _p in out], ["PK1"])
        self.assertIs(B.pk.x["sess"], r)
        self.assertEqual(B.sync_counting(21.0), [])                         # a moment, not a standing condition

    def test_second_form_on_erasure(self):
        A, B, _net = setup()
        r, _f = open_restricted(A, B)
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        B.current.erased = True
        self.assertEqual([d for d, _p in B.sync_counting(20.0)], ["PK1"])

    def test_no_restricted_session(self):
        A, B, _net = setup()
        B.current.dead_fired = True
        self.assertEqual(B.sync_counting(20.0), [])

    def test_under_way_in_done_on_a_restricted_session(self):
        A, B, _net = setup()
        r, _f = open_restricted(A, B)
        B.pk.state, B.pk.committed_on = "Done", r
        B.current.dead_fired = True
        self.assertEqual(B.sync_counting(20.0), [])

    def test_awaitpk2_row_at_death(self):
        """R in AwaitPK2 on the normal session; it dies while a restricted session is Established: that exchange is
        abandoned and a new one (a new xid) starts on the restricted session."""
        A, B, _net = setup()
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        B._send(B.pk.trigger(2.0), 2.0)
        old = B.pk.x["xid"]
        r, _f = open_restricted(A, B, t=5.0)
        self.assertEqual(B.pk.state, "AwaitPK2")
        B.set_inputs(S.hs_inputs(4), S.ex_inputs(4))
        B.current.dead_fired = True
        out = B.sync_counting(17.0)
        self.assertEqual([d for d, _p in out], ["PK1"])
        self.assertIs(B.pk.x["sess"], r)
        self.assertNotEqual(B.pk.x["xid"], old)

    def test_awaitpk2_row_when_restricted_comes_after(self):
        """The same row by the first form: the normal session is dead already when the restricted one becomes
        Established."""
        A, B, _net = setup()
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        B._send(B.pk.trigger(2.0), 2.0)
        old = B.pk.x["xid"]
        B.current.dead_fired = True
        B.sync_counting(17.0)                                               # no restricted session yet: nothing
        self.assertEqual(B.pk.x["xid"], old)
        r, frames = open_restricted(A, B, k=4, t=18.0, ex=S.ex_inputs(4))
        self.assertEqual([d for d, _p in frames], ["PK1"])
        self.assertIs(B.pk.x["sess"], r)
        self.assertNotEqual(B.pk.x["xid"], old)

    def test_awaitpk2_on_a_counting_session_stays(self):
        A, B, _net = setup()
        B.set_inputs(S.hs_inputs(3), S.ex_inputs(3))
        B._send(B.pk.trigger(2.0), 2.0)
        old = B.pk.x
        open_restricted(A, B, t=5.0)
        self.assertIs(B.pk.x, old)


class TestPing(unittest.TestCase):
    def test_sent_beside_a_counting_session(self):
        A, B, _net = setup()
        self.assertIsNone(getattr(B.current, "dead_from", None))
        _r, frames = open_restricted(A, B)
        self.assertEqual([d for d, _p in frames], ["PK_PING"])
        self.assertEqual(B.current.dead_from, 5.0)                          # a non-empty packet: DEAD_AFTER runs from it

    def test_not_sent_with_one_unanswered(self):
        A, B, _net = setup()
        B.send_data(b"\x45" + bytes(19), 4.0)
        _r, frames = open_restricted(A, B)
        self.assertEqual(frames, [])

    def test_not_sent_beside_a_dead_session(self):
        A, B, _net = setup()
        B.current.dead_fired = True
        _r, frames = open_restricted(A, B, ex=S.ex_inputs(3))
        self.assertEqual([d for d, _p in frames], ["PK1"])                 # the first form's PK1, and no PK_PING

    def test_receiver_does_nothing(self):
        A, B, _net = setup()
        for m, other in ((A, B), (B, A)):
            before = (m.pk.state, m.store.current, m.store.previous, m.store.pending, getattr(m.pk, "ignored", 0),
                      dict(m.ignore_until), list(m.alarms))
            n = other.msg_no.get(other.current.local_index, 0)
            other.msg_no[other.current.local_index] = n + 1
            pkt = other.current.seal(split(PKM.PK_PING, n, b"")[0], lane=0)
            self.assertEqual(m.receive("PK_PING", pkt, 9.0), [])
            self.assertEqual(before, (m.pk.state, m.store.current, m.store.previous, m.store.pending,
                                      getattr(m.pk, "ignored", 0), dict(m.ignore_until), list(m.alarms)))

    def test_frame(self):
        self.assertEqual(PKM.PK_PING, 0x06)
        self.assertEqual(S.CTYPE_NAMES[0x06], "PK_PING")


class TestRecords(unittest.TestCase):
    def test_n34b(self):
        r = D.n34b()
        self.assertEqual([(e["t"], e["from"]) for e in r["trace"] if e["what"] == "PK_PING"], [(10.0, "A")])

    def test_n59(self):
        a, b = D.n59a(), D.n59b()
        self.assertEqual([(e["t"], e["from"]) for e in a["trace"] if e["what"] == "PK_PING"], [(10.0, "B")])
        self.assertEqual([e for e in b["trace"] if e["what"] == "PK_PING"], [])


class TestMutants(unittest.TestCase):
    def _fails(self, obj, attr, new, *rows):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            for row in rows:
                with self.assertRaises(AssertionError, msg=row.__name__):
                    row()
        finally:
            setattr(obj, attr, old)

    def test_no_pk_ping(self):
        """Mutant: no packet (draft 49 sent none). N59 (a) and N34b fail."""
        self._fails(S.Machine, "_pk_ping", lambda self, now: [], D.n59a, D.n34b)

    def test_trigger_as_an_event_only(self):
        """Mutant (draft 49's text): the trigger is only a restricted session BECOMING Established. N59 (a) and (b) fail."""
        self._fails(PKM.Refresher, "counting_lost", lambda self, now: [], D.n59a, D.n59b)

    def test_no_awaitpk2_row(self):
        """Mutant (draft 49): R in AwaitPK2 on a dead normal session waits for its 30 s. N59 (b) fails."""
        self._fails(PKM.Refresher, "_stale_exchange", lambda self: False, D.n59b)


if __name__ == "__main__":
    unittest.main()
