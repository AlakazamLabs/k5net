"""Draft 21's points about the pair-key machines (§8.4, §8.6), each exercised."""

import unittest

from k5pref import scenarios as S
from k5pref import pairkey as PKM
from k5pref import fixtures as F
from k5pref.control import split
from k5pref.primitives import KEM_encaps
from k5pref.wire import rep, parse_addr

ELSEWHERE = (parse_addr("198.18.9.9"), 41000)


def normal_after_v1_v8():
    A, B, net = S.v1_v8()
    A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    return A, B, net


class TestOther(unittest.TestCase):
    def test_pk1_same_xid_other_session_dropped(self):
        A, B, net = normal_after_v1_v8()
        A.set_inputs(ex=S.ex_inputs(2)); B.set_inputs(ex=S.ex_inputs(2))
        (d, pk1), = B._send(B.pk.trigger(5.0), 5.0)
        A.receive("PK1", pk1, 5.0)
        self.assertEqual(A.pk.state, "AwaitPK3")
        # draft 21: the same PK1 again in the session it came in gets the same PK2
        body = A.pk.x["xid"] + B.pk.x["ct_R"]
        frames, verdict = A.pk.on_frame(A.pk.x["sess"], PKM.PK1, body, 5.02)
        self.assertEqual((frames[0][1], frames[0][0]), (PKM.PK2, A.pk.x["sess"]))
        # A second normal session (B initiates handshake 3), then the same PK1 body on it.
        A.set_inputs(S.hs_inputs(3), S.ex_inputs(2)); B.set_inputs(S.hs_inputs(3), S.ex_inputs(2))
        net.run("B", B.initiate(3, 5.05), 5.05)
        second = A.sessions[S.hs_inputs(3)["index_r"]]
        self.assertEqual(second.kind, "normal")
        self.assertIsNot(second, A.pk.x["sess"])
        frames, verdict = A.pk.on_frame(second, PKM.PK1, body, 5.1)
        self.assertEqual((frames, verdict), ([], "dropped"))
        # K5P draft 78 (O's row): the first session is previous at A now; the PK1 there is dropped, counted, no answer
        self.assertTrue(PKM.is_previous(A.pk.x["sess"]))
        frames, verdict = A.pk.on_frame(A.pk.x["sess"], PKM.PK1, body, 5.2)
        self.assertEqual(frames, [])
        self.assertTrue(verdict.startswith("dropped: a previous session"))
        self.assertEqual(A.pk.previous_pk1_drops, 1)
        self.assertEqual(A.pk.state, "AwaitPK3")

    def test_pk3_other_xid_in_awaitpk3(self):
        A, B, net = normal_after_v1_v8()
        A.set_inputs(ex=S.ex_inputs(2)); B.set_inputs(ex=S.ex_inputs(2))
        (d, pk1), = B._send(B.pk.trigger(5.0), 5.0)
        A.receive("PK1", pk1, 5.0)
        pending = A.store.pending
        sess = A.pk.x["sess"]
        f1, v1 = A.pk.on_frame(sess, PKM.PK3, rep(0x77, 8) + bytes(32), 5.1)
        f2, v2 = A.pk.on_frame(sess, PKM.PK3, rep(0x78, 8) + bytes(32), 5.2)
        self.assertEqual(f1[0][1], PKM.PK_REQ)
        self.assertEqual((f2, v2), ([], "dropped"))       # once per session
        self.assertEqual(A.store.pending, pending)        # the pending key is kept
        self.assertEqual(A.pk.state, "AwaitPK3")


class TestRefresher(unittest.TestCase):
    def test_trigger_pending_after_wrong_tag_and_after_abandon(self):
        A, B, net = normal_after_v1_v8()
        A.set_inputs(ex=S.ex_inputs(2)); B.set_inputs(ex=S.ex_inputs(2))
        (d, pk1), = B._send(B.pk.trigger(5.0), 5.0)
        (d, pk2), = A.receive("PK1", pk1, 5.0)
        x = B.pk.x
        frames, verdict = B.pk.on_frame(x["sess"], PKM.PK2, x["xid"] + bytes(1088) + bytes(32), 5.1)
        self.assertEqual(verdict, "wrong-tag")
        self.assertTrue(B.pk.trigger_pending)
        B.set_inputs(ex=S.ex_inputs(3))
        B._send(B.pk.trigger(70.0), 70.0)
        B.pk.tick(100.5)                                  # 30 s: abandon
        self.assertEqual(B.pk.state, "Idle")
        self.assertTrue(B.pk.trigger_pending)


class TestWrongTagAddress(unittest.TestCase):
    def _impostor_wrong_tags_at_O(self, A, B, start):
        imp = S.Impostor(B.me, A.me)
        for j in range(4):
            t = start + 10 * j
            sess, _f = imp.handshake(A, 3 + j, t, src=ELSEWHERE)
            A.set_inputs(ex=S.ex_inputs(10 + j))
            ct, _ss = KEM_encaps(A.me.ekS, rep(0x71 + j, 32))
            A.receive("PK1", sess.seal(split(PKM.PK1, 0, rep(0x70 + j, 8) + ct)[0], lane=0), t)
            A.receive("PK3", sess.seal(split(PKM.PK3, 1, rep(0x70 + j, 8) + bytes(32))[0], lane=0), t)
        return imp

    def test_fourth_wrong_tag_ignores_the_address_at_O(self):
        A, B, net = S.v1_v8()                             # only V1's restricted session: O answers PK1 there
        imp = self._impostor_wrong_tags_at_O(A, B, 10.0)
        self.assertEqual(len(A.alarms), 4)
        self.assertEqual(A.ignore_until[S.tag_key(ELSEWHERE)], 40.0 + 60.0)
        sess, _f = imp.handshake(A, 9, 50.0, src=(ELSEWHERE[0], ELSEWHERE[1] + 1))    # K5P d47: another port, the same address
        before = (A.pk.state, A.store.pending)
        ct, _ss = KEM_encaps(A.me.ekS, rep(0x7A, 32))
        out = A.receive("PK1", sess.seal(split(PKM.PK1, 0, rep(0x7B, 8) + ct)[0], lane=0), 50.0)
        self.assertEqual(out, [])
        self.assertEqual((A.pk.state, A.store.pending), before)   # dropped before any §8.4 rule
        self.assertNotIn(S.tag_key(B.addr), A.ignore_until)       # the real peer's address is untouched

    def test_fourth_wrong_tag_ignores_the_address_at_R(self):
        A, B, net = S.v1_v8()
        imp = S.Impostor(A.me, B.me)
        for j in range(4):
            t = 10.0 + 10 * j
            sess, frames = imp.handshake(B, 3 + j, t, src=ELSEWHERE, ex=S.ex_inputs(10 + j))
            (_d, pk1), = frames                           # R starts an exchange on the restricted session
            xid = B.pk.x["xid"]
            B.receive("PK2", sess.seal(split(PKM.PK2, 0, xid + bytes(1088) + bytes(32))[0], lane=0), t)
        self.assertEqual(len(B.alarms), 4)
        self.assertEqual(B.ignore_until[S.tag_key(ELSEWHERE)], 100.0)

    def test_one_address_is_ipv4_or_the_64(self):
        """K5P draft 47 §8.6: an IPv4 address, or the /64 of an IPv6 one; the port is no part of it; a relayed
        name's /64 is its pair."""
        k = S.tag_key
        self.assertEqual(k((parse_addr("198.18.9.9"), 1)), k((parse_addr("198.18.9.9"), 2)))
        self.assertNotEqual(k((parse_addr("198.18.9.9"), 1)), k((parse_addr("198.18.9.10"), 1)))
        self.assertEqual(k((parse_addr("2001:2::2"), 1)), k((parse_addr("2001:2::ffff:3"), 2)))
        self.assertNotEqual(k((parse_addr("2001:2::2"), 1)), k((parse_addr("2001:2:0:1::2"), 1)))
        self.assertEqual(k((b"\xff" + rep(0x11, 7) + rep(0x22, 8), 0)), k((b"\xff" + rep(0x11, 7) + rep(0x33, 8), 0)))


if __name__ == "__main__":
    unittest.main()
