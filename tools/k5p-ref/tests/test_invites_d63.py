"""Control drafts 63 and 64, §9.1: which nonces a hub has held (CN145), what is "free" at a hub (CN146), and the
lowest code when more than one refusal fits."""

import ipaddress
import os
import unittest

from k5pref.cplane import join as J, objects as O, tier1
from k5pref.cplane.state import encode_name
from k5pref.primitives import HASH

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
_W = []


def world():
    if not _W:
        g = tier1.Gen(CASES)
        out = g.run()
        _W.append(J.World(g, out))
    return _W[0]


def make(W, k, name, v4, v6, nonce=None, invite_id=None):
    """An invite by alpha at e8, approved by tokA and co-signed by the active signer key. Returns INVITE's body."""
    psk = bytes([0x40 + k]) * 32
    kw = dict(network_id=W.nid, invite_id=invite_id or bytes([0x30 + k]) * 8, psk_commit=HASH(b"k5p join commit", psk),
              name32=encode_name(name), role=2, v4=ipaddress.IPv4Address(v4).packed, v6=ipaddress.IPv6Address(v6).packed,
              life=600, epoch=W.g.chain["e8"][0].body.epoch, nonce=nonce or bytes([0x50 + k]) * 16, issuer=W.alpha)
    inv, _d, _r = O.invite(W.st8, W.w.tokens["tokA"], W.w.hybrids["signer_active"], **kw)
    return inv + psk


def code(hub, body):
    return int(hub.invite(world().alpha, body).rsplit(" ", 1)[1])


class TestNonces(unittest.TestCase):
    """CN145."""

    def test_used_invite_refused_by_name_after_restart(self):
        W = world()
        hub = J.HubJoin(W)
        b = make(W, 1, "uniform", "198.18.1.1", "2001:2:0:101::1")
        self.assertEqual(code(hub, b), 0)
        # its add entry is accepted: the name and addresses are in the state, on disk
        st = W.st8.copy()
        inv = b[:3607]
        st.members.append(st.members[0].clone(peer_id=bytes([0x77]) * 16, name=inv[74:106], v4=inv[107:111], v6=inv[111:127]))
        hub.state = st
        hub.end_invite(inv[34:42], "used")
        hub.restart()
        self.assertEqual(code(hub, b), 4)

    def test_ended_unused_then_64_more(self):
        W = world()
        hub = J.HubJoin(W)
        b = make(W, 2, "victor", "198.18.1.2", "2001:2:0:102::1")
        self.assertEqual(code(hub, b), 0)
        hub.end_invite(b[34:42], "given up")
        self.assertEqual(code(hub, b), 5)                      # among the last 64 that ended
        second = None
        for i in range(64):                                    # 64 more end, one after another
            fake = bytes(137) + bytes([i]) + bytes([0xEE]) * 15 + bytes(3607 - 153)
            fid = bytes([0xF0, i]) + bytes(6)
            hub.invites[fid] = dict(inv=fake, psk=b"", bound=None, state="waiting", hellos=0)
            hub.nonces.add(fake[137:153])
            hub.end_invite(fid, "given up")
            second = second or fake[137:153]
        self.assertEqual(code(hub, b), 0)                      # the first one's nonce is forgotten: held again
        self.assertIn(second, hub.ended)                       # the second one's is still remembered

    def test_old_unbounded_list_fails(self):
        """Mutant (draft 62): ended nonces kept for ever; after 65 ends the first is still refused (5), and the test above
        fails."""
        orig = J.HubJoin.end_invite

        def keep(self, invite_id, why):
            iv = self.invites[invite_id]
            iv["state"] = "ended"
            self.ended[iv["inv"][137:153]] = why
        J.HubJoin.end_invite = keep
        try:
            with self.assertRaises(AssertionError):
                self.test_ended_unused_then_64_more()
        finally:
            J.HubJoin.end_invite = orig


class TestFree(unittest.TestCase):
    """CN146, and the lowest code."""

    def test_v6_in_a_members_64(self):
        W = world()
        hub = J.HubJoin(W)
        alpha = W.st8.member(W.alpha)
        v6 = str(ipaddress.IPv6Address(alpha.v6[:8] + bytes(7) + b"\x09"))
        self.assertEqual(code(hub, make(W, 3, "whiskey", "198.18.1.3", v6)), 4)

    def test_live_invite_id_with_another_nonce(self):
        W = world()
        hub = J.HubJoin(W)
        b = make(W, 4, "xray2", "198.18.1.4", "2001:2:0:104::1")
        self.assertEqual(code(hub, b), 0)
        before = dict(hub.invites[b[34:42]])
        b2 = make(W, 4, "xray2", "198.18.1.4", "2001:2:0:104::1", nonce=bytes([0x99]) * 16)
        self.assertEqual(code(hub, b2), 5)
        self.assertEqual(hub.invites[b[34:42]], before)

    def test_two_invites_one_name(self):
        W = world()
        for k, (name2, v4_2, v6_2) in enumerate((("yankee", "198.18.1.9", "2001:2:0:109::1"),     # the same name
                                                 ("zulu2", "198.18.1.5", "2001:2:0:10a::1"),      # the same v4
                                                 ("zulu3", "198.18.1.10", "2001:2:0:105::2"))):  # the same /64
            hub = J.HubJoin(W)
            first = make(W, 5, "yankee" if k == 0 else "first%d" % k, "198.18.1.5", "2001:2:0:105::1")
            second = make(W, 6, name2, v4_2, v6_2)
            self.assertEqual(code(hub, first), 0)
            self.assertEqual(code(hub, second), 4, name2)
            hub.end_invite(first[34:42], "given up")
            self.assertEqual(code(hub, second), 0, name2)

    def test_lowest_code_wins(self):
        W = world()
        hub = J.HubJoin(W)
        b = make(W, 7, "zebra", "198.18.1.7", "2001:2:0:107::1")
        self.assertEqual(code(hub, b), 0)
        st = W.st8.copy()
        inv = b[:3607]
        st.members.append(st.members[0].clone(peer_id=bytes([0x78]) * 16, name=inv[74:106], v4=inv[107:111], v6=inv[111:127]))
        hub.state = st
        self.assertEqual(code(hub, b), 4)                      # in use (4) and its nonce held (5): 4

    def test_old_free_test_fails(self):
        """Mutant (draft 63): a hub's own live invites don't make a name or address unfree; test_two_invites_one_name
        fails."""
        orig = J.HubJoin.invite

        def no_live(self, sender_pid, body):
            saved = self.invites
            self.invites = {k: v for k, v in saved.items() if k == body[34:42]}
            try:
                return orig(self, sender_pid, body)
            finally:
                kept = self.invites
                self.invites = saved
                self.invites.update(kept)
        J.HubJoin.invite = no_live
        try:
            with self.assertRaises(AssertionError):
                self.test_two_invites_one_name()
        finally:
            J.HubJoin.invite = orig


if __name__ == "__main__":
    unittest.main()
