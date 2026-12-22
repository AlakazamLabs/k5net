"""Control draft 66, §9.1 "Withdrawing": INVITE_END (0x2C) at the hub, and INVITE_RESULT codes 7 and 8 (CN149, CN150)."""

import ipaddress
import os
import unittest

from k5pref.cplane import join as J, objects as O, tier1
from k5pref.primitives import HASH

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
_W = []
CODE2 = "ABCDEFGHJK0123456789"            # a second code (provisional, as in the CN149 record)


def world():
    if not _W:
        g = tier1.Gen(CASES)
        out = g.run()
        _W.append(J.World(g, out))
    return _W[0]


def reinvite(W, code=CODE2, nonce=bytes([0x82]) * 16):
    """An invite for inv1's name and addresses under a new code and nonce, by alpha at e8. Returns INVITE's body."""
    iid, psk, _ck = O.join_values(W.nid, code)
    kw = dict(network_id=W.nid, invite_id=iid, psk_commit=HASH(b"k5p join commit", psk), name32=W.inv["name"],
              role=W.inv["role"], v4=W.inv["v4"], v6=W.inv["v6"], life=600, epoch=W.g.chain["e8"][0].body.epoch,
              nonce=nonce, issuer=W.alpha)
    inv, _d, _r = O.invite(W.st8, W.w.tokens["tokA"], W.w.hybrids["signer_active"], **kw)
    return inv + psk


def code_of(r):
    return int(r.rsplit(" ", 1)[1])


def held(W, now=0):
    hub = J.HubJoin(W)
    assert code_of(hub.invite(W.alpha, W.inv1 + W.join_psk, now)) == 0
    return hub


class TestCN149(unittest.TestCase):
    def test_withdraw_then_reinvite(self):
        W = world()
        hub = held(W)
        second = reinvite(W)
        self.assertEqual(code_of(hub.invite(W.alpha, second)), 4)            # the name is held by inv1
        n = len(hub.out)
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 7)
        self.assertEqual(hub.out[n:], [("sender", "INVITE_RESULT", W.invite_id + b"\x07")])
        self.assertIsNone(hub.join_principal(W.invite_id, W.joiner.S))       # a joiner with the old code finds no invite
        self.assertEqual(code_of(hub.invite(W.alpha, W.inv1 + W.join_psk)), 5)   # its nonce is remembered
        self.assertIn(W.inv1[137:153], hub.ended)
        self.assertEqual(code_of(hub.invite(W.alpha, second)), 0)            # at once: the name is free

    def test_resent_after_the_reinvite(self):
        """CQ-66-2 (ruled): sent again after the new invite is held, both 4 (the name is held by it) and 5 (the nonce)
        fit, and §9.1's lowest code is 4; sent before, 5 (test_withdraw_then_reinvite)."""
        W = world()
        hub = held(W)
        second = reinvite(W)
        hub.invite_end(W.alpha, W.invite_id)
        self.assertEqual(code_of(hub.invite(W.alpha, second)), 0)
        self.assertEqual(code_of(hub.invite(W.alpha, W.inv1 + W.join_psk)), 4)

    def test_lifetime_from_life(self):
        W = world()
        hub = held(W, now=1000)
        self.assertEqual(hub.invites[W.invite_id]["ends_at"], 1600)


class TestCN150(unittest.TestCase):
    def assertNothingChanged(self, hub, before):
        self.assertEqual({k: dict(v) for k, v in hub.invites.items()}, before)

    def snap(self, hub):
        return {k: dict(v) for k, v in hub.invites.items()}

    def test_not_the_issuer(self):
        """Code 1 from a member that is not the issuer (at e8 the only admin is alpha, the issuer: charlie, role 4, and
        a peer_id the state does not name stand in; the rule asks only whether the sender is the issuer)."""
        W = world()
        for other in (W.charlie, bytes([0x66]) * 16):
            hub = held(W)
            before = self.snap(hub)
            self.assertEqual(code_of(hub.invite_end(other, W.invite_id)), 1)
            self.assertNothingChanged(hub, before)

    def test_not_the_issuer_and_bound(self):
        """Step 1 comes before step 2: a non-issuer's INVITE_END for a bound invite is code 1, not 8."""
        W = world()
        hub = held(W)
        hub.bind(W.invite_id, W.joiner.S)
        self.assertEqual(code_of(hub.invite_end(W.charlie, W.invite_id)), 1)

    def test_none_held(self):
        W = world()
        hub = held(W)
        before = self.snap(hub)
        self.assertEqual(code_of(hub.invite_end(W.alpha, bytes([0x31]) * 8)), 8)
        self.assertNothingChanged(hub, before)
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 7)
        before = self.snap(hub)
        # withdrawn a moment before (control draft 99, step 2): 7 again to the member that withdrew it, 8 to another
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 7)
        self.assertNothingChanged(hub, before)
        self.assertEqual(code_of(hub.invite_end(W.charlie, W.invite_id)), 8)
        self.assertNothingChanged(hub, before)
        hub.restart()
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 8)  # lost with a restart

    def test_bound(self):
        W = world()
        hub = held(W)
        hub.bind(W.invite_id, W.joiner.S)
        before = self.snap(hub)
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 8)
        self.assertNothingChanged(hub, before)
        self.assertEqual(hub.j_hello(W.invite_id, W.joiner.hello(), J.addr18("198.18.0.200", 40000)), "JOIN_WAITING sent")
        hub.decision(W.invite_id + b"\x00")                                  # the issuer's no ends it
        self.assertEqual(hub.invites[W.invite_id]["state"], "ended")

    def test_other_sessions(self):
        W = world()
        hub = held(W)
        before, n = self.snap(hub), len(hub.out)
        for kind in ("control-only", "restricted", "join"):
            self.assertTrue(hub.invite_end(W.alpha, W.invite_id, session=kind).startswith("dropped and counted"))
            self.assertEqual(hub.counted["INVITE_END on a %s session" % kind], 1)
        self.assertEqual(len(hub.out), n)                                    # no answer
        self.assertNothingChanged(hub, before)

    def test_race(self):
        """One at a time: the binding first, then INVITE_END: 8 and the join goes on; INVITE_END first: no invite."""
        W = world()
        hub = held(W)
        hub.bind(W.invite_id, W.joiner.S)
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 8)
        self.assertIsNotNone(hub.join_principal(W.invite_id, W.joiner.S))
        hub = held(W)
        self.assertEqual(code_of(hub.invite_end(W.alpha, W.invite_id)), 7)
        self.assertIsNone(hub.join_principal(W.invite_id, W.joiner.S))
        with self.assertRaises(AssertionError):
            hub.bind(W.invite_id, W.joiner.S)

    def test_malformed(self):
        """CQ-66-1 (ruled): a body that is not 8 bytes is dropped and counted, with no answer."""
        W = world()
        hub = held(W)
        before, n = self.snap(hub), len(hub.out)
        for body in (W.invite_id[:7], W.invite_id + b"\x00"):
            self.assertTrue(hub.invite_end(W.alpha, body).startswith("dropped and counted"))
        self.assertEqual(hub.counted["INVITE_END malformed"], 2)
        self.assertEqual(len(hub.out), n)
        self.assertNothingChanged(hub, before)


class TestMutants(unittest.TestCase):
    """The rules of the draft, each broken once: a test above fails."""

    def _fails(self, name, repl, *tests):
        orig = getattr(J.HubJoin, name)
        setattr(J.HubJoin, name, repl(orig))
        try:
            for t in tests:
                with self.assertRaises(AssertionError, msg=t.__name__):
                    t()
        finally:
            setattr(J.HubJoin, name, orig)

    def test_from_a_non_issuer(self):
        """A withdraw accepted from any member session."""
        def any_sender(orig):
            def f(self, sender_pid, body, session="member"):
                iv = self.invites.get(body)
                return orig(self, iv["inv"][153:169] if iv else sender_pid, body, session)
            return f
        self._fails("invite_end", any_sender, TestCN150("test_not_the_issuer").test_not_the_issuer)

    def test_after_binding(self):
        """A withdraw accepted after the invite is bound."""
        def unbound(orig):
            def f(self, sender_pid, body, session="member"):
                iv = self.invites.get(body)
                if iv is not None:
                    iv["bound"] = None
                return orig(self, sender_pid, body, session)
            return f
        self._fails("invite_end", unbound, TestCN150("test_bound").test_bound, TestCN150("test_race").test_race)

    def test_nonce_forgotten(self):
        """The withdrawn invite's nonce forgotten: the same INVITE again is held."""
        def forget(orig):
            def f(self, invite_id, why):
                orig(self, invite_id, why)
                if why == "withdrawn by its issuer":
                    self.ended.pop(self.invites[invite_id]["inv"][137:153])
            return f
        self._fails("end_invite", forget, TestCN149("test_withdraw_then_reinvite").test_withdraw_then_reinvite)

    def test_any_session(self):
        """An INVITE_END taken on any kind of session."""
        def anywhere(orig):
            def f(self, sender_pid, body, session="member"):
                return orig(self, sender_pid, body, "member")
            return f
        self._fails("invite_end", anywhere, TestCN150("test_other_sessions").test_other_sessions)


if __name__ == "__main__":
    unittest.main()
