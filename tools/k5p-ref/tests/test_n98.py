"""K5P draft 98: N98 (which key a rotated machine initiates with, and the handshake with its new key at once), on the
clock, with mutations: each rule has one, and a case's check must refuse it."""

import unittest

from k5pref import clock as CK
from k5pref import n98 as C
from k5pref import pairkey as PKM
from k5pref.responder import Responder


class Patched:
    def __init__(self, obj, attr, new):
        self.obj, self.attr, self.new = obj, attr, new

    def __enter__(self):
        self.old = getattr(self.obj, self.attr)
        setattr(self.obj, self.attr, self.new)

    def __exit__(self, *a):
        setattr(self.obj, self.attr, self.old)


def refused(test, attr_patch, case):
    run, check = C.CASES[case]
    with Patched(*attr_patch):
        x = run()
    test.assertRaises(AssertionError, check, x)
    return x


ORIG_ESTABLISHED = CK.TMachine._established


def new_key_for_any(self, sess, used, now):
    """A machine that starts the new-key handshake for a session the peer began under its old key too."""
    out = ORIG_ESTABLISHED(self, sess, used, now)
    entry = getattr(self.resp, "rotation_entry_epoch", None)
    if getattr(sess, "old_key_until", None) is not None and getattr(sess, "role", None) == "r" and entry is not None \
            and self.peer_epoch is not None and self.peer_epoch >= entry:
        self.sim.at(now, self.name, lambda t: self.start_hs(t, "a mutation"))
    return out


class TestN98(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.set_n98()["vectors"][0]["id"], "N98")

    def test_ahead_alternates(self):
        # the first implementation's: toward a peer at the entry's epoch, the handshake after a give-up with the old key
        x = refused(self, (Responder, "ahead_takes_new", lambda self: False), "(d)")
        self.assertIn("previous", [h[2] for h in x["handshakes B began (t, handshake, its key, why)"] if h[0] >= 10.0])

    def test_always_old(self):
        refused(self, (Responder, "initiating_identity",
                       lambda self, peer, now, peer_epoch=None: self.me_prev if self.me_prev is not None else self.me), "(d)")

    def test_no_new_key_handshake(self):
        for case in ("(a)", "(b)"):
            x = refused(self, (CK.TMachine, "new_key_now", lambda self, sess, hs, now: []), case)
            self.assertEqual(len(x["handshakes B began (t, handshake, its key, why)"]), 1, case)

    def test_new_key_for_a_session_the_peer_began(self):
        refused(self, (CK.TMachine, "_established", new_key_for_any), "(e)")

    def test_exchange_on_an_old_key_session(self):
        refused(self, (PKM, "old_key", lambda sess: False), "(a)")

    def test_initiating_identity(self):
        """The key choice by itself (draft 98): toward a peer at the entry's epoch the new key, whatever gave up; toward
        one behind, the old, and after each give-up the other."""
        from k5pref import fixtures as F
        from k5pref import vectors as V
        I, R = V.identities()
        r = V.make_responder(R, V.roster_of(I, R))
        r.submit_rotation(C.new_identity(), entry_epoch=8)
        r.apply_rotation(0.0)
        new, old = r.me, r.me_prev
        self.assertIs(r.initiating_identity("P", 1.0, 8), new)
        r.gave_up("P", new)
        self.assertIs(r.initiating_identity("P", 2.0, 8), new)
        self.assertIs(r.initiating_identity("Q", 1.0, 7), old)
        r.gave_up("Q", old)
        self.assertIs(r.initiating_identity("Q", 2.0, 7), new)
        r.gave_up("Q", new)
        self.assertIs(r.initiating_identity("Q", 3.0, 7), old)
        self.assertIs(r.initiating_identity("Z", 1.0, None), old)          # never heard
        self.assertEqual(F.roster_epoch, 7)


if __name__ == "__main__":
    unittest.main()
