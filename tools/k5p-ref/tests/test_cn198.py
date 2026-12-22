"""Control draft 139: CN198 (a machine that is not in the roster it holds), with mutations: each rule has one, and a
case's check must refuse it."""

import unittest

from k5pref import clock as CK
from k5pref import scenarios as SC
from k5pref.cplane import cn198 as C
from k5pref.responder import Roster


class Patched:
    def __init__(self, obj, attr, new):
        self.obj, self.attr, self.new = obj, attr, new

    def __enter__(self):
        self.old = getattr(self.obj, self.attr)
        setattr(self.obj, self.attr, self.new)

    def __exit__(self, *a):
        setattr(self.obj, self.attr, self.old)


def run_check(name):
    kw = C.CASES[name]
    x = C.run(**kw)
    C.check(x, join=kw.get("join", False), peer_starts=kw.get("peer_starts", False), alarm=bool(kw.get("alarm")))


class TestCN198(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn198()["record"], "node-not-in-its-roster")

    def test_admits_its_hub_still(self):
        # the first node's: it went on admitting (here: answers the peer's INIT of 1.2 s)
        with Patched(Roster, "admits_while_unlisted", lambda self: True):
            self.assertRaises(AssertionError, run_check, "(a) M and a member Q")
            self.assertRaises(AssertionError, run_check, "(c) a hub G and another hub H")

    def test_keeps_its_sessions(self):
        with Patched(SC.Machine, "erases_on_own_removal", lambda self: False):
            self.assertRaises(AssertionError, run_check, "(a) M and its hub H")

    def test_starts_handshakes(self):
        with Patched(CK.TMachine, "starts_none_removed", lambda self: False):
            self.assertRaises(AssertionError, run_check, "(a) M and its hub H")


if __name__ == "__main__":
    unittest.main()
