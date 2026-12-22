"""K5P draft 101: N100 (a rotation and a contact that cross), with mutations: each rule has one, and a case's check
must refuse it."""

import unittest

from k5pref import clock as CK
from k5pref import n100 as C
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


ORIG_MARK = CK.TMachine._mark_old_key
ORIG_RESP = Responder._build_resp


def mark_all(self, until, now, whose, keep=()):
    return ORIG_MARK(self, until, now, whose)


def no_bit_2(self, *a, **kw):
    kw["submitted"] = False
    return ORIG_RESP(self, *a, **kw)


def withdrawn_as_applied(self):
    """A withdrawal taken as an apply: the sessions answered under the key are freed, and a later CONF marks nothing."""
    self.me_pending = None
    self.submitted_end = "applied"
    for s in self.sessions.values():
        if getattr(s, "submitted_key", None) == "until the apply":
            s.submitted_key = None


class TestN100(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.set_n100()["vectors"][0]["id"], "N100")

    def refused(self, patch, *cases):
        for case in cases:
            with Patched(*patch):
                x = C.run(case)
            self.assertRaises(AssertionError, C.check, x, case)

    def test_no_give_up_on_key_change(self):
        self.refused((CK.TMachine, "gives_up_on_key_change", lambda self: False), "h")

    def test_no_handshake_at_the_apply(self):
        self.refused((CK.TMachine, "apply_starts_rule", lambda self: False), "a", "b", "c")

    def test_submitted_session_marked_old(self):
        self.refused((CK.TMachine, "_mark_old_key", mark_all), "d", "f")

    def test_no_bit_2(self):
        # before draft 101: B begins the exchange with its old ekS and the tag fails: §8.6's alarm in an honest race
        with Patched(Responder, "_build_resp", no_bit_2):
            x = C.run("d")
        self.assertRaises(AssertionError, C.check, x, "d")

    def test_the_submitted_keys_rule_taken_out(self):
        # K5P draft 108: (j) and (k) are where draft 105's rule does not act; with draft 101's rule out they fail
        self.refused((PKM, "old_key", lambda sess: getattr(sess, "old_key_until", None) is not None),
                     "j1", "j2", "k1", "k2")

    def test_no_bit_2_in_j(self):
        self.refused((Responder, "_build_resp", no_bit_2), "j1", "j2")

    def test_a_withdrawal_taken_as_an_apply(self):
        # §4.5 step 4: no exchange for good; the rule for a machine that is behind would open it at the level step
        self.refused((Responder, "withdraw_rotation", withdrawn_as_applied), "k1", "k2")

    def test_no_follow_on_after_conf(self):
        self.refused((CK.TMachine, "after_conf_at_apply", lambda self, sess, hs, now: []), "i")


if __name__ == "__main__":
    unittest.main()
